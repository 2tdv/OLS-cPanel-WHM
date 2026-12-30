<?php
declare(strict_types=1);

namespace OlsCpanel\Events;

use OlsCpanel\Deployment\ConfigurationActivator;
use OlsCpanel\Deployment\CutoverPlan;
use OlsCpanel\Deployment\Profile;
use OlsCpanel\Deployment\BuilderCompilation;
use OlsCpanel\Ols\Generation\Engine;
use OlsCpanel\Ols\Generation\EngineError;
use OlsCpanel\Ols\Generation\GenerationTree;
use OlsCpanel\Php\LsphpGuard;

/**
 * One reconciliation (port of ols_events.reconcile) and the service loop (port of ols_events.watch):
 * compile the current cPanel state with the deployment profile through the engine; when it differs from
 * the active generation (configuration, vhosts, restriction epoch or a referenced certificate/key/password
 * file: SourceDigest) or the active generation is not coherent and healthy, stage, validate and activate a
 * new generation; mark the spooled events done only once a configuration that includes them is active: after
 * a committed activation, or after a pass that found the active generation equal to the compiled state and
 * healthy ("unchanged"), so a failed pass is retried with the same events. An incoherent runtime is recovered
 * first with HR-D11's grace (300 s): one suspension must not stop every site before its replacement is ready.
 *
 * Every pass first folds the hook's durable restriction intents into the epoch (Engine::foldRestrictions;
 * review RV-29, finding 5): a restriction the hook could not record is never left out of what is compiled
 * and compared. The restriction epoch is then read before compiling: a restriction raised during
 * compilation makes this generation stale, and the activator refuses it (the next pass compiles again).
 * Without profile.json the server is not cut over and nothing is compiled, unless a profile is given
 * explicitly (cutover activates the first generation through activate() right after writing it).
 * The root CLI serializes passes with STATE/reconcile.lock; the reconciler service (one instance, as
 * `olscpanel`) has no writable state and relies on the activator's own activation lock. A spool entry
 * already consumed by a concurrent pass is skipped when marking done.
 * Malformed spool entries (`{"name", "error"}`) cannot say what changed, but every pass compiles the
 * complete cPanel state anyway: they are reported ("malformed_events") and moved to events/quarantine/ at
 * once (Engine::eventsQuarantine; review RV-29, finding 16), whatever the pass's outcome, so they never block
 * the valid entries' consumption or keep the service loop busy; a failed quarantine is reported
 * ("quarantine_error") and retried by the next pass.
 * Every activation carries an invalid generation's validator report or the activator's reason in "reason";
 * anything but "committed" keeps the events pending.
 * Lock order (review RV-29): every reconcile() pass holds the deployment lock SHARED (busy while a deployment
 * operation or recover.sh holds it), then the reconcile lock; activate() runs under the cutover's exclusive hold
 * and takes only the reconcile lock. activate() with an expected digest refuses a compile whose
 * CutoverPlan::digest differs from the approved plan's (review RV-29 findings 9 and 10).
 *
 * Compile only when a source changed (RV-48; the service loop, given an input digest closure): a compile costs seconds of
 * CPU with many accounts even when its result is "unchanged", so before compiling a pass takes the cheap InputDigest of
 * everything the compile reads and, when it equals the digest of the pass that produced the active generation, skips the
 * compile and reports {"action": "unchanged", "compiled": false}. The digest is held in memory only (a restart of the
 * service compiles first), and a pass compiles anyway when: there is no earlier successful pass (the previous one failed
 * or was refused), events are pending, the digest cannot be taken, the earlier compile saw something that heals by itself
 * (an .htaccess it could not read, a PHP-FPM pool it could not read, an lsphp that was kept back: the Drupal Twig rebuild of
 * RV-48), the active generation is not the one that pass produced or not healthy, the restriction epoch moved (part of the
 * digest), the pass is forced, or FULL_COMPILE_SECONDS passed since the last compile (the safety net for what the digest
 * cannot see: InputDigest lists it). Every compiling pass says why in "compile_reason".
 *
 * Fast .htaccess changes (CMP-02; the service loop, given a nudge closure): the root `.htaccess` watch writes a new token
 * (HtaccessNudge) about a second after a tenant .htaccess changed; the loop reads it every round (one second) and runs a pass at
 * once when it differs from the token read before the previous pass, instead of waiting for the interval. Such a pass is an
 * ordinary pass: it takes the input digest and compiles only when it changed, so the translation, the fail-closed review and
 * the RV-48 skip apply unchanged, and a nudge that arrives during a pass gives exactly one more pass. At most NUDGE_PASSES
 * nudged passes run within NUDGE_WINDOW seconds (a script rewriting an .htaccess in a loop cannot keep the server compiling);
 * beyond that a change waits for the periodic pass as before. Without the watch (no token) nothing changes.
 */
final class Reconciler implements ConfigurationActivator
{
    public const LOCK = '/var/lib/ols-cpanel/reconcile.lock';
    public const RECOVER_GRACE = 300;
    public const HEALTH_SECONDS = 5;
    public const DEFAULT_INTERVAL = 60;
    /** After a failed pass, pending events retrigger a pass only after this many seconds (no busy loop). */
    public const RETRY_SECONDS = 15;
    /** RV-65: the retry period while a restricting event (suspension, removal) is pending: it must not wait behind a back-off. */
    public const RESTRICT_RETRY_SECONDS = 3;
    /**
     * RV-48: the longest time without a full compile, whatever the input digest says. RV-81: once an hour (was 15 minutes): 124 of
     * 139 compiles a day ended "unchanged", and the digest covers everything but the root-owned .htaccess above the homes and the
     * global alias directories.
     */
    public const FULL_COMPILE_SECONDS = 3600;
    /**
     * RV-80/RV-81: while the host is saturated (the 1 minute load above LOAD_DEFER_FACTOR times the cores for a changed input,
     * above the cores for the hourly safety compile) a pass that would compile only for those reasons waits, for at most
     * DEFER_MAX_SECONDS; events, restrictions, the epoch, the product's own files and an unhealthy server never wait.
     */
    public const LOAD_DEFER_FACTOR = 2.0;
    public const DEFER_MAX_SECONDS = 600;
    /** RV-81: at most this many names of changed input groups in a line. */
    public const CHANGED_PARTS_LIMIT = 8;
    /** RV-80: input groups whose change may wait for a calmer minute (nothing that restricts or secures). */
    private const DEFERRABLE_PARTS = '/^(cpanel:(?!\/var\/cpanel\/suspended$).+|php|ipv6|userdatadomains|demand|htaccess:.+)$/D';
    /** CMP-02: at most this many passes started by the .htaccess watch within NUDGE_WINDOW seconds. */
    public const NUDGE_PASSES = 6;
    public const NUDGE_WINDOW = 60;

    /** @var \Closure(Profile, Engine):array<string,mixed> */
    private \Closure $compile;
    private GenerationTree $tree;
    /** @var \Closure():float */
    private \Closure $clock;
    /** @var \Closure(int):void */
    private \Closure $sleep;
    /** @var \Closure():string */
    private \Closure $ids;
    /** @var array{inputs:?string, parts:?array<string,string>, source:string, at:float, transient:bool, report:array<string,mixed>}|null the last pass that left the active generation current (RV-48) */
    private ?array $last = null;
    /** RV-80: since when compiles are being deferred for load, or null */
    private ?float $deferredSince = null;
    /** RV-75: generations superseded by a newer restriction epoch since the service started */
    private int $superseded = 0;

    /**
     * @param (\Closure(Profile, Engine):array<string,mixed>)|null $compile the compile for a profile, reading cPanel through the engine
     *        (default: Deployment\BuilderCompilation, every account with the product template)
     * @param Profile|null $profile a fixed profile (cutover, tests); null reads $profilePath on every pass
     * @param string|null $lockPath reconcile lock (root CLI), or null
     * @param (\Closure():float)|null $clock wall-clock seconds
     * @param (\Closure(int):void)|null $sleep
     * @param (\Closure():string)|null $ids new generation ids
     * @param string|null $deploymentLockPath the deployment lock, held shared by every reconcile() pass, or null
     * @param (\Closure(array<string,array<string,mixed>>):void)|null $planSeen called with every compiled plan (never failing the pass),
     *        e.g. to ask the hybrid trust service to run when a vhost address is not trusted by Apache yet (HR-D14)
     * @param LsphpGuard|null $php keeps the earlier configuration of a vhost whose PHP version has no usable lsphp (FV-10); null: no check
     * @param (\Closure(Profile, int):string)|null $inputs the cheap digest of the compile's inputs for a profile and the epoch (InputDigest::digest,
     *        throwing when it cannot be taken); null: every pass compiles (the root CLI and tests)
     * @param (\Closure():?string)|null $nudge the .htaccess watch's token (HtaccessNudge::reader; null when there is none), read by the
     *        service loop every round (CMP-02); null: periodic passes only
     *        ($inputs may also return InputDigest::digestParts' array, so a compile for a changed input names the groups: RV-81)
     * @param (\Closure():?array{float,int})|null $load the 1 minute load average and the number of cores (Reconciler::systemLoad), or null
     *        when unknown; null: never defer for load (RV-80)
     */
    public function __construct(private readonly Engine $engine, ?\Closure $compile = null, ?GenerationTree $tree = null,
                                private readonly ?Profile $profile = null, private readonly string $profilePath = Profile::PATH,
                                private readonly ?string $lockPath = null, ?\Closure $clock = null, ?\Closure $sleep = null,
                                ?\Closure $ids = null, private readonly ?string $deploymentLockPath = null,
                                private readonly ?LsphpGuard $php = null, private readonly ?\Closure $planSeen = null,
                                private readonly ?\Closure $inputs = null, private readonly ?\Closure $nudge = null,
                                private readonly ?\Closure $load = null)
    {
        $this->compile = $compile ?? static fn(Profile $profile, Engine $engine): array
            => (new BuilderCompilation($engine))->compile($profile->hybridPorts);
        $this->tree = $tree ?? new GenerationTree();
        $this->clock = $clock ?? static fn(): float => microtime(true);
        $this->sleep = $sleep ?? static function (int $seconds): void {
            sleep($seconds);
        };
        $this->ids = $ids ?? static fn(): string => GenerationTree::newId();
    }

    /**
     * The forced pass of cutover (ConfigurationActivator), under the deployment lock the cutover holds
     * exclusively (so not taken shared here); refused before any activation when $expectedDigest is given and
     * this compile's CutoverPlan::digest differs from it.
     */
    public function activate(?string $expectedDigest = null, ?array $expectedParts = null): array
    {
        return $this->serialized(true, $expectedDigest, $expectedParts);
    }

    /**
     * One reconciliation; returns what it did ("action": unchanged | committed | invalid | refused |
     * rolled_back | ...). Throws ReconcileRefused (not cut over, malformed profile, unknown epoch),
     * ReconcileBusy (lock held), CompilationRefused and engine errors.
     * @return array<string,mixed>
     */
    public function reconcile(bool $force = false): array
    {
        $shared = $this->sharedDeploymentLock();
        try {
            return $this->serialized($force, null);
        } finally {
            if ($shared !== null) {
                flock($shared, LOCK_UN);
                fclose($shared);
            }
        }
    }

    /** @return array<string,mixed> one pass under the reconcile lock */
    private function serialized(bool $force, ?string $expectedDigest, ?array $expectedParts = null): array
    {
        $lock = $this->lock();
        try {
            return $this->pass($force, $expectedDigest, $expectedParts);
        } finally {
            if ($lock !== null) {
                flock($lock, LOCK_UN);
                fclose($lock);
            }
        }
    }

    /**
     * The service loop: reconcile when events are pending or the .htaccess watch's token changed (CMP-02), otherwise every
     * $interval seconds (the fallback for changes without a hook or a watch event, e.g. edited .htaccess files), with the deadline enforcement of
     * PacedEngine interleaved (the reconciler's engine must be a PacedEngine). After a failed pass the same events wait
     * RETRY_SECONDS (RESTRICT_RETRY_SECONDS while a restricting event is pending); a new event is tried at once. One JSON object per pass,
     * enforcement action or error goes to $emit; errors never end the loop.
     * @param \Closure(array<string,mixed>):void $emit
     */
    public function watch(int $interval, \Closure $emit, ?int $rounds = null): void
    {
        if (!$this->engine instanceof PacedEngine) {
            throw new \LogicException('the service loop needs the paced engine (deadline enforcement)');
        }
        $last = -INF;
        $failed = false;
        /** @var list<string> $tried the events pending when the last pass failed */
        $tried = [];
        /** @var ?string $seen the watch token read before the last pass (CMP-02) */
        $seen = null;
        /** @var list<float> $nudged when the recent nudged passes started */
        $nudged = [];
        for ($round = 0; $rounds === null || $round < $rounds; ++$round) {
            $this->engine->enforceIfDue();
            try {
                $events = $this->engine->pendingEvents();
            } catch (\Throwable $error) {
                $emit(['time' => ($this->clock)(), 'error' => self::describe($error)]);
                $events = [];
            }
            $pending = $events !== [];
            $names = array_column($events, 'name');
            // RV-65: after a failed pass, an event the failed pass did not see is tried at once, and a pending restriction
            // (suspension, removal) is retried every RESTRICT_RETRY_SECONDS instead of RETRY_SECONDS.
            $retry = self::restricting($events) ? self::RESTRICT_RETRY_SECONDS : self::RETRY_SECONDS;
            $now = ($this->clock)();
            $since = $now - $last;
            $token = $this->nudgeToken();
            $nudged = array_values(array_filter($nudged, static fn(float $at): bool => $now - $at < self::NUDGE_WINDOW));
            // CMP-02: a changed .htaccess (the watch's new token) starts a pass at once, within the budget and the failure back-off.
            $nudge = $token !== null && $token !== $seen && count($nudged) < self::NUDGE_PASSES && (!$failed || $since >= $retry);
            if ($since >= $interval || $nudge || ($pending && (!$failed || array_diff($names, $tried) !== [] || $since >= $retry))) {
                $seen = $token;  // read before the pass: a change during the pass gives one more pass
                $trigger = $since >= $interval || $pending ? [] : ['trigger' => 'htaccess_watch'];
                if ($trigger !== []) {
                    $nudged[] = $now;
                }
                $again = false;
                try {
                    $result = $this->reconcile();
                    // RV-75: a generation superseded by a newer restriction epoch is not a failure: compile again at once.
                    $again = ($result['action'] ?? null) === 'superseded';
                    $failed = !$again && !in_array($result['action'] ?? null, ['unchanged', 'committed'], true);
                    $emit(['time' => ($this->clock)(), ...$result, ...$trigger]);
                } catch (\Throwable $error) {
                    $failed = true;
                    $emit(['time' => ($this->clock)(), 'error' => self::describe($error)]);
                }
                $tried = $failed ? $names : [];
                $last = $again ? -INF : ($this->clock)();
            }
            ($this->sleep)(1);
        }
    }

    /** The .htaccess watch's current token, or null (no watch, or it cannot be read: never failing the loop). */
    private function nudgeToken(): ?string
    {
        if ($this->nudge === null) {
            return null;
        }
        try {
            return ($this->nudge)();
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Whether a pending event restricts rights (HookEntry::RESTRICTING: suspension, account or domain removal).
     * @param list<array<string,mixed>> $events
     */
    public static function restricting(array $events): bool
    {
        foreach ($events as $event) {
            if (in_array($event['event']['event'] ?? null, HookEntry::RESTRICTING, true)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<string,mixed> */
    private function pass(bool $force, ?string $expectedDigest = null, ?array $expectedParts = null): array
    {
        // RV-48: the earlier pass's baseline is used by this pass only and set again only by a pass that ends "unchanged" or
        // "committed", so a pass that failed or was refused in any way leaves nothing to skip on.
        $previous = $this->last;
        $this->last = null;
        $folded = $this->engine->foldRestrictions()['folded'];  // before the epoch is read: see the class comment
        $events = $this->engine->pendingEvents();
        // Malformed entries go to quarantine whatever this pass's outcome; only valid ones wait for consumption.
        $malformed = array_values(array_filter($events, static fn(array $e): bool => array_key_exists('error', $e)));
        $events = array_values(array_filter($events, static fn(array $e): bool => !array_key_exists('error', $e)));
        $quarantineError = null;
        if ($malformed !== []) {
            try {
                $this->engine->eventsQuarantine(array_column($malformed, 'name'));
            } catch (EngineError $error) {
                $quarantineError = self::describe($error);
            }
        }
        $started = ($this->clock)();
        $status = $this->engine->status();
        $epoch = $status['epoch'] ?? null;  // first: see the class comment
        if (!is_int($epoch) || $epoch < 0) {
            throw new ReconcileRefused('restriction epoch unknown (damaged epoch record): nothing is current');
        }
        $profile = $this->profile();
        $inputs = $parts = $unavailable = $why = null;
        $changed = [];
        if ($this->inputs !== null) {
            try {
                $digest = ($this->inputs)($profile, $epoch);
                [$inputs, $parts] = is_array($digest) ? [(string) $digest['digest'], (array) $digest['parts']] : [$digest, null];
            } catch (\Throwable $error) {
                $unavailable = self::describe($error);
            }
            $why = $force || $expectedDigest !== null ? 'forced' : $this->compileReason($previous, $inputs, $status, $events, $started);
            if ($why === 'inputs_changed' && $parts !== null && ($previous['parts'] ?? null) !== null) {
                $changed = self::changedParts($previous['parts'], $parts);
            }
            if ($why === null && ($this->engine->health(self::HEALTH_SECONDS)['failing'] ?? []) !== []) {
                $why = 'unhealthy';
            }
            if ($why !== null && $previous !== null && ($load = $this->deferral($why, $changed, $started)) !== null) {
                return $this->skipped($previous, $epoch, $events, $started) + ['deferred' => $why, 'load' => $load];
            }
            $this->deferredSince = null;
            if ($why === null) {
                return $this->skipped($previous, $epoch, $events, $started);
            }
        }
        $compiled = ($this->compile)($profile, $this->engine);
        // FV-10: never a configuration whose lsphp does not exist; the vhost keeps its working configuration meanwhile.
        $phpKept = [];
        if ($this->php !== null) {
            [$compiled, $phpKept] = $this->php->apply($compiled);
        }
        if ($this->planSeen !== null) {
            try {
                ($this->planSeen)($compiled['plan']);
            } catch (\Throwable) {
                // Only a trigger; the timer runs the hybrid trust refresh anyway.
            }
        }
        $files = SourceDigest::referencedFiles($compiled, $this->engine);
        if ($expectedDigest !== null && !hash_equals($expectedDigest, CutoverPlan::digest($compiled, $files))) {
            // RV-45: name what differs (bounded), so an operator can tell a real change from a preparation artefact.
            $differences = $expectedParts === null ? [] : CutoverPlan::differences($expectedParts, CutoverPlan::parts($compiled, $files));
            throw new ReconcileRefused('the compiled configuration or a file it references differs from the approved plan; nothing was activated'
                . ($differences === [] ? '' : ': ' . CutoverPlan::describe($differences)), array_slice($differences, 0, CutoverPlan::DIFFERENCE_LIMIT));
        }
        $source = SourceDigest::source($compiled, $epoch, $files);
        $result = ['events' => count($events), 'epoch' => $epoch, 'compile_seconds' => round(($this->clock)() - $started, 1),
            'hybrid_vhosts' => $compiled['summary']['hybrid_vhosts'] ?? []];
        if ($this->inputs !== null) {
            $result += ['compiled' => true, 'compile_reason' => $why];
            if ($changed !== []) {
                $result['inputs_changed'] = array_slice($changed, 0, self::CHANGED_PARTS_LIMIT);
            }
            if ($unavailable !== null) {
                $result['inputs_unavailable'] = $unavailable;
            }
        }
        // HR-D14: with a hybrid profile a blocker of one vhost moves only that vhost to Apache; why, in the result.
        $reasons = [];
        foreach (CutoverPlan::hybridVhosts($compiled) as $row) {
            $reasons[$row['vhost']] = $row['reasons'];
        }
        if ($reasons !== []) {
            $result['hybrid_reasons'] = $reasons;
        }
        if (($compiled['summary']['held_vhosts'] ?? []) !== []) {
            $result['held_vhosts'] = $compiled['summary']['held_vhosts'];
        }
        if ($phpKept !== []) {
            $result['php_kept'] = $phpKept;
        }
        if ($folded !== []) {
            $result['restrictions_folded'] = $folded;
        }
        if ($malformed !== []) {
            $result['malformed_events'] = $malformed;
        }
        if ($quarantineError !== null) {
            $result['quarantine_error'] = $quarantineError;
        }
        $state = $this->engine->status();
        if (($state['coherent'] ?? false) !== true) {
            // Repair an interrupted switch or a stopped server before trusting the pointer, keeping the grace
            // for the replacement compiled above.
            $result['recovered'] = $this->engine->recover(self::RECOVER_GRACE)['actions'] ?? [];
            $state = $this->engine->status();
        }
        $healthy = ($state['coherent'] ?? false) === true && $this->engine->health(self::HEALTH_SECONDS)['failing'] === [];
        if (!$force && $healthy && $source === ($state['source_sha256'] ?? null)) {
            $result['action'] = 'unchanged';
        } else {
            $arguments = $this->tree->arguments($compiled, ($this->ids)(), $epoch, $source);
            $outcome = $this->engine->apply($arguments['generation'], $arguments['files'], $arguments['health'], $arguments['epoch'],
                $arguments['source_sha256']);
            $result += ['generation' => $arguments['generation'], 'valid' => $outcome['valid'], 'action' => $outcome['result']];
            if ($arguments['unprobed'] !== []) {
                $result['unprobed'] = $arguments['unprobed'];
            }
            if ($outcome['result'] !== 'committed') {
                $result['reason'] = $outcome['reason'];
                if ($outcome['result'] === 'refused' && str_contains((string) $outcome['reason'], 'predates restriction epoch')) {
                    // RV-75: a restriction committed a newer epoch while this pass compiled; the protection is right and the
                    // watch loop compiles again at once. Counted, so a refusal that never recovers stays distinguishable.
                    $result['action'] = 'superseded';
                    $result['superseded_total'] = ++$this->superseded;
                }
                return $result;  // events stay pending; the next pass retries
            }
        }
        if ($events !== []) {
            $this->done(array_column($events, 'name'));
        }
        if ($this->inputs !== null) {
            $this->last = ['inputs' => $inputs, 'parts' => $parts, 'source' => $source, 'at' => $started, 'transient' => self::transient($compiled, $phpKept),
                'report' => array_intersect_key($result, array_flip(['hybrid_vhosts', 'hybrid_reasons', 'held_vhosts']))];
        }
        $result['seconds'] = round(($this->clock)() - $started, 1);
        return $result;
    }

    /**
     * Why this pass must compile, or null when the earlier pass's compile is still current (RV-48; the class comment lists the rules).
     * @param array{inputs:?string, source:string, at:float, transient:bool, report:array<string,mixed>}|null $previous
     * @param array<string,mixed> $status
     * @param list<array<string,mixed>> $events
     */
    private function compileReason(?array $previous, ?string $inputs, array $status, array $events, float $now): ?string
    {
        return match (true) {
            $previous === null => 'no_baseline',
            $inputs === null || $previous['inputs'] === null => 'inputs_unavailable',
            $events !== [] => 'events',
            $previous['transient'] => 'transient',
            $now - $previous['at'] >= self::FULL_COMPILE_SECONDS => 'interval',
            $inputs !== $previous['inputs'] => 'inputs_changed',
            ($status['coherent'] ?? false) !== true || ($status['source_sha256'] ?? null) !== $previous['source'] => 'generation_changed',
            default => null,
        };
    }

    /**
     * The input groups whose hash differs (RV-81), sorted; a group that appeared or disappeared counts.
     * @param array<string,string> $before
     * @param array<string,string> $after
     * @return list<string>
     */
    public static function changedParts(array $before, array $after): array
    {
        $names = [];
        foreach ($before + $after as $name => $_) {
            if (($before[$name] ?? null) !== ($after[$name] ?? null)) {
                $names[] = (string) $name;
            }
        }
        sort($names, SORT_STRING);
        return $names;
    }

    /**
     * RV-80/RV-81: the 1 minute load when this compile should wait for a calmer minute, or null to compile now. Only the hourly
     * safety compile ("interval", above the core count) and a change of deferrable inputs only ("inputs_changed", above
     * LOAD_DEFER_FACTOR times the cores) wait, for at most DEFER_MAX_SECONDS since the first deferral.
     * @param list<string> $changed
     */
    private function deferral(string $why, array $changed, float $now): ?float
    {
        if ($this->load === null) {
            return null;
        }
        $deferrable = $why === 'interval' || ($why === 'inputs_changed' && $changed !== []
            && array_filter($changed, static fn(string $n): bool => preg_match(self::DEFERRABLE_PARTS, $n) !== 1) === []);
        if (!$deferrable || ($this->deferredSince !== null && $now - $this->deferredSince >= self::DEFER_MAX_SECONDS)) {
            return null;
        }
        try {
            $reading = ($this->load)();
        } catch (\Throwable) {
            $reading = null;
        }
        if ($reading === null) {
            return null;
        }
        [$load, $cores] = $reading;
        $limit = max(1, $cores) * ($why === 'interval' ? 1.0 : self::LOAD_DEFER_FACTOR);
        if ($load <= $limit) {
            return null;
        }
        $this->deferredSince ??= $now;
        return round($load, 2);
    }

    /**
     * The host's 1 minute load average and number of online cores, from /proc; null when they cannot be read.
     * @return array{float,int}|null
     */
    public static function systemLoad(string $proc = '/proc'): ?array
    {
        $loadavg = @file_get_contents("$proc/loadavg");
        $stat = @file_get_contents("$proc/stat");
        if ($loadavg === false || $stat === false || preg_match('/^([0-9]+(?:\.[0-9]+)?) /', $loadavg, $m) !== 1) {
            return null;
        }
        $cores = preg_match_all('/^cpu[0-9]+ /m', $stat);
        return $cores > 0 ? [(float) $m[1], $cores] : null;
    }

    /**
     * The pass that did not compile: the active generation is the one the last compile produced, healthy, and no input changed.
     * @param array{inputs:?string, source:string, at:float, transient:bool, report:array<string,mixed>} $previous
     * @param list<array<string,mixed>> $events
     * @return array<string,mixed>
     */
    private function skipped(array $previous, int $epoch, array $events, float $started): array
    {
        $this->last = $previous;  // its "at" stays the last compile, so the forced interval counts from it
        return ['events' => count($events), 'epoch' => $epoch, 'compile_seconds' => 0.0, 'compiled' => false, 'action' => 'unchanged']
            + $previous['report'] + ['seconds' => round(($this->clock)() - $started, 1)];
    }

    /**
     * Whether the compile saw something that heals without any input changing: an .htaccess or a PHP-FPM pool it could not
     * read (a cache rebuild in progress, RV-48), or an lsphp kept back while its version is being completed (FV-10).
     * @param array<string,mixed> $compiled
     * @param list<array<string,mixed>> $phpKept
     */
    private static function transient(array $compiled, array $phpKept): bool
    {
        if ($phpKept !== []) {
            return true;
        }
        foreach ($compiled['summary']['hybrid_reasons'] ?? [] as $reasons) {
            if (in_array('PHP-FPM pool unreadable', (array) $reasons, true)) {
                return true;
            }
        }
        foreach ($compiled['summary']['htaccess_blockers'] ?? [] as $blockers) {
            foreach ((array) $blockers as $blocker) {
                if (str_contains((string) $blocker, '.htaccess unreadable') || str_contains((string) $blocker, '.htaccess scan incomplete')) {
                    return true;
                }
            }
        }
        return false;
    }

    /** @param list<string> $names */
    private function done(array $names): void
    {
        try {
            $this->engine->eventsDone($names);
        } catch (EngineError $error) {
            if ($error->errorCode !== 'NOT_FOUND') {
                throw $error;
            }
            // A concurrent pass (root CLI beside the service) consumed some: move the rest.
            $left = array_values(array_intersect($names, array_column($this->engine->pendingEvents(), 'name')));
            if ($left !== []) {
                $this->engine->eventsDone($left);
            }
        }
    }

    private function profile(): Profile
    {
        if ($this->profile !== null) {
            $profile = $this->profile;
        } else {
            try {
                $profile = Profile::load($this->profilePath);
            } catch (\RuntimeException $error) {
                throw new ReconcileRefused($error->getMessage() . ': every compile refuses until it is fixed');
            }
            if ($profile === null) {
                throw new ReconcileRefused('not cut over (no deployment profile ' . $this->profilePath . '): nothing to reconcile');
            }
        }
        if (!$profile->production) {
            throw new ReconcileRefused('the deployment profile is not a production profile; the product compiles production listeners only');
        }
        return $profile;
    }

    /** @return resource|null */
    private function lock()
    {
        if ($this->lockPath === null) {
            return null;
        }
        $lock = @fopen($this->lockPath, 'c');
        if ($lock === false) {
            throw new ReconcileRefused("cannot open the reconcile lock {$this->lockPath}");
        }
        if (!flock($lock, LOCK_EX | LOCK_NB)) {
            fclose($lock);
            throw new ReconcileBusy('another reconciliation is running');
        }
        return $lock;
    }

    /**
     * The deployment lock held shared for one pass (root opens or creates it; the reconciler service, in its
     * group, opens it read-only). ReconcileBusy while a deployment operation or recover.sh holds it.
     * @return resource|null
     */
    private function sharedDeploymentLock()
    {
        if ($this->deploymentLockPath === null) {
            return null;
        }
        $lock = @fopen($this->deploymentLockPath, 'c') ?: @fopen($this->deploymentLockPath, 'r');
        if ($lock === false) {
            throw new ReconcileRefused("cannot open the deployment lock {$this->deploymentLockPath}");
        }
        if (!flock($lock, LOCK_SH | LOCK_NB)) {
            fclose($lock);
            throw new ReconcileBusy('a deployment operation or a recovery holds the deployment lock');
        }
        return $lock;
    }

    public static function describe(\Throwable $error): string
    {
        return substr((new \ReflectionClass($error))->getShortName() . ': ' . preg_replace('/[^\x20-\x7e]/', '?', $error->getMessage()), 0, 500);
    }
}
