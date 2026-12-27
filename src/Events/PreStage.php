<?php
declare(strict_types=1);

namespace OlsCpanel\Events;

use OlsCpanel\Ols\Generation\LocalEngine;

/**
 * The pre-stage restriction intents (RV-67).
 *
 * cPanel's suspendacct suspends the account's MySQL users before the product's post hook runs, so until the generation that
 * serves the suspension page is active every uncached page of the account answers 500 (WordPress has no database). The product
 * therefore also registers the hook on stage "pre" of Accounts::suspendacct and Accounts::Remove (Hooks::PRE_EVENTS), which
 * runs before cPanel changes anything: it records one marker per account here, spools a "pre" event so the reconciler compiles
 * at once, and waits (bounded, HookEntry::PRE_WAIT) for the activation.
 *
 * A marker is a time-limited claim "this account is being suspended or removed", written as root:
 *   STATE/presuspend/<user>.json (dir 0755, file 0644), `{"event": <cPanel event>, "time": <Unix seconds>, "user": <user>}`.
 * The compile treats the account as suspended while the marker is ACTIVE (the same as /var/cpanel/suspended/<user>): the
 * marker's age is below TTL seconds. Nothing has to remove a marker for the compile to work; it simply stops counting after TTL,
 * so a suspension or removal that cPanel aborted (no post hook) is undone by the next pass, which reads cPanel's real state. The
 * marker is also removed, as root, by the post hook of the same event (the confirmation: cPanel's own marker is in place by
 * then), by the post hook of an unsuspension, and by any later hook run once it is older than KEEP. InputDigest includes the
 * active set, so a marker running out makes the next pass compile.
 * A marker that is unreadable, malformed, dated in the future or for another user is ignored: restricting early is the safe
 * direction, but a guess must never stick.
 */
final class PreStage
{
    public const DIR = LocalEngine::STATE . '/presuspend';
    /** Seconds a marker counts as a suspension without the post hook confirming it. */
    public const TTL = 120;
    /** Seconds after which a hook run deletes a marker file. */
    public const KEEP = 3600;
    /** A marker dated further ahead than this many seconds is ignored (clock step). */
    private const SKEW = 5;
    private const USER = '/^[a-z0-9][a-z0-9_-]{0,31}$/D';

    /** The marker file of an account. */
    public static function path(string $dir, string $user): string
    {
        return "$dir/$user.json";
    }

    /** @throws \RuntimeException */
    public static function record(string $dir, string $user, string $event, float $time): void
    {
        if (preg_match(self::USER, $user) !== 1) {
            throw new \RuntimeException('invalid account for a pre-stage marker');
        }
        if (!is_dir($dir) && !@mkdir($dir, 0755, true) && !is_dir($dir)) {
            throw new \RuntimeException("cannot create $dir");
        }
        @chmod($dir, 0755);
        HookEntry::writeDurable(self::path($dir, $user), json_encode(['event' => $event, 'time' => $time, 'user' => $user],
            JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR), 0644);
    }

    /** Removes an account's marker; never throws. */
    public static function clear(string $dir, string $user): void
    {
        if (preg_match(self::USER, $user) === 1) {
            @unlink(self::path($dir, $user));
        }
    }

    /** Removes the markers older than KEEP seconds (and the unreadable ones); never throws. */
    public static function sweep(string $dir, float $now): void
    {
        foreach (@scandir($dir) ?: [] as $name) {
            if (!str_ends_with($name, '.json')) {
                continue;
            }
            $path = "$dir/$name";
            $text = is_link($path) ? false : @file_get_contents($path, false, null, 0, 4097);
            $marker = is_string($text) ? json_decode($text, true, 4) : null;
            $time = is_array($marker) && (is_int($marker['time'] ?? null) || is_float($marker['time'] ?? null)) ? (float) $marker['time'] : null;
            if ($time === null || $now - $time >= self::KEEP) {
                @unlink($path);
            }
        }
    }

    /**
     * The accounts whose marker is active now, account => cPanel event, sorted by account.
     * @return array<string,string>
     */
    public static function active(string $dir, float $now): array
    {
        $out = [];
        foreach (@scandir($dir) ?: [] as $name) {
            if (!str_ends_with($name, '.json') || preg_match(self::USER, substr($name, 0, -5)) !== 1) {
                continue;
            }
            $user = substr($name, 0, -5);
            $path = "$dir/$name";
            $text = is_link($path) || !is_file($path) ? false : @file_get_contents($path, false, null, 0, 4097);
            $marker = is_string($text) && strlen($text) <= 4096 ? json_decode($text, true, 4) : null;
            if (!is_array($marker) || ($marker['user'] ?? null) !== $user || !is_string($marker['event'] ?? null)
                || !in_array($marker['event'], HookEntry::PRE_EVENTS, true)
                || !(is_int($marker['time'] ?? null) || is_float($marker['time'] ?? null))) {
                continue;
            }
            $age = $now - (float) $marker['time'];
            if ($age >= -self::SKEW && $age < self::TTL) {
                $out[$user] = $marker['event'];
            }
        }
        ksort($out, SORT_STRING);
        return $out;
    }

    /**
     * The reader the compile and the input digest use: the accounts to treat as suspended now.
     * @param (\Closure():float)|null $clock
     * @return \Closure():array<string,string>
     */
    public static function reader(string $dir = self::DIR, ?\Closure $clock = null): \Closure
    {
        return static fn(): array => self::active($dir, $clock === null ? microtime(true) : $clock());
    }
}
