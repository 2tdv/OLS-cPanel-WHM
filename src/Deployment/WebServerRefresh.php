<?php
declare(strict_types=1);

namespace OlsCpanel\Deployment;

/**
 * Keeps OpenLiteSpeed current after operating system updates without closing its ports (RV-71, RV-79).
 *
 * cPanel's `find_outdated_services --auto` (hourly in `upcp --security` and after its updates) restarts every service whose
 * processes still map a deleted, i.e. updated, library, and it does so with a stop and a start: for OpenLiteSpeed that left
 * ports 80 and 443 closed for 4 to 13 seconds on every such night. cPanel reads an ignore list for integrators
 * (`/etc/cpanel/local/ignore_outdated_services`, one service name per line); the product puts `ols-cpanel` and its log shipper
 * `ols-cpanel-logs` there (its restart is harmless with Wants=, RV-79, but needless) and renews the web server itself with the graceful reload (`systemctl reload ols-cpanel`: SIGUSR1, the listening sockets pass to the new
 * process, no connection is refused) when the running main process maps a deleted file.
 *
 * RV-78: the same restart emptied the per-account object caches (`ols-cpanel-objcache@<account>`) in the busiest minute of the
 * hour (cPanel's :04 run, together with its update). The running instances are listed there too, and the product restarts an
 * outdated instance itself: one per pass, only while the 1 minute load is below the core count, so the refills are spread
 * out instead of landing together in the update storm. A cache that restarts starts empty on purpose: a snapshot would bring
 * back keys whose database rows changed while it was down (stale prices or stock).
 *
 * Only the product's own lines (with its marker comment) are added or removed; every other line of the file is kept as it was.
 */
final class WebServerRefresh
{
    public const IGNORE_FILE = '/etc/cpanel/local/ignore_outdated_services';
    public const SERVICE = 'ols-cpanel';
    /** The services cPanel must not restart (the web server and its log shipper). */
    public const IGNORED = [self::SERVICE, 'ols-cpanel-logs'];
    public const MARKER = '# OLS-cPanel: renewed by the product with a graceful reload instead of a restart (RV-71)';
    /** At most one reload for outdated libraries in this many seconds, so a reload that cannot help never loops. */
    public const MIN_INTERVAL = 600;

    /** The unit prefix of the per-account object cache instances (ObjectCache\ValkeyConfig::UNIT_PREFIX). */
    public const OBJCACHE_PREFIX = 'ols-cpanel-objcache@';

    /** Whether a line of the ignore file is the product's: one of IGNORED or an object cache instance. */
    private static function ours(string $line): bool
    {
        $line = trim($line);
        return in_array($line, self::IGNORED, true) || preg_match('/^ols-cpanel-objcache@[a-z0-9][a-z0-9_.-]{0,31}$/D', $line) === 1;
    }

    /**
     * Lists IGNORED and the given object cache instances (names without ".service"); object cache lines of instances that no
     * longer run are dropped. @param list<string> $instances @return string 'present', 'added' or 'failed'
     */
    public static function ensureIgnored(string $path = self::IGNORE_FILE, ?array $instances = null): string
    {
        if (is_link($path) || (file_exists($path) && !is_file($path))) {
            return 'failed';
        }
        $text = is_file($path) ? @file_get_contents($path) : '';
        if ($text === false) {
            return 'failed';
        }
        $lines = $text === '' ? [] : explode("\n", rtrim($text, "\n"));
        $listed = array_map('trim', $lines);
        $objcache = array_values(array_filter($listed, static fn(string $l): bool => str_starts_with($l, self::OBJCACHE_PREFIX) && self::ours($l)));
        $wanted = $instances === null ? $objcache : array_values(array_filter(array_map(static fn(string $i): string => self::OBJCACHE_PREFIX . $i, $instances),
            static fn(string $l): bool => self::ours($l)));
        sort($wanted, SORT_STRING);
        $missing = array_values(array_diff([...self::IGNORED, ...$wanted], $listed));
        $stale = array_values(array_diff($objcache, $wanted));
        if ($missing === [] && $stale === []) {
            return 'present';
        }
        $kept = array_values(array_filter($lines, static fn(string $l): bool => $l !== self::MARKER && !self::ours($l)));
        try {
            Environment::ensureDir(dirname($path), 0755);
            $body = $kept === [] ? '' : implode("\n", $kept) . "\n";
            Environment::writeFile($path, $body . self::MARKER . "\n" . implode("\n", [...self::IGNORED, ...$wanted]) . "\n", 0644);
        } catch (DeploymentError) {
            return 'failed';
        }
        return 'added';
    }

    /** Uninstall: removes the product's line and marker; the file goes only when nothing else was in it. @return string */
    public static function removeIgnored(string $path = self::IGNORE_FILE): string
    {
        if (!is_file($path) || is_link($path)) {
            return 'absent';
        }
        $text = @file_get_contents($path);
        if ($text === false) {
            return 'failed';
        }
        $kept = [];
        $found = false;
        foreach (explode("\n", rtrim($text, "\n")) as $line) {
            if ($line === self::MARKER || self::ours($line)) {
                $found = true;
                continue;
            }
            $kept[] = $line;
        }
        if (!$found) {
            return 'absent';
        }
        if (array_filter($kept, static fn(string $l): bool => trim($l) !== '') === []) {
            return @unlink($path) ? 'removed' : 'failed';
        }
        try {
            Environment::writeFile($path, implode("\n", $kept) . "\n", 0644);
        } catch (DeploymentError) {
            return 'failed';
        }
        return 'removed';
    }

    /** Whether a process map (the text of /proc/<pid>/maps) names a deleted file under the system's program directories. */
    public static function mapsOutdated(string $maps): bool
    {
        foreach (explode("\n", $maps) as $line) {
            if (str_ends_with($line, ' (deleted)') && preg_match('#\s(/usr/|/lib|/opt/|/usr/local/lsws/)\S*#', $line) === 1) {
                return true;
            }
        }
        return false;
    }

    /** Whether the main process of a unit maps a deleted file; null when the unit has no main process. */
    private static function unitOutdated(Host $host, string $unit, string $proc): ?bool
    {
        $show = $host->run('refresh-pid', [Host::SYSTEMCTL, 'show', '-p', 'MainPID', '--value', $unit]);
        $pid = trim($show['stdout']);
        if ($show['exit_code'] !== 0 || preg_match('/^[1-9][0-9]{0,9}$/D', $pid) !== 1) {
            return null;
        }
        $maps = @file_get_contents("$proc/$pid/maps");
        return $maps !== false && self::mapsOutdated($maps);
    }

    /**
     * The running object cache instances (account names), or null when they cannot be listed (the file is then left as it is).
     * @return list<string>|null
     */
    private static function objcacheInstances(Host $host): ?array
    {
        $list = $host->run('refresh-objcache', [Host::SYSTEMCTL, 'list-units', '--type=service', '--state=active', '--plain', '--no-legend',
            '--no-pager', self::OBJCACHE_PREFIX . '*']);
        if ($list['exit_code'] !== 0) {
            return null;
        }
        $out = [];
        foreach (explode("\n", $list['stdout']) as $line) {
            if (preg_match('/^ols-cpanel-objcache@([a-z0-9][a-z0-9_.-]{0,31})\.service\s/', trim($line) . ' ', $m) === 1) {
                $out[] = $m[1];
            }
        }
        return $out;
    }

    /**
     * RV-78: restarts the first outdated object cache instance, while the host is not busy. @param list<string> $instances
     * @param (\Closure():?array{float,int})|null $load
     */
    private static function refreshObjcache(Host $host, array $instances, string $proc, ?\Closure $load): ?string
    {
        foreach ($instances as $instance) {
            $unit = self::OBJCACHE_PREFIX . $instance . '.service';
            if (self::unitOutdated($host, $unit, $proc) !== true) {
                continue;
            }
            $reading = $load === null ? null : $load();
            if ($reading === null || $reading[0] >= max(1, $reading[1])) {
                return "$instance waiting";
            }
            $restart = $host->run('refresh-objcache-restart', [Host::SYSTEMCTL, 'restart', $unit], 60);
            return $instance . ($restart['exit_code'] === 0 ? ' restarted' : ' failed');
        }
        return null;
    }

    /**
     * One pass (from `schedule run`, every minute): renew OpenLiteSpeed with a graceful reload when its main process maps a
     * deleted file, and at most one outdated object cache instance (RV-78). @return array<string,mixed>
     * @param (\Closure():?array{float,int})|null $load the 1 minute load and the cores (default: \OlsCpanel\Events\Reconciler::systemLoad)
     */
    public static function pass(Host $host, string $stateFile, string $proc = '/proc', ?int $now = null,
                                string $ignoreFile = self::IGNORE_FILE, ?\Closure $load = null): array
    {
        $now ??= time();
        $load ??= static fn(): ?array => \OlsCpanel\Events\Reconciler::systemLoad($proc);
        $instances = self::objcacheInstances($host);
        $result = ['ignored_by_cpanel' => self::ensureIgnored($ignoreFile, $instances)];
        if ($instances !== null && ($objcache = self::refreshObjcache($host, $instances, $proc, $load)) !== null) {
            $result['objcache'] = $objcache;
        }
        if (!$host->unitActive(self::SERVICE . '.service', 'refresh-active')) {
            return $result + ['outdated' => false];
        }
        $outdated = self::unitOutdated($host, self::SERVICE . '.service', $proc);
        if ($outdated !== true) {
            return $result + ['outdated' => false];
        }
        $last = is_file($stateFile) ? (int) @file_get_contents($stateFile) : 0;
        if ($now - $last < self::MIN_INTERVAL) {
            return $result + ['outdated' => true, 'reload' => 'waiting'];
        }
        @file_put_contents($stateFile, (string) $now);
        $reload = $host->run('refresh-reload', [Host::SYSTEMCTL, 'reload', self::SERVICE . '.service'], 90);
        return $result + ['outdated' => true, 'reload' => $reload['exit_code'] === 0 ? 'done' : 'failed'];
    }
}
