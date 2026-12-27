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
 * Only the product's own line (with its marker comment) is added or removed; every other line of the file is kept as it was.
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

    /** @return string 'present', 'added' or 'failed' */
    public static function ensureIgnored(string $path = self::IGNORE_FILE): string
    {
        if (is_link($path) || (file_exists($path) && !is_file($path))) {
            return 'failed';
        }
        $text = is_file($path) ? @file_get_contents($path) : '';
        if ($text === false) {
            return 'failed';
        }
        $listed = array_map('trim', preg_split('/\R/', $text) ?: []);
        $missing = array_values(array_diff(self::IGNORED, $listed));
        if ($missing === []) {
            return 'present';
        }
        try {
            Environment::ensureDir(dirname($path), 0755);
            $prefix = $text === '' || str_ends_with($text, "\n") ? $text : $text . "\n";
            $marker = in_array(self::MARKER, $listed, true) ? '' : self::MARKER . "\n";
            Environment::writeFile($path, $prefix . $marker . implode("\n", $missing) . "\n", 0644);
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
            if ($line === self::MARKER || in_array(trim($line), self::IGNORED, true)) {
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

    /**
     * One pass (from `schedule run`, every minute): renew OpenLiteSpeed with a graceful reload when its main process maps a
     * deleted file. @return array<string,mixed>
     */
    public static function pass(Host $host, string $stateFile, string $proc = '/proc', ?int $now = null,
                                string $ignoreFile = self::IGNORE_FILE): array
    {
        $now ??= time();
        $result = ['ignored_by_cpanel' => self::ensureIgnored($ignoreFile)];
        if (!$host->unitActive(self::SERVICE . '.service', 'refresh-active')) {
            return $result + ['outdated' => false];
        }
        $show = $host->run('refresh-pid', [Host::SYSTEMCTL, 'show', '-p', 'MainPID', '--value', self::SERVICE . '.service']);
        $pid = trim($show['stdout']);
        if ($show['exit_code'] !== 0 || preg_match('/^[1-9][0-9]{0,9}$/D', $pid) !== 1) {
            return $result + ['outdated' => false];
        }
        $maps = @file_get_contents("$proc/$pid/maps");
        if ($maps === false || !self::mapsOutdated($maps)) {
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
