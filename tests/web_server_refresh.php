<?php
declare(strict_types=1);

// RV-71 / RV-79: cPanel's ignore list of outdated services and the graceful renewal of OpenLiteSpeed, on temporary files
// and a scripted runner (no command reaches the host).
require dirname(__DIR__) . '/src/bootstrap.php';

use OlsCpanel\Deployment\Host;
use OlsCpanel\Deployment\WebServerRefresh;
use OlsCpanel\Infrastructure\Process\CommandRunner;

$count = 0;
function check(bool $condition, string $name): void
{
    global $count;
    if (!$condition) {
        throw new RuntimeException('FAIL: ' . $name);
    }
    ++$count;
}

final class RefreshRunner implements CommandRunner
{
    /** @var list<list<string>> */
    public array $calls = [];

    public function __construct(private string $pid = '4242', private bool $active = true)
    {
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        $this->calls[] = $argv;
        if (in_array('is-active', $argv, true)) {
            return ['exit_code' => $this->active ? 0 : 3, 'stdout' => $this->active ? "active\n" : "inactive\n"];
        }
        if (in_array('MainPID', $argv, true)) {
            return ['exit_code' => 0, 'stdout' => $this->pid . "\n"];
        }
        return ['exit_code' => 0, 'stdout' => ''];
    }

    public function reloads(): int
    {
        return count(array_filter($this->calls, static fn(array $a): bool => in_array('reload', $a, true)));
    }
}

$dir = sys_get_temp_dir() . '/ols-refresh-' . bin2hex(random_bytes(4));
mkdir($dir);
try {
    // Ignore list: added once next to an administrator's own lines, never twice, removed again without touching the rest.
    $file = "$dir/local/ignore_outdated_services";
    check(WebServerRefresh::ensureIgnored($file) === 'added', 'ignore list created');
    check(file_get_contents($file) === WebServerRefresh::MARKER . "\nols-cpanel\nols-cpanel-logs\n", 'ignore list holds marker and service');
    check(WebServerRefresh::ensureIgnored($file) === 'present', 'ignore list line not repeated');
    check(WebServerRefresh::removeIgnored($file) === 'removed' && !file_exists($file), 'file of the product only is removed');
    file_put_contents($file, "# admin\nexim");
    check(WebServerRefresh::ensureIgnored($file) === 'added', 'line added to an administrator file');
    check(file_get_contents($file) === "# admin\nexim\n" . WebServerRefresh::MARKER . "\nols-cpanel\nols-cpanel-logs\n", 'administrator lines kept');
    check(WebServerRefresh::removeIgnored($file) === 'removed' && file_get_contents($file) === "# admin\nexim\n", 'only the product line removed');
    check(WebServerRefresh::removeIgnored($file) === 'absent', 'nothing to remove twice');
    file_put_contents($file, "  ols-cpanel  \n");
    check(WebServerRefresh::ensureIgnored($file) === 'added', 'the missing service is added');
    check(file_get_contents($file) === "  ols-cpanel  \n" . WebServerRefresh::MARKER . "\nols-cpanel-logs\n", 'an existing line of the administrator counts');
    check(WebServerRefresh::ensureIgnored($file) === 'present', 'complete list left alone');
    unlink($file);
    symlink('/etc/passwd', $file);
    check(WebServerRefresh::ensureIgnored($file) === 'failed' && WebServerRefresh::removeIgnored($file) === 'absent', 'a link is never followed');
    unlink($file);

    // Maps: a deleted library or binary counts; shared memory and /dev/zero do not.
    check(WebServerRefresh::mapsOutdated("7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libssl.so.3.5.1 (deleted)\n"), 'deleted library is outdated');
    check(WebServerRefresh::mapsOutdated("5600-5601 r-xp 0 fd:00 1 /usr/local/lsws/bin/openlitespeed (deleted)"), 'deleted binary is outdated');
    check(!WebServerRefresh::mapsOutdated("7f00-7f01 rw-s 0 00:01 9 /dev/zero (deleted)\n7f02-7f03 rw-s 0 00:1a 3 /run/ols-cpanel/shm/x (deleted)"), 'shared memory is not');
    check(!WebServerRefresh::mapsOutdated("7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libc.so.6\n"), 'current library is not');

    // Pass: reload once when outdated, wait MIN_INTERVAL before another, nothing when current or stopped.
    $proc = "$dir/proc";
    mkdir("$proc/4242", 0755, true);
    file_put_contents("$proc/4242/maps", "7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libc.so.6 (deleted)\n");
    $state = "$dir/last";
    $runner = new RefreshRunner();
    $host = new Host($runner);
    $ignore = "$dir/ignore";
    $r = WebServerRefresh::pass($host, $state, $proc, 10_000, $ignore);
    check(($r['reload'] ?? null) === 'done' && $runner->reloads() === 1, 'outdated web server reloaded gracefully');
    check(!array_filter($runner->calls, static fn(array $a): bool => in_array('restart', $a, true) || in_array('stop', $a, true)), 'never stopped or restarted');
    $r = WebServerRefresh::pass($host, $state, $proc, 10_100, $ignore);
    check(($r['reload'] ?? null) === 'waiting' && $runner->reloads() === 1, 'no second reload within the interval');
    $r = WebServerRefresh::pass($host, $state, $proc, 10_000 + WebServerRefresh::MIN_INTERVAL, $ignore);
    check(($r['reload'] ?? null) === 'done' && $runner->reloads() === 2, 'reload again after the interval');
    file_put_contents("$proc/4242/maps", "7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libc.so.6\n");
    $r = WebServerRefresh::pass($host, $state, $proc, 50_000, $ignore);
    check($r['outdated'] === false && $runner->reloads() === 2, 'current web server left alone');
    $stopped = new RefreshRunner(active: false);
    $r = WebServerRefresh::pass(new Host($stopped), $state, $proc, 90_000, $ignore);
    check($r['outdated'] === false && $stopped->reloads() === 0, 'stopped web server (Apache serves) left alone');
    check(($r['ignored_by_cpanel'] ?? null) === 'present' && is_file($ignore), 'pass keeps the ignore line');
} finally {
    exec('rm -rf ' . escapeshellarg($dir));
}
echo "Web server refresh checks passed ($count).\n";
