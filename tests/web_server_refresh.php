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

    /** @var array<string,string> MainPID by unit */
    public array $pids = [];
    public string $units = '';
    public bool $listFails = false;

    public function __construct(private string $pid = '4242', private bool $active = true)
    {
    }

    public function restarts(): array
    {
        return array_values(array_map(static fn(array $a): string => end($a),
            array_filter($this->calls, static fn(array $a): bool => in_array('restart', $a, true))));
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        $this->calls[] = $argv;
        if (in_array('is-active', $argv, true)) {
            return ['exit_code' => $this->active ? 0 : 3, 'stdout' => $this->active ? "active\n" : "inactive\n"];
        }
        if (in_array('MainPID', $argv, true)) {
            return ['exit_code' => 0, 'stdout' => ($this->pids[end($argv)] ?? $this->pid) . "\n"];
        }
        if (in_array('list-units', $argv, true)) {
            return ['exit_code' => $this->listFails ? 1 : 0, 'stdout' => $this->units];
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
    check(file_get_contents($file) === WebServerRefresh::MARKER . "\nols-cpanel\nols-cpanel-logs\n", 'an existing product line is taken over, not repeated');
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

    // RV-78: running object cache instances are listed for cPanel; one outdated instance is restarted per pass, only while idle.
    $idle = static fn(): ?array => [0.3, 2];
    $busy = static fn(): ?array => [5.0, 2];
    $cache = new RefreshRunner();
    $cache->units = "ols-cpanel-objcache@alice.service loaded active running OLS-cPanel object cache (Valkey) for alice\n"
        . "ols-cpanel-objcache@bob.service loaded active running OLS-cPanel object cache (Valkey) for bob\n";
    $cache->pids = ['ols-cpanel.service' => '4242', 'ols-cpanel-objcache@alice.service' => '5001', 'ols-cpanel-objcache@bob.service' => '5002'];
    mkdir("$proc/5001");
    mkdir("$proc/5002");
    file_put_contents("$proc/5001/maps", "7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libssl.so.3 (deleted)\n");
    file_put_contents("$proc/5002/maps", "7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libssl.so.3 (deleted)\n");
    $list = "$dir/ignore-objcache";
    file_put_contents($list, "# admin\nexim\n");
    $r = WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_000, $list, $busy);
    check(file_get_contents($list) === "# admin\nexim\n" . WebServerRefresh::MARKER
        . "\nols-cpanel\nols-cpanel-logs\nols-cpanel-objcache@alice\nols-cpanel-objcache@bob\n", 'running instances listed for cPanel');
    check(($r['objcache'] ?? null) === 'alice waiting' && $cache->restarts() === [], 'no instance restarted while the host is busy');
    $r = WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_060, $list, $idle);
    check(($r['objcache'] ?? null) === 'alice restarted' && $cache->restarts() === ['ols-cpanel-objcache@alice.service'], 'one outdated instance per pass when idle');
    file_put_contents("$proc/5001/maps", "7f00-7f01 r-xp 0 fd:00 1 /usr/lib64/libssl.so.3\n");
    $r = WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_120, $list, $idle);
    check(($r['objcache'] ?? null) === 'bob restarted' && count($cache->restarts()) === 2, 'the next pass takes the next one');
    file_put_contents("$proc/5002/maps", "");
    $r = WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_180, $list, $idle);
    check(!isset($r['objcache']) && count($cache->restarts()) === 2, 'current instances left alone');
    $cache->units = "ols-cpanel-objcache@alice.service loaded active running x\n";
    WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_240, $list, $idle);
    check(file_get_contents($list) === "# admin\nexim\n" . WebServerRefresh::MARKER . "\nols-cpanel\nols-cpanel-logs\nols-cpanel-objcache@alice\n",
        'a stopped instance is dropped from the list');
    $cache->listFails = true;
    check(WebServerRefresh::pass(new Host($cache), "$dir/last2", $proc, 200_300, $list, $idle)['ignored_by_cpanel'] === 'present'
        && str_contains(file_get_contents($list), 'objcache@alice'), 'an unreadable unit list leaves the instance lines as they are');
    check(WebServerRefresh::removeIgnored($list) === 'removed' && file_get_contents($list) === "# admin\nexim\n", 'uninstall removes the instance lines too');
} finally {
    exec('rm -rf ' . escapeshellarg($dir));
}
echo "Web server refresh checks passed ($count).\n";
