<?php
declare(strict_types=1);

// CMP-02: the reconciler's .htaccess text cache (src/Events/HtaccessCache.php, HtaccessCachedRunner.php).
// Unchanged files are not read again, a changed inode, size, mtime or ctime is, a symlink is never read or cached, the
// compile's output is byte-identical with the cache cold and warm, and one account never sees another's text.
require dirname(__DIR__) . '/src/bootstrap.php';

use OlsCpanel\Events\HtaccessCache;
use OlsCpanel\Events\InputDigest;
use OlsCpanel\Deployment\Profile;
use OlsCpanel\Infrastructure\Process\CommandRunner;
use OlsCpanel\Ols\Compiler\ServerConfigurationBuilder;

$count = 0;
function check(bool $condition, string $name): void
{
    global $count;
    if (!$condition) {
        throw new RuntimeException('FAIL: ' . $name);
    }
    ++$count;
    echo "PASS: $name\n";
}

/** A host's .htaccess files for the cache: answers the digest's and the compile's find and cat from memory, counting every command. */
final class FakeHost implements CommandRunner
{
    /** @var array<string,array<string,array{type:string, inode:int, size:int, mtime:string, ctime:string, text:string}>> user => path => file */
    public array $files = [];
    /** @var list<string> */
    public array $log = [];

    public function put(string $user, string $path, string $text, string $type = 'f', int $inode = 100, string $mtime = '1000.5', string $ctime = '1000.5'): void
    {
        $this->files[$user][$path] = ['type' => $type, 'inode' => $inode, 'size' => strlen($text), 'mtime' => $mtime, 'ctime' => $ctime, 'text' => $text];
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        if ($argv[0] !== '/usr/sbin/runuser') {
            $this->log[] = 'root:' . implode(' ', $argv);
            return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
        }
        $user = $argv[2];
        $rest = array_slice($argv, 4);
        if (count($rest) < 2) {
            $this->log[] = "$user:short";
            return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
        }
        $this->log[] = "$user:" . $rest[0] . ':' . ($rest[0] === '/usr/bin/cat' ? $rest[1] : end($rest));
        if ($rest[0] === '/usr/bin/cat') {
            $file = $this->files[$user][$rest[1]] ?? null;
            // A symlink would be followed by cat: the test host fails the read of a link so a follow is visible.
            return $file === null || $file['type'] !== 'f' ? ['exit_code' => 1, 'stdout' => '', 'stderr' => 'cat'] : ['exit_code' => 0, 'stdout' => $file['text'], 'stderr' => ''];
        }
        $root = $rest[2];
        $out = '';
        foreach ($this->files[$user] ?? [] as $path => $f) {
            if (str_starts_with($path, "$root/") || ($rest[1] === '-L' && dirname($path) === $root)) {
                $out .= str_ends_with(end($rest), '%y%p\\0') ? $f['type'] . $path . "\0"
                    : "{$f['type']} {$f['inode']} {$f['size']} {$f['mtime']} {$f['ctime']} $path\0";
            }
        }
        return ['exit_code' => 0, 'stdout' => $out, 'stderr' => ''];
    }

    public function reads(): int
    {
        return count(array_filter($this->log, static fn(string $l): bool => str_contains($l, ':/usr/bin/cat:')));
    }

    public function finds(): int
    {
        return count(array_filter($this->log, static fn(string $l): bool => str_contains($l, ':/usr/bin/find:')));
    }
}

const STAT = '%y %i %s %T@ %C@ %p\\0';
function digest_list(HtaccessCache $cache, FakeHost $host, string $user, string $root): void
{
    $r = $host->run('d', ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-H', $root, '-name', '.htaccess', '(', '-type', 'f', '-o', '-type', 'l', ')', '-printf', STAT], 60);
    $cache->observe($user, 'H', $root, $r['stdout']);
}
function compile_list(CommandRunner $runner, string $user, string $root): array
{
    return $runner->run('l', ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-H', $root, '-name', '.htaccess', '(', '-type', 'f', '-o', '-type', 'l', ')', '-printf', '%y%p\\0'], 60);
}
function compile_cat(CommandRunner $runner, string $user, string $path): array
{
    return $runner->run('r', ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/cat', $path], 60);
}

$now = 100000.0;
$clock = static function () use (&$now): float {
    return $now;
};
$home = '/home/olscpa/public_html';

/** @return array{0:HtaccessCache, 1:FakeHost, 2:CommandRunner} a host with three files, one digest pass and one compile that read them */
$warm = static function () use ($clock, $home): array {
    $cache = new HtaccessCache($clock);
    $host = new FakeHost();
    $host->put('olscpa', "$home/.htaccess", "Options -Indexes\n", 'f', 11);
    $host->put('olscpa', "$home/a/.htaccess", "Require all denied\n", 'f', 12);
    $host->put('olscpa', "$home/b/.htaccess", "Deny from all\n", 'f', 13);
    $runner = $cache->wrap($host);
    $cache->begin();
    digest_list($cache, $host, 'olscpa', $home);
    foreach (["$home/.htaccess", "$home/a/.htaccess", "$home/b/.htaccess"] as $path) {
        compile_cat($runner, 'olscpa', $path);
    }
    return [$cache, $host, $runner];
};

// --- unchanged files are not read again ---------------------------------------------------------------
[$cache, $host, $runner] = $warm();
check($host->reads() === 3, 'the first compile reads every file once');
$host->log = [];
$cache->begin();
digest_list($cache, $host, 'olscpa', $home);
$listed = compile_list($runner, 'olscpa', $home);
$texts = array_map(static fn(string $p): string => compile_cat($runner, 'olscpa', $p)['stdout'], ["$home/.htaccess", "$home/a/.htaccess", "$home/b/.htaccess"]);
check($host->reads() === 0, 'a second compile with unchanged files reads none');
check($host->finds() === 1, 'the compile\'s own listing is answered from the digest (only the digest found)');
check($texts === ["Options -Indexes\n", "Require all denied\n", "Deny from all\n"], 'the reused text is the text');
check($listed === $host->run('x', ['/usr/sbin/runuser', '-u', 'olscpa', '--', '/usr/bin/find', '-H', $home, '-name', '.htaccess', '(', '-type', 'f', '-o', '-type', 'l', ')', '-printf', '%y%p\\0'], 60),
    'the derived listing equals the real one, in the same order');

// --- a changed inode, size, mtime or ctime is read ----------------------------------------------------
foreach (['inode' => static fn(array $f): array => [...$f, 'inode' => $f['inode'] + 1], 'size' => static fn(array $f): array => [...$f, 'size' => $f['size'] + 1],
    'mtime' => static fn(array $f): array => [...$f, 'mtime' => '1001.5'], 'ctime' => static fn(array $f): array => [...$f, 'ctime' => '1001.5']] as $field => $change) {
    [$cache, $host, $runner] = $warm();
    $host->files['olscpa']["$home/a/.htaccess"] = $change($host->files['olscpa']["$home/a/.htaccess"]);
    $host->files['olscpa']["$home/a/.htaccess"]['text'] = "Changed $field\n";
    $host->log = [];
    $cache->begin();
    digest_list($cache, $host, 'olscpa', $home);
    $text = compile_cat($runner, 'olscpa', "$home/a/.htaccess")['stdout'];
    compile_cat($runner, 'olscpa', "$home/b/.htaccess");
    check($text === "Changed $field\n" && $host->reads() === 1, "a changed $field is read again, the other file is not");
}

// --- a file changed in the last seconds is not kept ----------------------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$host->put('olscpa', "$home/.htaccess", "fresh\n", 'f', 11, '99999.5', '99999.5');
$runner = $cache->wrap($host);
for ($i = 0; $i < 2; ++$i) {
    $cache->begin();
    digest_list($cache, $host, 'olscpa', $home);
    compile_cat($runner, 'olscpa', "$home/.htaccess");
}
check($host->reads() === 2, 'a file whose ctime is within two seconds of the listing is read every time (same-tick change)');

// --- a symlink is never followed, read or cached --------------------------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$host->put('olscpa', "$home/.htaccess", "ok\n", 'f', 11);
$host->put('olscpa', "$home/link/.htaccess", "secret of another account\n", 'l', 14);
$runner = $cache->wrap($host);
$cache->begin();
digest_list($cache, $host, 'olscpa', $home);
$listed = compile_list($runner, 'olscpa', $home)['stdout'];
check(str_contains($listed, "l$home/link/.htaccess\0") && str_contains($listed, "f$home/.htaccess\0"), 'the derived listing still reports the symlink as a link');
$first = compile_cat($runner, 'olscpa', "$home/link/.htaccess");
$second = compile_cat($runner, 'olscpa', "$home/link/.htaccess");
check($first['exit_code'] === 1 && $second['exit_code'] === 1 && $host->reads() === 2 && !$cache->knows('olscpa', "$home/link/.htaccess"),
    'a symlink has no key, is never answered from memory and its text is never kept');
// A path that was a file and is now a link is read again (and fails), never answered from memory.
[$cache, $host, $runner] = $warm();
$host->put('olscpa', "$home/a/.htaccess", "Require all denied\n", 'l', 12);
$cache->begin();
digest_list($cache, $host, 'olscpa', $home);
check(compile_cat($runner, 'olscpa', "$home/a/.htaccess")['exit_code'] === 1, 'a file replaced by a symlink is not served from memory');

// --- no leak between accounts ---------------------------------------------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$host->put('olscpa', '/home/shared/.htaccess', "text of a\n", 'f', 21);
$host->put('olscpb', '/home/shared/.htaccess', "text of b\n", 'f', 21);
$runner = $cache->wrap($host);
$cache->begin();
$cache->observe('olscpa', 'H', '/home/shared', "f 21 10 1000.5 1000.5 /home/shared/.htaccess\0");
$cache->observe('olscpb', 'H', '/home/shared', "f 21 10 1000.5 1000.5 /home/shared/.htaccess\0");
check(compile_cat($runner, 'olscpa', '/home/shared/.htaccess')['stdout'] === "text of a\n", 'account a reads its text');
check(compile_cat($runner, 'olscpb', '/home/shared/.htaccess')['stdout'] === "text of b\n", 'account b with the same path and key gets its own text');
check(compile_cat($runner, 'olscpa', '/home/shared/.htaccess')['stdout'] === "text of a\n" && $host->reads() === 2, 'each account is then served its own kept text');
check(compile_cat($runner, 'olscpc', '/home/shared/.htaccess')['exit_code'] === 1 && $host->reads() === 3, 'an account without a listing is never served another account\'s text');
check(compile_list($runner, 'olscpc', '/home/shared')['stdout'] === '', 'and never another account\'s listing');

// --- an ancestor without a file is answered as absent from the digest's listing ---------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$host->put('olscpa', "$home/.htaccess", "x\n", 'f', 11);
$runner = $cache->wrap($host);
$cache->begin();
$cache->observe('olscpa', 'L', '/home/olscpa', '');
$cache->observe('olscpa', 'L', $home, "f 11 2 1000.5 1000.5 $home/.htaccess\0");
check(compile_cat($runner, 'olscpa', '/home/olscpa/.htaccess')['exit_code'] === 1 && $host->log === [], 'an ancestor directory listed without a .htaccess is absent without a command');
check(compile_cat($runner, 'olscpa', "$home/.htaccess")['exit_code'] === 0 && $host->reads() === 1, 'a listed ancestor file is read');
check(compile_cat($runner, 'olscpb', '/home/olscpa/.htaccess')['exit_code'] === 1 && $host->reads() === 2, 'absence of one account\'s listing says nothing for another account');
$cache->begin();
compile_cat($runner, 'olscpa', '/home/olscpa/.htaccess');
check($host->reads() === 3, 'the absence is forgotten by the next digest pass');

// --- cPanel's root-owned inputs, by the digest's metadata -------------------------------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$runner = $cache->wrap($host);
$ud = '/var/cpanel/userdata/olscpa/site.test';
$cache->begin();
$cache->observe('', 'R', '', "f 5 10 1000.5 1000.5 $ud\0f 6 10 1000.5 1000.5 /var/cpanel/ssl/apache_tls/site.test/combined\0");
$runner->run('u', ['/usr/bin/cat', $ud], 60);
$runner->run('u', ['/usr/bin/cat', $ud], 60);
check(count($host->log) === 1, 'a userdata file with an unchanged key is read once');
$cache->begin();
$cache->observe('', 'R', '', "f 5 11 1000.5 1000.5 $ud\0");
$runner->run('u', ['/usr/bin/cat', $ud], 60);
check(count($host->log) === 2, 'a changed size of a userdata file is read again');
$cache->begin();
$cache->observe('', 'R', '', "f 5 11 1000.5 1000.5 $ud\0f 6 10 1000.5 1000.5 /var/cpanel/ssl/apache_tls/site.test/combined\0");
$before = count($host->log);
check($runner->run('t', ['/usr/bin/test', '-f', '/var/cpanel/ssl/apache_tls/site.test/combined'], 60)['exit_code'] === 0 && count($host->log) === $before,
    'a certificate in the listing is present without a command');
$runner->run('t', ['/usr/bin/test', '-f', '/var/cpanel/ssl/apache_tls/other.test/combined'], 60);
check(count($host->log) === $before + 1, 'a certificate not in the listing is checked by the real command (absence is never claimed)');
$runner->run('t', ['/usr/sbin/runuser', '-u', 'olscpa', '--', '/usr/bin/cat', $ud], 60);
check(count($host->log) === $before + 2, 'a tenant never gets a root-owned file from the cache');

// --- doubt invalidates -------------------------------------------------------------------------------------
[$cache, $host, $runner] = $warm();
$now += HtaccessCache::FRESH + 1;
$host->log = [];
compile_cat($runner, 'olscpa', "$home/a/.htaccess");
check($host->reads() === 1, 'a key older than the freshness window means a real read');
[$cache, $host, $runner] = $warm();
$cache->begin();
$host->log = [];
compile_cat($runner, 'olscpa', "$home/a/.htaccess");
check($host->reads() === 1, 'a new digest pass without a listing means a real read');
[$cache, $host, $runner] = $warm();
$cache->begin();
$cache->observe('olscpa', 'H', $home, "f 11 x 1000.5 1000.5 $home/.htaccess\0");
$host->log = [];
compile_cat($runner, 'olscpa', "$home/.htaccess");
check($host->reads() === 1 && compile_list($runner, 'olscpa', $home)['stdout'] === "f$home/.htaccess\0f$home/a/.htaccess\0f$home/b/.htaccess\0",
    'a listing that does not parse is dropped: real read and real find');
[$cache, $host, $runner] = $warm();
$cache->clear();
$cache->begin();
digest_list($cache, $host, 'olscpa', $home);
$host->log = [];
compile_cat($runner, 'olscpa', "$home/a/.htaccess");
check($host->reads() === 1, 'a cleared cache reads again');

// --- other commands pass through unchanged -------------------------------------------------------------------
[$cache, $host, $runner] = $warm();
$host->log = [];
$runner->run('x', ['/usr/sbin/runuser', '-u', 'olscpa', '--', '/usr/bin/cat', "$home/a/.htaccess", 'extra'], 60);
$runner->run('x', ['/usr/bin/cat', "$home/a/.htaccess"], 60);
check(count($host->log) === 2, 'a changed argv and a read not as the tenant reach the real runner');

// --- the digest feeds the cache; output identical with the cache cold and warm -----------------------------------
$fixture = json_decode(file_get_contents(__DIR__ . '/Fixtures/lab-snapshot/compile-production.json'), true, 64, JSON_THROW_ON_ERROR);
$template = file_get_contents(dirname(__DIR__) . '/build/vm-qualification/ols-lab/ownership_httpd_config.conf');
final class Replay implements CommandRunner
{
    /** @var array<string,array{exit_code:int, stdout:string}> */
    private array $calls = [];
    public int $htaccessCommands = 0;
    public int $commands = 0;
    /** @var list<string> */
    public array $htaccessNames = [];

    public function __construct(array $calls)
    {
        foreach ($calls as $call) {
            $this->calls[json_encode($call['argv'], JSON_UNESCAPED_SLASHES)] = ['exit_code' => $call['exit_code'], 'stdout' => $call['stdout']];
        }
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        ++$this->commands;
        if (str_starts_with($name, 'htaccess-')) {
            ++$this->htaccessCommands;
            $this->htaccessNames[] = preg_replace('/-[^-]*\.example\.test$/D', '', $name);
        }
        $key = json_encode($argv, JSON_UNESCAPED_SLASHES);
        return $this->calls[$key] ?? throw new LogicException("unrecorded command ($name): $key");
    }
}
$tenants = ['olscpa' => 'olstest1.example.test', 'olscpb' => 'olstest2.example.test'];
$build = static fn(CommandRunner $r): array => (new ServerConfigurationBuilder($r, $tenants, $template, '/var/lib/ols-cpanel-lab/logs', null, null, null, null, null, null,
    null, null, null, http3: true, http3Off: []))->compile();
$plain = new Replay($fixture['calls']);
$reference = $build($plain);
// The digest's listings of the recorded files (every f record of a recorded listing, inode from the path's hash, old times).
$cache = new HtaccessCache($clock);
$replay = new Replay($fixture['calls']);
$cached = $cache->wrap($replay);
$cold = $build($cached);
check($cold === $reference, 'the compile output with a cold cache (nothing listed) equals the compile without a cache');
check($replay->htaccessCommands <= $plain->htaccessCommands && $replay->htaccessCommands > $plain->htaccessCommands - 11, 'a cold cache reads and lists as before, except the repeated root-owned reads');
$digestPass = static function () use ($cache, $fixture): void {
    $cache->begin();
    $perUser = [];
    foreach ($fixture['calls'] as $call) {
        if (str_starts_with($call['name'], 'htaccess-list-') && $call['exit_code'] === 0) {
            $user = $call['argv'][2];
            $root = $call['argv'][6];
            $stdout = '';
            foreach (array_filter(explode("\0", $call['stdout'])) as $record) {
                $stdout .= substr($record, 0, 1) . ' ' . (crc32($record) & 0xffffff) . ' 10 1000.5 1000.5 ' . substr($record, 1) . "\0";
            }
            $cache->observe($user, 'H', $root, $stdout);
            $perUser[$user][$root] = true;
        }
    }
    // The digest's listing of cPanel's files (account ""): the recorded userdata and PHP-FPM pool files, and the certificates present.
    foreach ($fixture['calls'] as $call) {
        $argv = $call['argv'];
        $path = $argv[0] === '/usr/bin/cat' ? ($argv[1] ?? '') : ($argv[0] === '/usr/bin/test' && $call['exit_code'] === 0 ? $argv[2] : '');
        if ($call['exit_code'] === 0 && (str_starts_with($path, '/var/cpanel/userdata/') || str_contains($path, '/php-fpm.d/') || str_starts_with($path, '/var/cpanel/ssl/'))) {
            $cache->observe('', 'R', '', "f " . (crc32($path) & 0xffffff) . " 10 1000.5 1000.5 $path\0");
        }
    }
    // The digest's ancestor listings (-L, one directory): a recorded cat that succeeded is a listed file, one that failed an absent one.
    foreach ($fixture['calls'] as $call) {
        $argv = $call['argv'];
        if (str_starts_with($call['name'], 'htaccess-ancestor-') && count($argv) === 6 && $argv[0] === '/usr/sbin/runuser') {
            $dir = dirname($argv[5]);
            $cache->observe($argv[2], 'L', $dir, $call['exit_code'] === 0 ? "f 7 10 1000.5 1000.5 {$argv[5]}\0" : '');
        }
    }
};
$digestPass();
$replay->htaccessCommands = 0;
$first = $build($cached);
$firstCommands = $replay->htaccessCommands;
$digestPass();
$replay->htaccessCommands = 0;
$second = $build($cached);
check($first === $reference && $second === $reference, 'the compile output with the cache listed and warm is byte-identical to the compile without a cache');
check($firstCommands < $plain->htaccessCommands, "the first listed compile already saves commands ($firstCommands of {$plain->htaccessCommands}: the listings and the repeated reads)");
$replay->htaccessNames = [];
$replay->commands = 0;
$digestPass();
$build($cached);
check($replay->htaccessNames === ['htaccess-ancestor', 'htaccess-ancestor'], 'a warm compile makes only the two root-owned reads (' . count($replay->htaccessNames) . ' of ' . $plain->htaccessCommands . ' .htaccess commands)');
check($replay->commands <= $plain->commands - 40, "a warm compile makes {$replay->commands} commands of {$plain->commands} (userdata, pool and certificate checks reused too)");
$cache->begin();
$host = new FakeHost();
$runner = $cache->wrap($host);
$runner->run('a', ['/usr/bin/cat', '/home/.htaccess'], 60);
$runner->run('a', ['/usr/bin/cat', '/home/.htaccess'], 60);
check(count($host->log) === 1, 'the root-owned .htaccess above the homes is read once per pass');
$cache->begin();
$runner->run('a', ['/usr/bin/cat', '/home/.htaccess'], 60);
check(count($host->log) === 2, 'and again in the next pass');
check(json_encode($second) === json_encode($reference), 'the serialized output is identical');

// --- the digest hands its listings to the cache --------------------------------------------------------------------
$cache = new HtaccessCache($clock);
$host = new FakeHost();
$host->put('olscpa', "$home/.htaccess", "x\n", 'f', 11);
$dir = sys_get_temp_dir() . '/ols-htc-' . bin2hex(random_bytes(4));
mkdir($dir);
file_put_contents("$dir/t", 't');
$digestRunner = new class($host) implements CommandRunner {
    public function __construct(private FakeHost $host)
    {
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        if (str_starts_with($name, 'input-htaccess-') || str_starts_with($name, 'input-ancestor-')) {
            return $this->host->run($name, $argv, $timeout);
        }
        if ($name === 'input-userdatadomains') {
            return ['exit_code' => 0, 'stdout' => "olstest1.example.test: olscpa==root==main==olstest1.example.test=={$GLOBALS['home']}==1.2.3.4:80==1.2.3.4:443==x==y==ea-php83\n", 'stderr' => ''];
        }
        return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
    }
};
(new InputDigest($digestRunner, ["$dir/t"], "$dir/demand.json", cache: $cache))->digest(new Profile(true, null), 1);
check($cache->knows('olscpa', "$home/.htaccess") && $cache->listing('olscpa', $home) === "f$home/.htaccess\0",
    'InputDigest::digest records the document root listing it took');
unlink("$dir/t");
@rmdir($dir);

echo "OK: $count checks\n";
