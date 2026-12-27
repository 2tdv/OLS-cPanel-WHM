<?php
declare(strict_types=1);

namespace OlsCpanel\Ols\Compiler;

use OlsCpanel\Cpanel\Discovery\HomePath;

/**
 * cPanel Application Manager applications (Passenger: Node.js, Python WSGI, Ruby Rack) served by OpenLiteSpeed's application
 * servers (CMP-01). Byte-equivalent to build/vm-qualification/app_servers.py (tests/compiler_equivalence.py, the compile replays).
 *
 * cPanel's Application Manager writes the Passenger directives of each registered application into the Apache includes of the
 * vhost (/etc/apache2/conf.d/userdata/{std,ssl}/2_4/<user>/<vhost>/*.conf). Those include files are what Apache runs, so they are
 * the input: the compile lists every file that mentions Passenger, reads those of the account's vhosts and reproduces each
 * application as an OLS `appserver` context, or keeps the whole vhost on Apache (the hybrid profile) with the reason. Nothing is
 * guessed: an unknown directive, an unreadable file, a missing interpreter or starter, or anything OLS cannot express is a reason.
 *
 * Both of cPanel's include shapes are read: bare directives (optionally in <IfModule>), and what Application Manager itself writes
 * (<Location "BaseURI"> with <IfModule mod_passenger.c>, then <Directory "AppRoot"> with only Allow from all, Options -MultiViews,
 * Options -Indexes, Require all granted), nothing looser. cPanel writes all three interpreter lines and no type or startup file,
 * so then the type is what Passenger's own autodetection of the application root finds (config.ru for Rack, passenger_wsgi.py for
 * Python WSGI, app.js for Node.js; the probes are account-side file checks); none found, or several, keeps the vhost on Apache.
 *
 * OLS runs the application as the owner of the vhost's document root (setUIDMode 2), which the compile requires to be the
 * account; its static root is the application's public/ directory, and its restart marker is tmp/restart.txt, the file
 * Application Manager's Restart button touches.
 */
final class AppServers
{
    public const INCLUDE_ROOT = '/etc/apache2/conf.d/userdata';
    public const LISTING = ['/usr/bin/grep', '-r', '-I', '-l', '-i', '-Z', '-e', 'passenger', '--', self::INCLUDE_ROOT];
    public const FCGI = '/usr/local/lsws/fcgi-bin';
    public const NODE_STARTER = self::FCGI . '/lsnode.js';
    public const NODE_ESM_STARTER = self::FCGI . '/lsnodesm.js';
    public const RACK_STARTER = self::FCGI . '/RackRunner.rb';
    public const WSGI_STARTER = self::FCGI . '/lswsgi';
    public const RUBY_CHECK = 'require "rack"; require "lsapi"';

    private const PATH = '/^\/[A-Za-z0-9._\/@+-]*$/D';
    private const URI = '/^\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/D';
    private const FILE = '/^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/D';
    private const ENV_NAME = '/^[A-Za-z_][A-Za-z0-9_]{0,127}$/D';
    private const ENV_VALUE = '/^(?:[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?)?$/D';
    private const ENV_FORBIDDEN = '$#{}`\\';
    private const RESERVED_ENV = '/^(?:(?:LSNODE_|LS_|LSAPI_|PASSENGER_).*|NODE_ENV|RACK_ENV|RAILS_ENV|WSGI_ENV|WSGI_ROOT|RAILS_ROOT|PYTHONPATH|HOME)$/D';
    private const RESERVED_URI = ['cgi-sys', 'cgi-bin', '.well-known', 'cpanelwebcall', 'mailman', 'pipermail', 'img-sys', 'java-sys',
        'bandwidth', 'sys_cpanel', 'Microsoft-Server-ActiveSync', 'controlpanel', 'cpanel', 'kpanel', 'securecontrolpanel', 'securecpanel',
        'securewhm', 'webmail', 'whm', 'autodiscover', 'Autodiscover'];
    private const INTERPRETER = [
        'node' => '/^(?:\/opt\/cpanel\/ea-nodejs[0-9]+\/bin\/node|\/usr(?:\/local)?\/bin\/node(?:js)?)$/D',
        'wsgi' => '/^(?:\/usr(?:\/local)?\/bin\/python[0-9.]*|\/opt\/alt\/python[0-9]+\/bin\/python[0-9.]*)$/D',
        'rack' => '/^(?:\/opt\/cpanel\/ea-ruby[0-9]+\/root\/usr\/bin\/ruby|\/usr(?:\/local)?\/bin\/ruby[0-9.]*)$/D',
    ];
    private const TYPE_ALIAS = ['nodejs' => 'node', 'python' => 'wsgi', 'ruby' => 'rack'];
    private const DEFAULT_STARTUP = ['node' => 'app.js', 'wsgi' => 'passenger_wsgi.py', 'rack' => 'config.ru'];
    private const STARTUP_TYPE = ['app.js' => 'node', 'passenger_wsgi.py' => 'wsgi', 'config.ru' => 'rack'];
    private const MODES = ['development' => 0, 'production' => 1, 'staging' => 2];
    private const MAX_CONNS = ['node' => 100, 'wsgi' => 6, 'rack' => 6];
    private const OLS_TYPE = ['node' => 'node', 'wsgi' => 'wsgi', 'rack' => 'rails'];
    private const SINGLE = ['passengerapproot' => 'root', 'passengerbaseuri' => 'uri', 'passengerapptype' => 'type',
        'passengerstartupfile' => 'startup', 'passengernodejs' => 'node', 'passengerpython' => 'python', 'passengerruby' => 'ruby',
        'passengerappenv' => 'mode'];
    private const IGNORED = ['passengerappgroupname'];
    private const INCLUDE_PATH = '/^\/etc\/apache2\/conf\.d\/userdata\/(std|ssl)\/2_4\/([^\/]+)\/([^\/]+)\/([^\/]+)$/D';
    private const USER_INCLUDE_PATH = '/^\/etc\/apache2\/conf\.d\/userdata\/(?:std|ssl)\/2_4\/([^\/]+)\/[^\/]+$/D';

    /**
     * The words of a directive's arguments, with Apache's double and single quotes; null when a quote is not closed.
     * @return list<string>|null
     */
    private static function tokens(string $rest): ?array
    {
        $out = [];
        $length = strlen($rest);
        for ($i = 0; $i < $length;) {
            if ($rest[$i] === ' ' || $rest[$i] === "\t") {
                ++$i;
                continue;
            }
            if ($rest[$i] === '"' || $rest[$i] === "'") {
                $end = strpos($rest, $rest[$i], $i + 1);
                if ($end === false) {
                    return null;
                }
                $out[] = substr($rest, $i + 1, $end - $i - 1);
                $i = $end + 1;
                continue;
            }
            $end = $i;
            while ($end < $length && $rest[$end] !== ' ' && $rest[$end] !== "\t") {
                ++$end;
            }
            $out[] = substr($rest, $i, $end - $i);
            $i = $end;
        }
        return $out;
    }

    /**
     * One Passenger include: its groups (an application each; a new one starts at each <Location> and at each PassengerAppRoot
     * after the first), the SetEnv lines (the vhost's, they reach every application) and the problems.
     *
     * Two shapes are understood. The plain one is bare directives, optionally inside <IfModule ...passenger...>. cPanel's own
     * (Application Manager) is exactly: <Location "BaseURI"> with a nested <IfModule mod_passenger.c> holding the directives, then
     * <Directory "AppRoot"> holding only `Allow from all`, `Options -MultiViews`, `Options -Indexes` (or both on one line) and
     * `Require all granted`. Environment variables of an application are a `<IfModule mod_env.c>` directly inside its Location,
     * holding only SetEnv lines; they belong to that application (SetEnv elsewhere is the vhost's and reaches every application).
     * The Location argument must equal the group's PassengerBaseURI and the Directory argument its
     * PassengerAppRoot; any other section, any other line in a Directory and any unbalanced section is a problem.
     * @return array{0:list<array<string,mixed>>, 1:list<array{0:string,1:string}>, 2:list<string>}
     */
    public static function parse(string $text): array
    {
        $groups = $env = $problems = [];
        $current = [];
        $stack = [];
        $location = null;
        $armed = false;
        $options = [];
        foreach (preg_split('/\r\n|\n|\r/', $text) as $raw) {
            $line = trim($raw, " \t");
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if ($line[0] === '<') {
                if (preg_match('/^<\/(IfModule|Location|Directory)>$/Di', $line, $m)) {
                    $kind = strtolower($m[1]);
                    $popped = array_pop($stack);
                    if ($popped !== $kind && !($kind === 'ifmodule' && $popped === 'envmodule')) {
                        $problems[] = 'unbalanced section ' . substr($line, 0, 60);
                    } elseif ($kind === 'location') {
                        if (($current['uri'] ?? null) !== $location) {
                            $problems[] = 'Location ' . self::quote((string) $location) . ' is not the PassengerBaseURI of its application';
                        }
                        $location = null;
                        $armed = true;
                    }
                } elseif (preg_match('/^<IfModule[ \t]+mod_env\.c>$/Di', $line) && $stack !== [] && end($stack) === 'location') {
                    $stack[] = 'envmodule';
                } elseif (preg_match('/^<IfModule(?:[ \t]+[^<>]*passenger[^<>]*)?>$/Di', $line)) {
                    if ($stack !== [] && end($stack) === 'directory') {
                        $problems[] = 'unsupported section ' . substr($line, 0, 60);
                    } else {
                        $stack[] = 'ifmodule';
                    }
                } elseif (preg_match('/^<(Location|Directory)[ \t]+([^<>]+)>$/Di', $line, $m)) {
                    $kind = strtolower($m[1]);
                    $words = self::tokens($m[2]);
                    if ($stack !== [] || $words === null || count($words) !== 1) {
                        $problems[] = 'unsupported section ' . substr($line, 0, 60);
                        continue;
                    }
                    $stack[] = $kind;
                    if ($kind === 'location') {
                        if ($current !== []) {
                            $groups[] = $current;
                        }
                        $current = [];
                        $location = $words[0];
                        $armed = false;
                        $options = [];
                    } else {
                        if (!$armed || ($current['root'] ?? null) !== $words[0]) {
                            $problems[] = 'Directory ' . self::quote($words[0]) . ' is not the PassengerAppRoot of the preceding Location';
                        }
                        $armed = false;
                    }
                } else {
                    $problems[] = 'unsupported section ' . substr($line, 0, 60);
                }
                continue;
            }
            preg_match('/^([^ \t]+)[ \t]*(.*)$/D', $line, $m);
            [$name, $rest] = [$m[1], $m[2]];
            $words = self::tokens($rest);
            $key = strtolower($name);
            if ($stack !== [] && end($stack) === 'envmodule') {
                if ($key === 'setenv' && $words !== null && count($words) === 2) {
                    $set = array_values(array_filter($current['setenv'] ?? [], static fn(array $e): bool => $e[0] !== $words[0]));
                    $set[] = [$words[0], $words[1]];
                    $current['setenv'] = $set;
                } else {
                    $problems[] = "$name is not supported in a mod_env section";
                }
                continue;
            }
            if ($stack !== [] && end($stack) === 'directory') {
                $ok = $words !== null && match ($key) {
                    'allow' => $words === ['from', 'all'],
                    'require' => $words === ['all', 'granted'],
                    'options' => $words !== [] && array_diff($words, ['-MultiViews', '-Indexes']) === []
                        && count(array_unique($words)) === count($words) && array_intersect($words, $options) === [],
                    default => false,
                };
                if ($ok && $key === 'options') {
                    array_push($options, ...$words);
                }
                if (!$ok) {
                    $problems[] = "$name is not supported in a Directory section";
                }
                continue;
            }
            if ($words === null) {
                $problems[] = "$name: unbalanced quotes";
            } elseif (in_array($key, self::IGNORED, true)) {
                continue;
            } elseif (isset(self::SINGLE[$key])) {
                if (count($words) !== 1) {
                    $problems[] = "$name needs exactly one value";
                    continue;
                }
                $field = self::SINGLE[$key];
                if ($field === 'root' && isset($current['root'])) {
                    $groups[] = $current;
                    $current = [];
                }
                $current[$field] = $words[0];
            } elseif ($key === 'passengerenabled' && $words === ['on']) {
                continue;
            } elseif ($key === 'setenv' && count($words) === 2) {
                $env = array_values(array_filter($env, static fn(array $e): bool => $e[0] !== $words[0]));
                $env[] = [$words[0], $words[1]];
            } elseif (str_starts_with($key, 'passenger')) {
                $problems[] = "$name is not supported";
            } else {
                $problems[] = "$name is not a Passenger directive";
            }
        }
        if ($stack !== []) {
            $problems[] = 'unbalanced section: ' . count($stack) . ' not closed';
        }
        if ($current !== []) {
            $groups[] = $current;
        }
        return [$groups, $env, $problems];
    }

    /**
     * The application a group describes.
     * @param array<string,mixed> $group
     * @param list<array{0:string,1:string}> $env
     * @param callable(string):list<string> $present which of the startup files Passenger autodetects (config.ru, passenger_wsgi.py,
     *        app.js) are regular files of the account in the application root; asked only when the type is otherwise unknown
     * @return array{0:array<string,mixed>|null, 1:string}
     */
    private static function normalize(array $group, string $user, array $env, callable $present): array
    {
        $root = $group['root'] ?? '';
        if (!preg_match(self::PATH, $root) || str_contains($root, '//') || array_intersect(explode('/', $root), ['.', '..']) !== []) {
            return [null, 'application root ' . self::quote($root) . ' is not a plain absolute path'];
        }
        $root = rtrim($root, '/');
        $home = HomePath::homeOf($root, $user);
        if ($home === null || $root === $home) {
            return [null, "application root $root is not below the account's home"];
        }
        $uri = $group['uri'] ?? '';
        if ($uri === '' || $uri === '/') {
            return [null, 'an application on the site\'s root URI cannot be reproduced'];
        }
        $uri = rtrim($uri, '/');
        if (!preg_match(self::URI, $uri) || in_array(explode('/', $uri)[1], self::RESERVED_URI, true)) {
            return [null, 'base URI ' . self::quote($uri) . ' is not supported'];
        }
        $kind = $group['type'] ?? null;
        // RV-72: cPanel 11.138.0.37 and later write the names of its own interface (nodejs, python, ruby); Passenger takes both.
        $kind = is_string($kind) ? (self::TYPE_ALIAS[$kind] ?? $kind) : $kind;
        if ($kind === null) {
            $listed = [];
            foreach (['node' => 'node', 'wsgi' => 'python', 'rack' => 'ruby'] as $k => $field) {
                if (isset($group[$field])) {
                    $listed[] = $k;
                }
            }
            if (count($listed) === 1) {
                $kind = $listed[0];
            } elseif (isset($group['startup'])) {
                $kind = self::STARTUP_TYPE[$group['startup']] ?? null;
            } elseif (count($listed) > 1) {
                // Several interpreters and no hint: what Passenger's autodetection finds in the application root decides, and
                // only when it finds exactly one (which of several it would take is not something to rely on).
                $found = $present($root);
                if (count($found) !== 1) {
                    return [null, $found === []
                        ? "application type cannot be detected: none of config.ru, passenger_wsgi.py, app.js is a file of the account in $root"
                        : "application type is ambiguous: $root has " . implode(' and ', $found)];
                }
                $kind = self::STARTUP_TYPE[$found[0]];
                if (!isset($group[['node' => 'node', 'wsgi' => 'python', 'rack' => 'ruby'][$kind]])) {
                    return [null, "the detected $kind application has no interpreter line"];
                }
            }
        }
        if (!is_string($kind) || !isset(self::DEFAULT_STARTUP[$kind])) {
            return [null, 'application type ' . self::quote(substr((string) ($group['type'] ?? 'None'), 0, 40)) . ' is not supported'];
        }
        $startup = $group['startup'] ?? self::DEFAULT_STARTUP[$kind];
        if (!preg_match(self::FILE, $startup) || in_array('..', explode('/', $startup), true) || ($kind === 'rack' && $startup !== 'config.ru')) {
            return [null, 'startup file ' . self::quote($startup) . ' is not supported'];
        }
        $field = ['node' => 'node', 'wsgi' => 'python', 'rack' => 'ruby'][$kind];
        $binary = $group[$field] ?? '';
        if (!preg_match(self::INTERPRETER[$kind], $binary)) {
            return [null, "the $field interpreter " . self::quote($binary) . ' is not a system interpreter the product knows'];
        }
        $mode = $group['mode'] ?? 'production';
        if (!isset(self::MODES[$mode])) {
            return [null, 'environment ' . self::quote(substr($mode, 0, 40)) . ' is not supported'];
        }
        $names = [];
        $own = $group['setenv'] ?? [];
        $own_names = array_column($own, 0);
        $env = [...array_filter($env, static fn(array $e): bool => !in_array($e[0], $own_names, true)), ...$own];
        foreach ($env as [$name, $value]) {
            if (!preg_match(self::ENV_NAME, $name) || preg_match(self::RESERVED_ENV, $name) || !preg_match(self::ENV_VALUE, $value)
                || strpbrk($value, self::ENV_FORBIDDEN) !== false) {
                return [null, 'environment variable ' . self::quote(substr($name, 0, 40)) . ' cannot be passed on'];
            }
            $names[] = "$name=$value";
        }
        return [['uri' => $uri, 'root' => $root, 'type' => $kind, 'startup' => $startup, 'binary' => $binary, 'mode' => $mode, 'env' => $names, 'home' => $home], ''];
    }

    /** A value quoted in a reason (no escaping; the lab twin does the same). */
    private static function quote(string $text): string
    {
        return "'" . substr($text, 0, 80) . "'";
    }

    /**
     * Which Passenger include files belong to which vhost: [{vhost: {scheme: [path]}}, {user: reason}, reason for every vhost or null].
     * Files of an account OLS does not serve are none of our business; a file that is not of the shape one vhost's include has (or
     * a vhost the account does not have) is a reason for the account, and one outside any account for every vhost.
     * @param list<string> $files
     * @param array<string,string> $tenants cPanel user => main domain
     * @param array<string,array<string,mixed>> $plan
     * @return array{0:array<string,array<string,list<string>>>, 1:array<string,string>, 2:?string}
     */
    public static function attribute(array $files, array $tenants, array $plan): array
    {
        $byVhost = $byUser = [];
        $everyone = null;
        sort($files, SORT_STRING);
        foreach ($files as $path) {
            if (preg_match(self::INCLUDE_PATH, $path, $m)) {
                [, $scheme, $user, $domain] = $m;
                if (!isset($tenants[$user])) {
                    continue;
                }
                if (isset($plan[$domain]) && $plan[$domain]['user'] === $user) {
                    $byVhost[$domain][$scheme][] = $path;
                } else {
                    $byUser[$user] = "Passenger include $path belongs to no vhost of the account";
                }
                continue;
            }
            if (preg_match(self::USER_INCLUDE_PATH, $path, $m)) {
                if (isset($tenants[$m[1]])) {
                    $byUser[$m[1]] = "Passenger include $path applies to every vhost of the account";
                }
                continue;
            }
            $everyone = "Passenger include $path applies to every vhost";
        }
        return [$byVhost, $byUser, $everyone];
    }

    /**
     * The applications of one vhost and the reasons it must stay on Apache (non-empty reasons: no applications).
     * @param callable(string,list<string>):array{exit_code:int,stdout:string} $step
     * @param array<string,mixed> $v the vhost model
     * @param array<string,list<string>> $files scheme => include paths
     * @return array{0:list<array<string,mixed>>, 1:list<string>}
     */
    public static function resolve(callable $step, string $name, array $v, array $files, string $access): array
    {
        $user = (string) $v['user'];
        $reasons = [];
        $seen = [];
        foreach (['std', 'ssl'] as $scheme) {
            $seen[$scheme] = [];
            foreach ($files[$scheme] ?? [] as $path) {
                $read = $step('passenger-include', ['/usr/bin/cat', $path]);
                if ($read['exit_code'] !== 0) {
                    $reasons[] = "Passenger include $path is unreadable";
                    continue;
                }
                [$groups, $env, $problems] = self::parse($read['stdout']);
                array_push($reasons, ...array_map(static fn(string $p): string => "$path: $p", $problems));
                $seen[$scheme][] = [$groups, $env];
            }
        }
        if (($files['std'] ?? []) === [] || ($files['ssl'] ?? []) === []) {
            $reasons[] = 'the Passenger includes are not the same for http and https';
        }
        if ($reasons !== []) {
            return [[], $reasons];
        }
        $detect = static function (string $root) use ($step, $user): array {
            $found = [];
            foreach (array_keys(self::STARTUP_TYPE) as $file) {
                $probe = $step('app-detect', ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-P', $root . '/' . $file,
                    '-maxdepth', '0', '-type', 'f', '-readable', '-printf', '%u\\0']);
                if ($probe['exit_code'] === 0 && $probe['stdout'] === $user . "\0") {
                    $found[] = $file;
                }
            }
            return $found;
        };
        $normalized = [];
        foreach ($seen as $scheme => $parsed) {
            $normalized[$scheme] = [];
            foreach ($parsed as [$groups, $env]) {
                foreach ($groups as $group) {
                    [$app, $problem] = self::normalize($group, $user, $env, $detect);
                    if ($app === null) {
                        $reasons[] = $problem;
                    } else {
                        $normalized[$scheme][] = $app;
                    }
                }
            }
        }
        if ($reasons !== []) {
            return [[], array_values(array_unique($reasons))];
        }
        $byUri = static function (array $apps): array {
            usort($apps, static fn(array $a, array $b): int => strcmp($a['uri'], $b['uri']));
            return $apps;
        };
        if ($byUri($normalized['std']) != $byUri($normalized['ssl'])) {
            return [[], ['the Passenger includes are not the same for http and https']];
        }
        $apps = $byUri($normalized['ssl']);
        $uris = array_column($apps, 'uri');
        if ($apps === []) {
            return [[], ['Passenger include without an application']];
        }
        foreach ($uris as $a) {
            foreach ($uris as $b) {
                if (str_starts_with($b, $a . '/')) {
                    return [[], ["the applications' base URIs overlap"]];
                }
            }
        }
        if (count(array_unique($uris)) !== count($uris)) {
            return [[], ["the applications' base URIs overlap"]];
        }
        if (str_contains($access, 'RewriteRule')) {
            $why = self::rewriteProof($step, $user, $access, (string) $v['docroot'], $apps);
            if ($why !== null) {
                return [[], ["the site's .htaccess rewrite rules may apply to the application's URIs ($why)"]];
            }
        }
        $owned = $step('app-docroot-' . $name, ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-P', (string) $v['docroot'],
            '-maxdepth', '0', '-type', 'd', '-readable', '-printf', '%u\\0']);
        if ($owned['exit_code'] !== 0 || $owned['stdout'] !== $user . "\0") {
            return [[], ["the document root is not a directory of the account (the application would not run as $user)"]];
        }
        foreach ($apps as $i => $app) {
            $apps[$i]['stderr'] = self::stderrLog($name, $app);
            array_push($reasons, ...self::check($step, $user, $apps[$i]));
        }
        return $reasons !== [] ? [[], array_values(array_unique($reasons))] : [$apps, []];
    }

    /**
     * RV-69: why the site's translated rewrite rules cannot be shown to miss every application URI (null: shown). OLS runs the
     * vhost's rewrite rules, selects the longest matching context, then runs the rules of the nearest context at or above it
     * that has any rewrite setting (HttpSession::processContextRewrite climbs from the application context to the document
     * root's "/" context), so the "/" rules do run for the application's URIs; Apache applies a document root's .htaccess to
     * every URI below the document root whatever Passenger serves. Both agree only when no rule can match, and that is proven
     * only for a "/" context whose every RewriteRule is anchored on a literal prefix that cannot start the application's path.
     * Fail closed: the application root inside the document root, a link at the application's URI below the document root, a
     * vhost-level rewrite block, a context with rewrite settings on or below the application's URI path, a regex context with
     * rules, or a rule that cannot be read.
     * @param callable(string,list<string>):array{exit_code:int,stdout:string} $step
     * @param list<array<string,mixed>> $apps
     */
    private static function rewriteProof(callable $step, string $user, string $access, string $docroot, array $apps): ?string
    {
        $docroot = rtrim($docroot, '/');
        $contexts = [];
        $parsed = 0;
        $current = null;
        $end = null;
        foreach (explode("\n", $access) as $line) {
            if ($end !== null) {
                if ($line === $end) {
                    $end = null;
                } elseif ($current !== null && preg_match('/^\s*RewriteRule\s+(.*)$/D', $line, $m)) {
                    $contexts[$current]['rules'][] = $m[1];
                    $parsed++;
                }
                continue;
            }
            if ($current === null) {
                if (preg_match('/^context (.+) \{$/D', $line, $m)) {
                    $current = $m[1];
                    $contexts[$current] ??= ['rules' => [], 'rewrite' => false];
                } elseif (preg_match('/^rewrite\s+\{$/D', $line)) {
                    return 'vhost-level rewrite rules';
                }
                continue;
            }
            if ($line === '}') {
                $current = null;
                continue;
            }
            if (preg_match('/^\s*rewrite\s+\{$/D', $line)) {
                $contexts[$current]['rewrite'] = true;
            }
            if (preg_match('/<<<(END_\w+)$/D', $line, $m)) {
                $end = $m[1];
            }
        }
        if ($parsed !== substr_count($access, 'RewriteRule')) {
            return 'a rewrite rule outside a context';
        }
        foreach ($apps as $app) {
            $uri = (string) $app['uri'];
            $root = rtrim((string) $app['root'], '/');
            if (str_starts_with($root . '/', $docroot . '/')) {
                return "the application root $root is inside the document root";
            }
            $path = ltrim($uri, '/');
            foreach ($contexts as $name => $c) {
                if ($c['rules'] === [] && !$c['rewrite']) {
                    continue;
                }
                if (str_starts_with($name, 'exp:')) {
                    if ($c['rules'] !== []) {
                        return 'rules in a regular-expression context';
                    }
                    continue;
                }
                $dir = rtrim($name, '/') . '/';
                if ($dir !== '/' && (str_starts_with($uri . '/', $dir) || str_starts_with($dir, $uri . '/'))) {
                    return "a .htaccess with rewrite settings on the path of $uri";
                }
                if ($dir !== '/') {
                    continue;
                }
                foreach ($c['rules'] as $rule) {
                    $literal = self::literalPrefix(self::rulePattern($rule));
                    if ($literal === null || self::mayStartWith($literal, $path)) {
                        return 'RewriteRule ' . substr($rule, 0, 60) . ' can match ' . $uri;
                    }
                }
            }
            // Below the document root every directory on the application's URI must be a real directory (not a link, which
            // would hide a .htaccess the translation did not read); an absent one is fine (find -P, exit 1).
            $walk = $docroot;
            foreach (explode('/', $path) as $part) {
                $walk .= '/' . $part;
                $dir = $step('app-uri-dir', ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-P', $walk, '-maxdepth', '0',
                    '-type', 'd', '-readable', '-printf', '%u\\0']);
                if ($dir['exit_code'] === 0 && $dir['stdout'] !== $user . "\0") {
                    return "$walk is not a plain directory of the account";
                }
            }
        }
        return null;
    }

    /** The pattern argument of a RewriteRule line (quoted or with backslash-escaped blanks), null when it cannot be read. */
    private static function rulePattern(string $rest): ?string
    {
        $n = strlen($rest);
        $out = '';
        if ($n > 0 && $rest[0] === '"') {
            for ($i = 1; $i < $n; $i++) {
                if ($rest[$i] === '\\' && $i + 1 < $n && $rest[$i + 1] === '"') {
                    $out .= '"';
                    $i++;
                } elseif ($rest[$i] === '"') {
                    return $out;
                } else {
                    $out .= $rest[$i];
                }
            }
            return null;
        }
        for ($i = 0; $i < $n; $i++) {
            if ($rest[$i] === '\\' && $i + 1 < $n) {
                $out .= $rest[$i] . $rest[$i + 1];
                $i++;
            } elseif ($rest[$i] === ' ' || $rest[$i] === "\t") {
                break;
            } else {
                $out .= $rest[$i];
            }
        }
        return $out;
    }

    /**
     * The literal text every match of the pattern starts with: the pattern must begin with "^", have no alternation outside a
     * group and balanced groups. A literal followed by ?, * or { is optional and dropped. Null: nothing can be shown ("!"
     * negation, no anchor, unreadable).
     */
    private static function literalPrefix(?string $p): ?string
    {
        if ($p === null || $p === '' || $p[0] !== '^') {
            return null;
        }
        $n = strlen($p);
        $depth = 0;
        for ($i = 1; $i < $n; $i++) {
            $c = $p[$i];
            if ($c === '\\') {
                $i++;
            } elseif ($c === '[') {
                $i++;
                if ($i < $n && $p[$i] === '^') {
                    $i++;
                }
                if ($i < $n && $p[$i] === ']') {
                    $i++;
                }
                while ($i < $n && $p[$i] !== ']') {
                    $i += $p[$i] === '\\' ? 2 : 1;
                }
                if ($i >= $n) {
                    return null;
                }
            } elseif ($c === '(') {
                $depth++;
            } elseif ($c === ')') {
                if (--$depth < 0) {
                    return null;
                }
            } elseif ($c === '|' && $depth === 0) {
                return null;
            }
        }
        if ($depth !== 0) {
            return null;
        }
        $literal = '';
        for ($i = 1; $i < $n; $i++) {
            $c = $p[$i];
            if ($c === '\\') {
                if ($i + 1 >= $n || ctype_alnum($p[$i + 1])) {
                    break;
                }
                $literal .= $p[++$i];
            } elseif (str_contains('.[](){}*+?|$^', $c)) {
                break;
            } else {
                $literal .= $c;
            }
        }
        if ($literal !== '' && $i < $n && str_contains('?*{', $p[$i])) {
            $literal = substr($literal, 0, -1);
        }
        return $literal;
    }

    /**
     * Whether a path "a/b" or "a/b/..." (also with a leading "/", as a rule may see it) can start with the literal, compared
     * without case (fail closed).
     */
    private static function mayStartWith(string $literal, string $path): bool
    {
        $l = strtolower($literal);
        foreach ([strtolower($path), '/' . strtolower($path)] as $c) {
            if (strlen($l) <= strlen($c) ? str_starts_with($c, $l) : str_starts_with($l, $c . '/')) {
                return true;
            }
        }
        return false;
    }

    /**
     * The file the application's stderr goes to: OLS defaults it to <approot>/log/stderr.log, which lscgid cannot open when the
     * directory is missing (nothing creates it), so the application would never start. It goes to the account's own logs directory
     * instead. The name is the vhost and the base URI with '/' as '+' ('+' occurs in neither), so no two applications share a file.
     * @param array<string,mixed> $app
     */
    public static function stderrLog(string $vhost, array $app): string
    {
        return $app['home'] . '/logs/ols-app-' . $vhost . str_replace('/', '+', $app['uri']) . '.stderr.log';
    }

    /**
     * Why OLS cannot run this application as the account (empty: it can). The files are examined as the account.
     * @param callable(string,list<string>):array{exit_code:int,stdout:string} $step
     * @param array<string,mixed> $app
     * @return list<string>
     */
    private static function check(callable $step, string $user, array $app): array
    {
        $reasons = [];
        $kind = $app['type'];
        $asUser = ['/usr/sbin/runuser', '-u', $user, '--', '/usr/bin/find', '-P'];
        foreach ([['root', 'root', $app['root'], 'd'], ['startup', 'startup file', $app['root'] . '/' . $app['startup'], 'f']] as [$step_name, $label, $path, $shape]) {
            $found = $step('app-' . $step_name, [...$asUser, $path, '-maxdepth', '0', '-type', $shape, '-readable', '-printf', '%u\\0']);
            if ($found['exit_code'] !== 0 || $found['stdout'] !== $user . "\0") {
                $reasons[] = "application $label $path is not a readable " . ($shape === 'd' ? 'directory' : 'file') . ' of the account';
            }
        }
        $logs = $step('app-logs', [...$asUser, $app['home'] . '/logs', '-maxdepth', '0', '-type', 'd', '-readable', '-writable', '-printf', '%u\\0']);
        if ($logs['exit_code'] !== 0 || $logs['stdout'] !== $user . "\0") {
            $reasons[] = "the account's logs directory {$app['home']}/logs (for the application's stderr) is not a writable directory of the account";
        } elseif (!preg_match('/^\/[A-Za-z0-9._\/@+-]+$/D', $app['stderr']) || strlen($app['stderr']) > 200) {
            $reasons[] = 'the application stderr log path is not a safe path';
        }
        if ($step('app-binary', ['/usr/bin/test', '-x', $app['binary']])['exit_code'] !== 0) {
            $reasons[] = "interpreter {$app['binary']} is not installed";
        }
        $starter = match ($kind) {
            'node' => str_ends_with($app['startup'], '.mjs') ? self::NODE_ESM_STARTER : self::NODE_STARTER,
            'rack' => self::RACK_STARTER,
            default => self::WSGI_STARTER,
        };
        if ($step('app-starter', ['/usr/bin/test', '-f', $starter])['exit_code'] !== 0) {
            $reasons[] = "OpenLiteSpeed's $kind starter $starter is not installed";
        } elseif ($kind === 'wsgi') {
            // lswsgi is a compiled program linked to one libpython (the system Python); the program file is read, and its
            // dynamic section names the library: it must be the library of the application's Python version.
            $program = $step('app-lswsgi', ['/usr/bin/cat', self::WSGI_STARTER])['stdout'];
            $version = preg_match('/^\/usr(?:\/local)?\/bin\/python(\d+\.\d+)$/D', $app['binary'], $found) ? $found[1] : null;
            if ($version === null || !str_starts_with($program, "\x7fELF")
                || !preg_match('/libpython' . preg_quote($version, '/') . 'm?\.so/', $program)) {
                $reasons[] = "lswsgi is not built for the application's Python {$app['binary']}";
            }
        } elseif ($kind === 'rack') {
            $loaded = $step('app-ruby-gems', ['/usr/sbin/runuser', '-u', $user, '--', $app['binary'], '-e', self::RUBY_CHECK]);
            if ($loaded['exit_code'] !== 0) {
                $reasons[] = "ruby {$app['binary']} cannot load the rack and lsapi gems as the account";
            }
        }
        return $reasons;
    }

    /**
     * The appserver contexts of a vhost, appended to its configuration.
     * @param list<array<string,mixed>> $apps
     */
    public static function render(array $apps): string
    {
        $out = '';
        foreach ($apps as $a) {
            $kind = $a['type'];
            $out .= "context {$a['uri']}/ {\n  type                    appserver\n  location                {$a['root']}/\n"
                . '  binPath                 ' . ($kind !== 'wsgi' ? $a['binary'] : self::WSGI_STARTER) . "\n"
                . '  appType                 ' . self::OLS_TYPE[$kind] . "\n  startupFile             {$a['startup']}\n"
                . '  maxConns                ' . self::MAX_CONNS[$kind] . "\n  appserverEnv            " . self::MODES[$a['mode']] . "\n"
                . "  env                     LS_STDERR_LOG={$a['stderr']}\n"
                . "  env                     PASSENGER_APP_ENV={$a['mode']}\n"
                . ($kind === 'rack' ? "  env                     RACK_ENV={$a['mode']}\n" : '');
            foreach ($a['env'] as $e) {
                $out .= "  env                     $e\n";
            }
            $out .= "}\n";
        }
        return $out;
    }

    /**
     * @param list<array<string,mixed>> $apps
     * @return list<array<string,mixed>>
     */
    public static function summary(array $apps): array
    {
        return array_map(static fn(array $a): array => array_intersect_key($a, array_flip(['uri', 'type', 'root', 'startup', 'binary', 'mode'])), $apps);
    }
}
