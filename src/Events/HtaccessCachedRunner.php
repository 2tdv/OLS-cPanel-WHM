<?php
declare(strict_types=1);

namespace OlsCpanel\Events;

use OlsCpanel\Infrastructure\Process\CommandRunner;

/**
 * The compile's CommandRunner with the HtaccessCache in front: only the two commands of a tenant's .htaccess reading are
 * recognized, by their exact argv; any other command, and any variation of these two, goes to the inner runner unchanged.
 */
final class HtaccessCachedRunner implements CommandRunner
{
    private const RUNUSER = '/usr/sbin/runuser';
    private const ROOT_TEXT = '#^(/var/cpanel/userdata/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+|/opt/cpanel/[A-Za-z0-9._-]+/root/etc/php-fpm\.d/[A-Za-z0-9._-]+\.conf)$#D';
    private const ROOT_CERT = '#^/var/cpanel/ssl/apache_tls/[A-Za-z0-9._-]+/combined$#D';
    private const USER = '/^[a-z0-9][a-z0-9_-]{0,31}$/D';

    public function __construct(private readonly CommandRunner $inner, private readonly HtaccessCache $cache)
    {
    }

    public function run(string $name, array $argv, int $timeout): array
    {
        $user = count($argv) >= 5 && $argv[0] === self::RUNUSER && $argv[1] === '-u' && $argv[3] === '--'
            && preg_match(self::USER, $argv[2]) === 1 ? $argv[2] : null;
        if ($user === null) {
            if (count($argv) === 2 && $argv[0] === '/usr/bin/cat' && str_ends_with($argv[1], '/.htaccess')) {
                return $this->cache->rootReads[$argv[1]] ??= $this->inner->run($name, $argv, $timeout);
            }
            return $this->rootCommand($name, $argv, $timeout);
        }
        $rest = array_slice($argv, 4);
        if (count($rest) === 2 && $rest[0] === '/usr/bin/cat' && $this->cache->absent($user, $rest[1])) {
            return ['exit_code' => 1, 'stdout' => '', 'stderr' => "/usr/bin/cat: {$rest[1]}: No such file or directory\n"];
        }
        if (count($rest) === 2 && $rest[0] === '/usr/bin/cat' && str_ends_with($rest[1], '/.htaccess') && $this->cache->knows($user, $rest[1])) {
            $text = $this->cache->text($user, $rest[1]);
            if ($text !== null) {
                return ['exit_code' => 0, 'stdout' => $text, 'stderr' => ''];
            }
            ++$this->cache->reads;
            $read = $this->inner->run($name, $argv, $timeout);
            if ($read['exit_code'] === 0) {
                $this->cache->keep($user, $rest[1], $read['stdout']);
            }
            return $read;
        }
        if (count($rest) === 14 && $rest[0] === '/usr/bin/find' && $rest[1] === '-H' && $rest[3] === '-name' && $rest[4] === '.htaccess'
            && array_slice($rest, 5) === ['(', '-type', 'f', '-o', '-type', 'l', ')', '-printf', '%y%p\\0']) {
            $listed = $this->cache->listing($user, $rest[2]);
            if ($listed !== null) {
                return ['exit_code' => 0, 'stdout' => $listed, 'stderr' => ''];
            }
        }
        return $this->inner->run($name, $argv, $timeout);
    }

    /** The root-owned inputs the digest lists with metadata (account ""): userdata and PHP-FPM pool text, certificate presence. */
    private function rootCommand(string $name, array $argv, int $timeout): array
    {
        if (count($argv) === 2 && $argv[0] === '/usr/bin/cat' && preg_match(self::ROOT_TEXT, $argv[1]) === 1 && $this->cache->knows('', $argv[1])) {
            $text = $this->cache->text('', $argv[1]);
            if ($text !== null) {
                return ['exit_code' => 0, 'stdout' => $text, 'stderr' => ''];
            }
            ++$this->cache->reads;
            $read = $this->inner->run($name, $argv, $timeout);
            if ($read['exit_code'] === 0) {
                $this->cache->keep('', $argv[1], $read['stdout']);
            }
            return $read;
        }
        if (count($argv) === 3 && $argv[0] === '/usr/bin/test' && $argv[1] === '-f' && preg_match(self::ROOT_CERT, $argv[2]) === 1
            && $this->cache->knows('', $argv[2])) {
            return ['exit_code' => 0, 'stdout' => '', 'stderr' => ''];
        }
        return $this->inner->run($name, $argv, $timeout);
    }
}
