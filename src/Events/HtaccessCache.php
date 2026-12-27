<?php
declare(strict_types=1);

namespace OlsCpanel\Events;

use OlsCpanel\Infrastructure\Process\CommandRunner;

/**
 * CMP-02: reuse of the tenants' .htaccess text between two compiles of the long-running reconciler, so that one edited file
 * costs one read instead of a read of every file of every account.
 *
 * The InputDigest pass that precedes a compile already lists every .htaccess with its metadata (type, inode, size, mtime,
 * ctime; one `find` as the tenant per document root and per ancestor directory). It hands each listing to observe(); the
 * compile's own commands then go through wrap():
 *  - the compile's listing of a document root (`find -H ROOT -name .htaccess ... -printf %y%p\0`) is answered from the
 *    digest's listing of the same root, in the same order, instead of a second `find`;
 *  - `cat <path>` as the tenant is answered from memory when the path's metadata key of the digest equals the key under which
 *    the text was read; otherwise the real read runs (as the tenant, through the same runner) and the text is kept.
 * Nothing else is touched: every other command passes through, and the compile's output is byte-identical to a compile
 * without the cache.
 *
 * Safety rules:
 *  - memory only: nothing survives a restart, the first compile after one reads everything;
 *  - an entry is used only with a key from a listing taken within FRESH seconds (the digest of the same pass); an older or
 *    missing key means a real read;
 *  - a listing that failed is never recorded, and every digest starts by forgetting the previous listings;
 *  - the texts are kept per account: the text of one account is never offered to another, and a path is looked up only
 *    below a listing the same account's own digest produced;
 *  - the root-owned .htaccess above the homes ("/", "/home": read as root, not covered by the digest) is read once per pass
 *    instead of once per vhost (the compile of one pass is one point in time);
 *  - the same for cPanel's own root-owned inputs that the digest lists with the same metadata (the per-domain userdata files and
 *    the PHP-FPM pool files read with `cat`, and `test -f` of a certificate's combined file: answered true only when the
 *    listing found a regular file there; anything else is a real command);
 *  - an ancestor directory whose listing had no .htaccess is answered as absent (exit 1, no text) for the rest of the pass;
 *  - only regular files (`%y` = f) get a key; a symlinked .htaccess (`l`) is never read or cached here (the compile turns it
 *    into a blocker, exactly as before). The cache itself never opens a file: every read is the compile's own `cat` as the
 *    tenant. The ancestor listing is `find -L` (a link to a file is listed as that file, as the compile's `cat` reads it); a
 *    retargeted link is another inode, so its key differs;
 *  - a file whose mtime or ctime is within RACY seconds of its listing is read but not kept (a change in the same clock tick
 *    would leave the key equal); a failed read is never kept; a file over MAX_FILE bytes is never kept;
 *  - when the kept text exceeds MAX_BYTES everything is dropped.
 */
final class HtaccessCache
{
    public const FRESH = 30.0;
    public const RACY = 2.0;
    public const MAX_FILE = 1048576;
    public const MAX_BYTES = 33554432;

    /** @var array<string,array<string,array{time:float, raw:list<array{string,string}>}>> account => "root" => listing */
    private array $lists = [];
    /** @var array<string,array<string,array{key:string, time:float, racy:bool}>> account => path => metadata key of the newest listing */
    private array $keys = [];
    /** @var array<string,array<string,array{key:string, text:string}>> account => path => text read under that key */
    private array $texts = [];
    /** @var array<string,array<string,float>> account => ancestor .htaccess path => time of the listing that found no such file */
    private array $absent = [];
    /** @var array<string,array{exit_code:int, stdout:string, stderr?:string}> root-owned .htaccess read (as root) during this pass */
    public array $rootReads = [];
    private int $bytes = 0;
    /** @var \Closure():float */
    private \Closure $clock;
    /** Counters since construction: texts answered from memory, real reads, listings answered from a digest. */
    public int $hits = 0;
    public int $reads = 0;
    public int $listsServed = 0;

    public function __construct(?\Closure $clock = null)
    {
        $this->clock = $clock ?? static fn(): float => microtime(true);
    }

    /** A new digest pass starts: the listings of the previous one are forgotten (the kept texts are checked by key). */
    public function begin(): void
    {
        $this->lists = [];
        $this->keys = [];
        $this->absent = [];
        $this->rootReads = [];
    }

    /**
     * One successful digest listing: kind "H" (-H, a document root), "L" (-L, one ancestor directory) or "R" (cPanel's own files:
     * the account is "", only the keys are recorded; the compile's reads of userdata, PHP-FPM pools and certificates), the records as `find`
     * printed them (`%y %i %s %T@ %C@ %p` NUL-terminated). A record that does not parse drops the whole listing (never a guess).
     */
    public function observe(string $account, string $kind, string $directory, string $stdout): void
    {
        $time = ($this->clock)();
        $raw = $keys = [];
        foreach (explode("\0", $stdout) as $record) {
            if ($record === '') {
                continue;
            }
            $fields = explode(' ', $record, 6);
            if (count($fields) !== 6 || strlen($fields[0]) !== 1 || !ctype_digit($fields[1]) || !ctype_digit($fields[2])
                || preg_match('/^\d+(\.\d+)?$/D', $fields[3]) !== 1 || preg_match('/^\d+(\.\d+)?$/D', $fields[4]) !== 1 || $fields[5] === '') {
                return;
            }
            $raw[] = [$fields[0], $fields[5]];
            if ($fields[0] === 'f') {
                $racy = $time - max((float) $fields[3], (float) $fields[4]) < self::RACY;
                $keys[$fields[5]] = ['key' => "{$fields[1]} {$fields[2]} {$fields[3]} {$fields[4]}", 'time' => $time, 'racy' => $racy];
            }
        }
        if ($kind === 'L' && !in_array("$directory/.htaccess", array_column($raw, 1), true)) {
            $this->absent[$account]["$directory/.htaccess"] = $time;
        }
        if ($kind === 'H') {
            $this->lists[$account][$directory] = ['time' => $time, 'raw' => $raw];
        }
        foreach ($keys as $path => $entry) {
            $this->keys[$account][$path] = $entry;
        }
    }

    /** Forgets everything (any doubt). */
    public function clear(): void
    {
        $this->lists = $this->keys = $this->texts = $this->absent = [];
        $this->bytes = 0;
    }

    /** The compile's listing of a document root, from the digest's listing of it, or null (run the real `find`). */
    public function listing(string $account, string $root): ?string
    {
        $list = $this->lists[$account][$root] ?? null;
        if ($list === null || ($this->clock)() - $list['time'] > self::FRESH) {
            return null;
        }
        $out = '';
        foreach ($list['raw'] as [$type, $path]) {
            $out .= $type . $path . "\0";
        }
        ++$this->listsServed;
        return $out;
    }

    /** Whether a path has a current key (a regular file in a listing of this pass). */
    public function knows(string $account, string $path): bool
    {
        $known = $this->keys[$account][$path] ?? null;
        return $known !== null && ($this->clock)() - $known['time'] <= self::FRESH;
    }

    /**
     * Whether the ancestor directory's listing of this pass (`find -L DIR -maxdepth 1 -name .htaccess`, exit 0) found no such
     * entry: the compile's `cat` of it can only fail with "no such file", which is what it is told.
     */
    public function absent(string $account, string $path): bool
    {
        $time = $this->absent[$account][$path] ?? null;
        return $time !== null && ($this->clock)() - $time <= self::FRESH;
    }

    /** The kept text of $path when its digest key is current and equal; null otherwise. */
    public function text(string $account, string $path): ?string
    {
        $known = $this->keys[$account][$path] ?? null;
        $kept = $this->texts[$account][$path] ?? null;
        if ($known === null || $kept === null || ($this->clock)() - $known['time'] > self::FRESH || $kept['key'] !== $known['key']) {
            return null;
        }
        ++$this->hits;
        return $kept['text'];
    }

    /** Keeps the text a real read returned, under the path's current digest key (when it has one and it is safe to keep). */
    public function keep(string $account, string $path, string $text): void
    {
        $known = $this->keys[$account][$path] ?? null;
        $old = strlen($this->texts[$account][$path]['text'] ?? '');
        if ($known === null || $known['racy'] || ($this->clock)() - $known['time'] > self::FRESH || strlen($text) > self::MAX_FILE) {
            $this->bytes -= $old;
            unset($this->texts[$account][$path]);
            return;
        }
        if ($this->bytes - $old + strlen($text) > self::MAX_BYTES) {
            $this->clear();
            return;
        }
        $this->bytes += strlen($text) - $old;
        $this->texts[$account][$path] = ['key' => $known['key'], 'text' => $text];
    }

    /** The compile's runner: this cache in front of $inner. */
    public function wrap(CommandRunner $inner): CommandRunner
    {
        return new HtaccessCachedRunner($inner, $this);
    }
}
