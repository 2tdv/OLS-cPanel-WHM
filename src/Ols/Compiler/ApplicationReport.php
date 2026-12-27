<?php
declare(strict_types=1);

namespace OlsCpanel\Ols\Compiler;

/**
 * The Application Manager applications of a generation summary and whether OpenLiteSpeed serves them (CMP-01 follow-up).
 * Read-only, from summary.json alone: `apps` (vhost to the applications served natively: uri, type, root) and `hybrid_reasons`
 * (vhost to the reasons it stays on Apache; the ones that start with "Passenger application: " are about applications).
 * A vhost kept on Apache has no per-application list (the compile stops at the first reason), so it is one row without a
 * base URI. The WHM and cPanel plugins read the same summary in the broker (panel/summary.rs, `admin.apps`, `tenant.apps`);
 * both must give the same rows.
 */
final class ApplicationReport
{
    public const REASON_PREFIX = 'Passenger application: ';
    public const TYPES = ['node' => 'nodejs', 'wsgi' => 'python', 'rack' => 'ruby'];

    /**
     * @param array<string,mixed> $summary the active generation's summary.json
     * @return list<array{user:string,domain:string,uri:?string,type:?string,root:?string,served:bool,reason:?string}>
     */
    public static function rows(array $summary, ?string $user = null): array
    {
        $vhosts = is_array($summary['vhosts'] ?? null) ? $summary['vhosts'] : [];
        $owner = static fn(string $name): string => is_string($vhosts[$name]['user'] ?? null) ? $vhosts[$name]['user'] : '';
        $rows = [];
        foreach (is_array($summary['apps'] ?? null) ? $summary['apps'] : [] as $name => $apps) {
            foreach (is_array($apps) ? $apps : [] as $app) {
                if (!is_array($app) || !is_string($app['uri'] ?? null)) {
                    continue;
                }
                $rows[] = ['user' => $owner((string) $name), 'domain' => (string) $name, 'uri' => $app['uri'],
                    'type' => self::TYPES[$app['type'] ?? ''] ?? null, 'root' => is_string($app['root'] ?? null) ? $app['root'] : null,
                    'served' => true, 'reason' => null];
            }
        }
        foreach (is_array($summary['hybrid_reasons'] ?? null) ? $summary['hybrid_reasons'] : [] as $name => $reasons) {
            $mine = array_values(array_filter(is_array($reasons) ? $reasons : [],
                static fn(mixed $r): bool => is_string($r) && str_starts_with($r, self::REASON_PREFIX)));
            if ($mine !== []) {
                $rows[] = ['user' => $owner((string) $name), 'domain' => (string) $name, 'uri' => null, 'type' => null, 'root' => null,
                    'served' => false, 'reason' => implode('; ', array_map(static fn(string $r): string => substr($r, strlen(self::REASON_PREFIX)), $mine))];
            }
        }
        if ($user !== null) {
            $rows = array_values(array_filter($rows, static fn(array $r): bool => $r['user'] === $user));
        }
        usort($rows, static fn(array $a, array $b): int => [$a['user'], $a['domain'], (string) $a['uri']] <=> [$b['user'], $b['domain'], (string) $b['uri']]);
        return $rows;
    }
}
