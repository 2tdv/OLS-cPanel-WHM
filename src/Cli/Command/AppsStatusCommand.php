<?php
declare(strict_types=1);

namespace OlsCpanel\Cli\Command;

use OlsCpanel\Cli\Application;
use OlsCpanel\Cli\Arguments;
use OlsCpanel\Cli\Command;
use OlsCpanel\Cli\EngineContext;
use OlsCpanel\Cli\Output;
use OlsCpanel\Cli\UsageError;
use OlsCpanel\Ols\Compiler\ApplicationReport;

/**
 * `apps status [--user=U]` (CMP-01 follow-up; root): the Application Manager applications of the active generation and whether
 * OpenLiteSpeed serves each, or why the vhost stays on Apache. Read-only; it reads summary.json only. The plugins' "Applications"
 * pages read the same summary in the broker.
 */
final class AppsStatusCommand implements Command
{
    public function __construct(private readonly EngineContext $context)
    {
    }

    public function words(): array
    {
        return ['apps', 'status'];
    }

    public function summary(): string
    {
        return 'Application Manager applications: served by OpenLiteSpeed or kept on Apache and why, --user=U (root)';
    }

    public function run(array $argv, Output $out): int
    {
        $arguments = new Arguments($argv, [], ['user']);
        $user = $arguments->value('user');
        if ($user !== null && !preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/D', $user)) {
            throw new UsageError('--user must be an account name');
        }
        $this->context->root();
        $store = $this->context->store();
        $generation = $store->pointer();
        $summary = $generation === null ? null : $store->summary($generation);
        $out->result(['active_generation' => $generation, 'user' => $user,
            'apps' => is_array($summary) ? ApplicationReport::rows($summary, $user) : []]);
        return Application::EXIT_OK;
    }
}
