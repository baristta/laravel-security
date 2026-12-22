<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Illuminate\Console\Command;

final class CheckEnvironment extends Command
{
    protected $signature = 'security:check {expected : Expected public deployment environment}';

    protected $description = 'Check effective environment and debug mode before deployment';

    public function handle(): int
    {
        $expected = $this->argument('expected');
        if (! trim($expected) || in_array(strtolower(trim($expected)), ['testing', 'local'], true)
            || config('app.env') !== $expected || config('app.debug') !== false) {
            $this->error('Deployment blocked: verify app.env and app.debug.');

            return self::FAILURE;
        }
        $this->info('Environment matches and debug is disabled.');

        return self::SUCCESS;
    }
}
