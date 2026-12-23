<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Illuminate\Console\Command;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Support\Facades\Vite;
use InvalidArgumentException;
use TypeError;

final class CheckEnvironment extends Command
{
    protected $signature = 'security:check {expected : Expected public deployment environment}
        {--strict : Treat rollout warnings as deployment failures}
        {--external-hsts : Confirm that HTTPS responses receive HSTS upstream}';

    protected $description = 'Check effective environment, security policies and deployment settings';

    private static function isDevelopmentHost(string $url): bool
    {
        $host = rtrim(strtolower((string) parse_url($url, PHP_URL_HOST)), '.');

        return in_array($host, ['localhost', '127.0.0.1', '[::1]'], true)
            || str_ends_with($host, '.test') || str_ends_with($host, '.localhost');
    }

    public function handle(): int
    {
        $expected = $this->argument('expected');
        $failures = [];
        $warnings = [];
        if (! trim($expected) || in_array(strtolower(trim($expected)), ['testing', 'local'], true)
            || config('app.env') !== $expected || config('app.debug') !== false) {
            $failures[] = 'Verify app.env and disable app.debug.';
        }

        $options = config('laravel-security');
        try {
            $hsts = ResponsePolicy::hsts($options);
            if ($hsts === null) {
                if (! $this->option('external-hsts')) {
                    $warnings[] = 'HSTS is disabled in Laravel. Verify the upstream header before using --external-hsts.';
                }
            } elseif (str_starts_with($hsts, 'max-age=0')) {
                $failures[] = 'HSTS max-age=0 clears the browser policy.';
            } elseif ((int) substr($hsts, 8) < 31536000) {
                $warnings[] = 'HSTS duration is shorter than one year.';
            }

            if (! ResponsePolicy::noIndex($options['indexing'], $expected) && $expected !== 'production') {
                $warnings[] = 'Use private or auto indexing outside production.';
            }
            if (! in_array($options['mode'], ['report', 'enforce'], true)) {
                $failures[] = 'Invalid CSP mode.';
            } elseif ($options['mode'] !== 'enforce') {
                $warnings[] = 'The extended CSP is in report mode.';
            }
            if (! is_array($options['sources'])) {
                throw new InvalidArgumentException('Invalid CSP sources.');
            }
            foreach ($options['sources'] as $values) {
                foreach ((array) $values as $origin) {
                    if (! is_string($origin)) {
                        throw new InvalidArgumentException('Invalid CSP origin.');
                    }
                    if (self::isDevelopmentHost($origin)) {
                        $failures[] = 'Remove development origins from CSP sources.';
                    }
                }
            }
            (new ContentPolicy)->build('deployment-check', $options);
        } catch (InvalidArgumentException|TypeError) {
            $failures[] = 'Invalid HSTS, indexing or CSP configuration.';
        }

        if (($options['safe_exceptions'] ?? null) !== true) {
            $warnings[] = 'Enable safe_exceptions for public deployments.';
        }
        $url = config('app.url');
        if (! is_string($url) || ! filter_var($url, FILTER_VALIDATE_URL) || parse_url($url, PHP_URL_SCHEME) !== 'https') {
            $warnings[] = 'Set app.url to an HTTPS URL.';
        }
        if (is_string($url) && self::isDevelopmentHost($url)) {
            $warnings[] = 'Replace the development hostname in app.url.';
        }
        if (config('session.driver') !== null && (config('session.secure') !== true || config('session.http_only') !== true)) {
            $warnings[] = 'Enable Secure and HttpOnly session cookies.';
        }
        $kernel = app(Kernel::class);
        if (! method_exists($kernel, 'hasMiddleware') || ! $kernel->hasMiddleware(SecurityHeaders::class)) {
            $warnings[] = 'Register SecurityHeaders globally so errors and unmatched routes are covered.';
        }
        if (is_file(Vite::hotFile())) {
            $failures[] = 'Remove the Vite hot file from the release.';
        }
        foreach ($failures as $failure) {
            $this->error($failure);
        }
        foreach ($warnings as $warning) {
            $this->warn($warning);
        }
        if ($failures || ($warnings && $this->option('strict'))) {
            $this->error('Deployment blocked.');

            return self::FAILURE;
        }
        $this->info($warnings ? 'Check completed with warnings.' : 'Deployment checks passed.');

        return self::SUCCESS;
    }
}
