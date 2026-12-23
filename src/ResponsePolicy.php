<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use InvalidArgumentException;

final class ResponsePolicy
{
    public static function hsts(array $options): ?string
    {
        // A published 1.0 config takes precedence over merged package defaults.
        if (array_key_exists('hsts_seconds', $options)) {
            $seconds = $options['hsts_seconds'];
            if (! is_int($seconds) || $seconds < 0) {
                throw new InvalidArgumentException('Invalid hsts_seconds.');
            }

            return $seconds === 0 ? null : 'max-age='.$seconds;
        }

        $settings = $options['hsts'];
        if (! is_array($settings)) {
            throw new InvalidArgumentException('Invalid hsts configuration.');
        }

        $settings += ['enabled' => true, 'max_age' => 31536000, 'include_subdomains' => false, 'preload' => false];
        foreach (['enabled', 'include_subdomains', 'preload'] as $key) {
            if (! is_bool($settings[$key])) {
                throw new InvalidArgumentException("Invalid hsts.{$key}.");
            }
        }
        $age = $settings['max_age'];
        if (! is_int($age) || $age < 0) {
            throw new InvalidArgumentException('Invalid hsts.max_age.');
        }
        if ($settings['preload'] && (! $settings['enabled'] || ! $settings['include_subdomains'] || $age < 31536000)) {
            throw new InvalidArgumentException('HSTS preload requires HTTPS enforcement for subdomains for at least one year.');
        }
        if (! $settings['enabled']) {
            return null;
        }

        return 'max-age='.$age
            .($settings['include_subdomains'] && $age > 0 ? '; includeSubDomains' : '')
            .($settings['preload'] ? '; preload' : '');
    }

    public static function noIndex(string $indexing, string $environment): bool
    {
        return match ($indexing) {
            'auto' => $environment !== 'production',
            'private' => true,
            'public' => false,
            default => throw new InvalidArgumentException('Invalid indexing policy.'),
        };
    }
}
