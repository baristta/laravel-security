<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Illuminate\Support\Facades\Vite;
use InvalidArgumentException;

final class ContentPolicy
{
    public const BASE = "base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'";

    public function build(string $nonce, array $options): string
    {
        $sources = [
            'script-src' => ["'self'", "'nonce-{$nonce}'"],
            'style-src' => ["'self'", $options['inline_styles'] ? "'unsafe-inline'" : "'nonce-{$nonce}'"],
            'img-src' => ["'self'"],
            'font-src' => ["'self'"],
            'connect-src' => ["'self'"],
            'frame-src' => [],
            'media-src' => [],
            'worker-src' => [],
            'manifest-src' => ["'self'"],
        ];

        if (app()->environment('local') && ($options['local_vite'] ?? false)) {
            $file = Vite::hotFile();
            $origin = is_file($file) ? trim((string) file_get_contents($file)) : '';
            $host = request()->getHost();
            if (str_ends_with($host, '.test')
                && preg_match('~\Ahttps://'.preg_quote($host, '~').':([1-9][0-9]{0,4})\z~', $origin, $match)
                && (int) $match[1] <= 65535) {
                foreach (['script-src', 'style-src', 'img-src', 'font-src', 'connect-src'] as $name) {
                    $sources[$name][] = $origin;
                }
                $sources['connect-src'][] = 'wss://'.$host.':'.$match[1];
            }
        }

        // Herd Studio injects this fixed early error collector outside Blade.
        if (app()->environment('local') && ($options['herd_studio'] ?? false)) {
            $sources['script-src'][] = "'sha256-e9EdJBA/M3o5ruBrc1LqUrOz1yuPiJZlX/SG34Efiwg='";
        }

        if ($options['allow_dynamic_evaluation']) {
            $sources['script-src'][] = "'unsafe-eval'";
        }
        if ($options['turnstile']) {
            foreach (['script-src', 'frame-src', 'connect-src'] as $name) {
                $sources[$name][] = 'https://challenges.cloudflare.com';
            }
        }

        foreach ($options['sources'] as $name => $values) {
            if (! isset($sources[$name]) || ! is_array($values)) {
                throw new InvalidArgumentException('Invalid CSP directive.');
            }
            foreach ($values as $value) {
                $local = in_array($name, ['img-src', 'media-src', 'font-src', 'worker-src'], true)
                    && in_array($value, ['blob:', 'data:'], true) && ! ($name === 'worker-src' && $value === 'data:');
                if (! $local && $value !== "'self'" && ! preg_match('~\Ahttps://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?\z~', $value)) {
                    throw new InvalidArgumentException("Invalid source for {$name}.");
                }
                $sources[$name][] = $value;
            }
        }

        $rules = [self::BASE, "default-src 'none'", "script-src-attr 'none'"];
        foreach ($sources as $name => $values) {
            $rules[] = $name.' '.($values ? implode(' ', array_unique($values)) : "'none'");
        }

        $uri = $options['report_uri'];
        if ($uri !== null) {
            if (! preg_match('~\A/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*\z~', $uri)) {
                throw new InvalidArgumentException('Use a local CSP reporting path.');
            }
            $rules[] = 'report-uri '.$uri;
        }

        return implode('; ', $rules);
    }
}
