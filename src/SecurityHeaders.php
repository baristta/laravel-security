<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\Response;

final class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        if ($request->attributes->has(self::class)) {
            return $next($request);
        }
        $request->attributes->set(self::class, true);
        $options = config('laravel-security');
        $enforce = match ($options['mode']) {
            'enforce' => true,
            'report' => false,
            default => throw new InvalidArgumentException('Invalid CSP mode.'),
        };

        Vite::useCspNonce(base64_encode(random_bytes(24)));
        $policy = (new ContentPolicy)->build(Vite::cspNonce(), $options);
        $response = $next($request);
        $camera = $options['camera'] ? 'self' : '';
        $headers = $options['headers'] + [
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'Permissions-Policy' => "camera=({$camera}), microphone=(), geolocation=(), fullscreen=(self)",
            'Cross-Origin-Opener-Policy' => 'same-origin',
            'Cross-Origin-Resource-Policy' => 'same-origin',
            'X-Frame-Options' => 'SAMEORIGIN',
            'X-Content-Type-Options' => 'nosniff',
        ];
        if ($request->isSecure() && $options['hsts_seconds'] > 0) {
            $headers['Strict-Transport-Security'] = 'max-age='.(int) $options['hsts_seconds'];
        }
        foreach ($headers as $name => $value) {
            if (! $response->headers->has($name)) {
                $response->headers->set($name, $value);
            }
        }

        // Separate enforced policies intersect. Never replace a stricter route policy.
        $response->headers->set('Content-Security-Policy', $enforce ? $policy : ContentPolicy::BASE, false);
        if (! $enforce) {
            $response->headers->set('Content-Security-Policy-Report-Only', $policy, false);
        }
        if (str_starts_with((string) $response->headers->get('Content-Type'), 'text/html')) {
            $response->setPrivate();
            $response->headers->addCacheControlDirective('no-store');
        }

        return $response;
    }
}
