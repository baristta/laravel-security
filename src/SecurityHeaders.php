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
        $hsts = ResponsePolicy::hsts($options);
        if ($request->isSecure() && $hsts !== null) {
            $headers['Strict-Transport-Security'] = $hsts;
        }
        if ($options['safe_exceptions'] ?? true) {
            SafeExceptions::sanitize($request, $response);
        }
        foreach ($headers as $name => $value) {
            if (! $response->headers->has($name)) {
                $response->headers->set($name, $value);
            }
        }

        if (ResponsePolicy::noIndex($options['indexing'] ?? 'auto', config('app.env'))) {
            // Retain additional restrictions such as nosnippet or noarchive.
            $robots = $response->headers->all('X-Robots-Tag');
            $robots = array_filter($robots, static fn (string $value): bool => ! in_array(strtolower(trim($value)), ['index, follow', 'noindex, nofollow'], true));
            $response->headers->set('X-Robots-Tag', ['noindex, nofollow', ...$robots]);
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
