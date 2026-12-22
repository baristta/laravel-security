# Laravel Security

A Laravel middleware for rolling out Content Security Policy (CSP) without removing the protections already in place. The package also sets HTTP security headers and provides a deployment check for the effective application environment.

**Requirements** · Laravel 12 or 13 · PHP 8.3 or later, subject to your Laravel version.

## Installation

Install a tagged release directly from GitHub. If your Composer repository already provides this package, skip the first command.

```sh
composer config repositories.baristta-security vcs https://github.com/baristta/laravel-security
composer require baristta/laravel-security:1.0.0
php artisan vendor:publish --tag=security-config
```

The `1.x` branch receives maintenance updates. Pin an exact release in your application and commit both `composer.json` and `composer.lock`. Review new tags before changing the pinned version.

Laravel discovers the service provider automatically. Publishing copies the [documented defaults](config/laravel-security.php) to `config/laravel-security.php`. Register the middleware once, before Laravel renders a view.

### Applications configured in bootstrap/app.php

Add this line inside the existing `withMiddleware` callback.

```php
$middleware->prepend(\Baristta\LaravelSecurity\SecurityHeaders::class);
```

### Applications with an HTTP kernel

Add this entry at the beginning of the global `$middleware` array in `app/Http/Kernel.php`.

```php
\Baristta\LaravelSecurity\SecurityHeaders::class,
```

When migrating, review the existing policies and transfer any stricter requirements before replacing the previous middleware. Browsers enforce all CSP headers together. Check Laravel, your web server and your CDN for duplicate policies.

## Start with reporting

| Mode | Enforced by the browser | Reported separately |
| --- | --- | --- |
| `report` (default) | Baseline below | Proposed policy |
| `enforce` | Baseline and additional restrictions | No separate report-only header from this package |

The baseline applies even during rollout.

```text
base-uri 'self'; object-src 'none'; frame-ancestors 'self'; form-action 'self'
```

The proposed policy adds `default-src 'none'` and `script-src-attr 'none'`. It allows same-origin scripts and styles, trusted nonces, and same-origin images, fonts, connections and manifests. Frames, media and workers start disabled. Host untrusted uploads on a separate origin.

For example, a site using Turnstile and an image host can set these overrides in `config/laravel-security.php`.

```php
<?php

declare(strict_types=1);

return [
    'mode' => 'report',
    'turnstile' => true,
    'sources' => [
        'img-src' => ['data:', 'https://images.example.com'],
        'frame-src' => ["'self'"],
    ],
];
```

Inspect browser developer tools while exercising login, forms, navigation, uploads, dashboards and errors. To receive reports, configure a local endpoint and set `report_uri`. Treat incoming reports as untrusted data, limit their size and frequency, and remove sensitive URLs before logging. The package does not create a route.

Once the production asset build works in staging, change `mode` to `enforce` and repeat the browser checks. Revert to `report` if a required workflow breaks.

## Blade and Vite

The middleware generates a fresh nonce before rendering. Laravel Vite uses it on generated tags. Add it explicitly to trusted inline code.

```blade
<script nonce="{{ Vite::cspNonce() }}">
    document.documentElement.classList.add('js')
</script>
```

Use event listeners instead of inline attributes such as `onclick`. Never attach nonces to untrusted markup. The middleware marks HTML responses private and non-cacheable. Exclude these responses from shared caches so nonces are never reused. Static assets and responses generated outside Laravel need separate server configuration.

## Configuration reference

| Setting | Default | Behavior |
| --- | --- | --- |
| `mode` | `report` | Accepts `report` or `enforce`. |
| `local_vite` | `false` | In `local`, reads the HTTPS origin from Vite’s hot file for the same `.test` host and permits HMR over WSS on that port. |
| `herd_studio` | `false` | Allows the verified Herd Studio early error collector by SHA-256 hash only in the `local` environment. Review the hash after upgrades. |
| `hsts_seconds` | `2592000` | Sends HSTS for 30 days over HTTPS. Set to zero when an upstream proxy manages HSTS. Configure trusted proxies correctly. |
| `camera` | `false` | Allows the same origin to request camera access. Browser permission is still required. |
| `filament_v3_nonces` | `false` | Adds nonces to literal script tags in selected original Filament 3 layouts, sidebar, alerts and assets under the standard vendor path. Review custom overrides separately. |
| `turnstile` | `false` | Allows Cloudflare challenges in scripts, frames and connections. Validate tokens on the server. |
| `allow_dynamic_evaluation` | `false` | Enables `unsafe-eval` for clients such as Alpine's standard evaluator. Use only when required. |
| `inline_styles` | `false` | Allows inline CSS. Does not grant inline JavaScript permission. |
| `sources` | `[]` | Adds sources per directive. Prefer exact HTTPS origins. |
| `headers` | `[]` | Overrides ordinary header defaults. Existing response headers take precedence. |
| `report_uri` | `null` | Optional same-origin path for CSP reports. |

The default headers set `Referrer-Policy` to `strict-origin-when-cross-origin`, restrict camera, microphone and geolocation, and allow same-origin fullscreen. They also set COOP and CORP to `same-origin`, `X-Frame-Options` to `SAMEORIGIN` and `X-Content-Type-Options` to `nosniff`. Test popups, embedded documents and cross-origin consumers separately.

## Deployment

Refresh compiled views after changing Filament integration. Run the environment check before switching traffic to a new release.

```sh
php artisan config:cache
php artisan view:clear
php artisan security:check production
```

Pass the expected public environment from your deployment target, for example `qas`. The command fails for a mismatch, a local or testing target, or any effective `app.debug` value other than boolean false. Stop deployment on failure. The check runs in CLI. Verify web responses separately.

## Development

```sh
composer install
composer format
composer format:check
composer test
```

[Pint](pint.json) uses the Laravel preset and requires `declare(strict_types=1);` in every package PHP file. The check runs without changing files. CI checks formatting and runs the Testbench suite against Laravel 12 and 13.

## Credits and license

Created by **Romaldy Minaya · XG Consulting** using [Spatie's Laravel package skeleton](https://github.com/spatie/package-skeleton-laravel). Released under the [MIT license](LICENSE.md).
