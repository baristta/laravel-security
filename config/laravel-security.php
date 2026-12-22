<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Content Security Policy Mode
    |--------------------------------------------------------------------------
    |
    | In 'report' mode the browser enforces the baseline and reports violations
    | of the proposed policy. Switch to 'enforce' after reviewing the reports
    | and testing the application.
    |
    */

    'mode' => 'report',

    /*
    |--------------------------------------------------------------------------
    | Herd Studio
    |--------------------------------------------------------------------------
    |
    | Allow the known Herd Studio error collector by its exact script hash.
    | This option only takes effect in the local environment. Review the hash
    | after Herd upgrades.
    |
    */

    'herd_studio' => false,

    /*
    |--------------------------------------------------------------------------
    | Local Vite Server
    |--------------------------------------------------------------------------
    |
    | In local development, allow the HTTPS origin from Vite's hot file only
    | when its .test hostname matches this request. The same port is used
    | for secure WebSocket connections during hot module replacement.
    |
    */

    'local_vite' => false,

    /*
    |--------------------------------------------------------------------------
    | HTTP Strict Transport Security
    |--------------------------------------------------------------------------
    |
    | Send HSTS over HTTPS for this many seconds. The default is 30 days. Set
    | this value to zero when a proxy or CDN already supplies the header.
    |
    */

    'hsts_seconds' => 2592000,

    /*
    |--------------------------------------------------------------------------
    | Camera Access
    |--------------------------------------------------------------------------
    |
    | Allow pages on this origin to request camera access. The browser still
    | asks the user for permission. Microphone and geolocation remain disabled.
    |
    */

    'camera' => false,

    /*
    |--------------------------------------------------------------------------
    | Filament 3 Templates
    |--------------------------------------------------------------------------
    |
    | Add nonces to supported Filament 3 scripts during Blade compilation.
    | Clear compiled views after changing this setting. Published overrides
    | need their own nonce attributes.
    |
    */

    'filament_v3_nonces' => false,

    /*
    |--------------------------------------------------------------------------
    | Cloudflare Turnstile
    |--------------------------------------------------------------------------
    |
    | Allow the challenge origin for scripts, frames and connections. Enable
    | this only where Turnstile is used. The application must validate each
    | token on the server.
    |
    */

    'turnstile' => false,

    /*
    |--------------------------------------------------------------------------
    | Dynamic JavaScript Evaluation
    |--------------------------------------------------------------------------
    |
    | Allow 'unsafe-eval' for clients such as the standard Alpine evaluator in
    | Livewire 3. This weakens script isolation. Leave it disabled when the
    | application can run without dynamic evaluation.
    |
    */

    'allow_dynamic_evaluation' => false,

    /*
    |--------------------------------------------------------------------------
    | Inline Styles
    |--------------------------------------------------------------------------
    |
    | Allow inline CSS in style elements and attributes. When disabled, inline
    | style elements need a nonce. This setting does not enable inline
    | JavaScript.
    |
    */

    'inline_styles' => false,

    /*
    |--------------------------------------------------------------------------
    | Additional Content Sources
    |--------------------------------------------------------------------------
    |
    | Add trusted origins by directive. Use exact HTTPS origins, including the
    | port when needed. For example, 'img-src' =>
    | ['https://images.example.com']. Keep development servers out of
    | production.
    |
    */

    'sources' => [],

    /*
    |--------------------------------------------------------------------------
    | Response Header Defaults
    |--------------------------------------------------------------------------
    |
    | Provide header names and values for application-specific defaults.
    | Existing response headers take precedence. Configure CSP and HSTS through
    | their dedicated options.
    |
    */

    'headers' => [],

    /*
    |--------------------------------------------------------------------------
    | Violation Reports
    |--------------------------------------------------------------------------
    |
    | Set a same-origin path such as '/csp/reports' to receive browser reports.
    | The application must provide and rate-limit the endpoint. Leave this null
    | to omit the report-uri directive.
    |
    */

    'report_uri' => null,

];
