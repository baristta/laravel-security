<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity\Tests;

use Baristta\LaravelSecurity\ContentPolicy;
use Baristta\LaravelSecurity\SecurityHeaders;
use Baristta\LaravelSecurity\SecurityServiceProvider;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Vite;
use Orchestra\Testbench\TestCase;

final class SecurityHeadersTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [SecurityServiceProvider::class];
    }

    protected function setUp(): void
    {
        parent::setUp();
        Route::middleware(SecurityHeaders::class)->get('/page', fn () => response(Vite::cspNonce())->header('X-Frame-Options', 'DENY'));
    }

    public function test_vite_only_trusts_the_current_local_https_origin(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'vite');
        Vite::useHotFile($file);
        config(['laravel-security.mode' => 'enforce']);
        $policy = fn () => $this->get('https://demo.test/page')->assertOk()->headers->get('Content-Security-Policy');
        try {
            $this->app['env'] = 'local';
            file_put_contents($file, 'https://demo.test:5182');
            $this->assertStringNotContainsString(':5182', $policy());
            config(['laravel-security.local_vite' => true]);
            $this->assertStringContainsString("connect-src 'self' https://demo.test:5182 wss://demo.test:5182", $policy());
            foreach (['production', 'qas'] as $environment) {
                $this->app['env'] = $environment;
                $this->assertStringNotContainsString(':5182', $policy());
            }
            $this->app['env'] = 'local';
            foreach (['http://demo.test:5182', 'https://other.test:5182', 'https://demo.test:5182; script-src *', 'https://demo.test:99999'] as $url) {
                file_put_contents($file, $url);
                $this->assertStringNotContainsString('.test:', $policy());
            }
        } finally {
            unlink($file);
        }
    }

    public function test_report_keeps_protection_and_rotates_nonce(): void
    {
        $a = $this->get('https://localhost/page')->assertOk()->assertHeader('Strict-Transport-Security', 'max-age=31536000')
            ->assertHeader('X-Frame-Options', 'DENY')->assertHeader('Content-Security-Policy', ContentPolicy::BASE);
        $policy = $a->headers->get('Content-Security-Policy-Report-Only');
        $this->assertStringContainsString("'nonce-".$a->getContent()."'", $policy);
        $this->assertStringNotContainsString('unsafe-', $policy);
        $this->assertTrue($a->headers->hasCacheControlDirective('no-store'));
        $b = $this->get('http://localhost/page')->assertOk()->assertHeaderMissing('Strict-Transport-Security');
        $this->assertNotSame($a->getContent(), $b->getContent());
    }

    public function test_enforce_with_turnstile_and_external_hsts(): void
    {
        config(['laravel-security.mode' => 'enforce', 'laravel-security.turnstile' => true, 'laravel-security.hsts_seconds' => 0]);
        $r = $this->get('https://localhost/page')->assertOk()->assertHeaderMissing('Strict-Transport-Security')
            ->assertHeaderMissing('Content-Security-Policy-Report-Only');
        $policy = $r->headers->get('Content-Security-Policy');
        $this->assertStringContainsString('frame-src https://challenges.cloudflare.com', $policy);
        $this->assertStringContainsString("'nonce-".$r->getContent()."'", $policy);
        $this->assertStringContainsString("default-src 'none'", $policy);
    }

    public function test_unsafe_script_sources_are_rejected(): void
    {
        $this->withoutExceptionHandling();
        config(['laravel-security.sources' => ['script-src' => ["'unsafe-inline'"]]]);
        $this->expectException(\InvalidArgumentException::class);
        $this->get('/page');
    }

    public function test_herd_script_is_opt_in_and_local_only(): void
    {
        config(['laravel-security.mode' => 'enforce']);
        $this->app['env'] = 'local';
        $this->assertStringNotContainsString('sha256-', $this->get('/page')->headers->get('Content-Security-Policy'));
        config(['laravel-security.herd_studio' => true]);
        foreach (['local', 'qas', 'production'] as $environment) {
            $this->app['env'] = $environment;
            $policy = $this->get('/page')->headers->get('Content-Security-Policy');
            $this->assertSame($environment === 'local', str_contains($policy, "'sha256-e9EdJBA/M3o5ruBrc1LqUrOz1yuPiJZlX/SG34Efiwg='"));
            $this->assertStringNotContainsString("'unsafe-inline'", $policy);
        }
    }

    public function test_deployment_check(): void
    {
        config(['app.env' => 'qas', 'app.debug' => false]);
        $this->artisan('security:check qas')->assertSuccessful();
        $this->artisan('security:check production')->assertFailed();
        config(['app.debug' => true]);
        $this->artisan('security:check qas')->assertFailed();
    }
}
