<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity\Tests;

use Baristta\LaravelSecurity\SecurityHeaders;
use Baristta\LaravelSecurity\SecurityServiceProvider;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Vite;
use Illuminate\Validation\ValidationException;
use Orchestra\Testbench\TestCase;
use RuntimeException;

final class PolicyTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [SecurityServiceProvider::class];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->make(Kernel::class)->prependMiddleware(SecurityHeaders::class);
        config(['app.debug' => false]);
        Route::get('/ok', fn () => response('ok'));
        Route::get('/missing', fn () => throw (new ModelNotFoundException)->setModel('App\\Models\\Team', [912]));
        Route::get('/failure', fn () => throw new RuntimeException('private server details'));
        Route::get('/limited', fn () => abort(429, 'private message', ['Retry-After' => '30']));
        Route::get('/validation', fn () => throw ValidationException::withMessages(['name' => 'Required']));
    }

    public function test_hsts_respects_transport_and_explicit_options(): void
    {
        config(['laravel-security.hsts' => ['max_age' => 63072000, 'include_subdomains' => true, 'preload' => true]]);
        $this->get('https://localhost/ok')->assertHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
        $this->get('http://localhost/ok')->assertHeaderMissing('Strict-Transport-Security');
        config(['laravel-security.hsts' => ['enabled' => false]]);
        $this->get('https://localhost/ok')->assertHeaderMissing('Strict-Transport-Security');
        config(['laravel-security.hsts' => ['max_age' => 0]]);
        $this->get('https://localhost/ok')->assertHeader('Strict-Transport-Security', 'max-age=0');
    }

    public function test_legacy_and_upstream_policies_are_preserved(): void
    {
        config(['laravel-security.hsts_seconds' => 2592000]);
        $this->get('https://localhost/ok')->assertHeader('Strict-Transport-Security', 'max-age=2592000');
        Route::get('/custom', fn () => response('ok')->header('Strict-Transport-Security', 'max-age=63072000'));
        $this->get('https://localhost/custom')->assertHeader('Strict-Transport-Security', 'max-age=63072000');
        config(['laravel-security.hsts_seconds' => 0]);
        $this->get('https://localhost/ok')->assertHeaderMissing('Strict-Transport-Security');
    }

    public function test_auto_indexing_and_private_overrides(): void
    {
        config(['app.env' => 'production']);
        $this->get('/ok')->assertHeaderMissing('X-Robots-Tag');
        config(['app.env' => 'qas']);
        $this->get('/ok')->assertHeader('X-Robots-Tag', 'noindex, nofollow');
        config(['laravel-security.indexing' => 'public']);
        $this->get('/ok')->assertHeaderMissing('X-Robots-Tag');
        config(['app.env' => 'production', 'laravel-security.indexing' => 'private']);
        Route::get('/index', fn () => response('ok')->header('X-Robots-Tag', 'index, follow'));
        $this->get('/index')->assertHeader('X-Robots-Tag', 'noindex, nofollow');
    }

    public function test_indexing_retains_extra_restrictions_and_avoids_duplicate_defaults(): void
    {
        config(['laravel-security.indexing' => 'private', 'laravel-security.headers' => ['X-Robots-Tag' => 'noindex, nofollow']]);
        $this->assertSame(['noindex, nofollow'], $this->get('/ok')->headers->all('X-Robots-Tag'));
        Route::get('/restricted', fn () => response('ok')->header('X-Robots-Tag', 'nosnippet'));
        $this->assertSame(['noindex, nofollow', 'nosnippet'], $this->get('/restricted')->headers->all('X-Robots-Tag'));
    }

    public function test_model_names_are_hidden_in_html_and_json_even_with_debug_in_qas(): void
    {
        $this->app['env'] = 'qas';
        config(['app.env' => 'qas', 'app.debug' => true]);
        $this->get('/missing')->assertNotFound()->assertSee('Not Found')->assertDontSee('Team')
            ->assertDontSee('912')->assertHeader('X-Robots-Tag', 'noindex, nofollow');
        $this->getJson('/missing')->assertNotFound()->assertExactJson(['message' => 'Not Found']);
    }

    public function test_generic_errors_preserve_status_headers_and_cache_controls(): void
    {
        $this->get('/failure')->assertStatus(500)->assertDontSee('private server details');
        $this->getJson('/failure')->assertStatus(500)->assertExactJson(['message' => 'Internal Server Error']);
        $r = $this->getJson('https://localhost/limited')->assertStatus(429)
            ->assertHeader('Retry-After', '30')->assertHeader('Strict-Transport-Security', 'max-age=31536000')
            ->assertExactJson(['message' => 'Too Many Requests']);
        $this->assertTrue($r->headers->hasCacheControlDirective('no-store'));
        $this->getJson('/nonexistent')->assertNotFound()->assertExactJson(['message' => 'Not Found']);
        $this->call('HEAD', '/missing')->assertNotFound()->assertContent('');
    }

    public function test_validation_redirects_and_intentional_api_errors_are_preserved(): void
    {
        $this->getJson('/validation')->assertStatus(422)->assertJsonValidationErrors('name');
        Route::get('/login-redirect', fn () => redirect('/login'));
        $this->get('/login-redirect')->assertRedirect('/login');
        Route::get('/business', fn () => response()->json(['code' => 'conflict'], 409));
        $this->getJson('/business')->assertStatus(409)->assertExactJson(['code' => 'conflict']);
    }

    public function test_custom_api_envelope_does_not_leak_exception_details(): void
    {
        Route::get('/api-error', fn () => response()->json([
            'success' => false, 'apiCode' => 400, 'message' => 'SQL details', 'data' => ['internal'], 'trace' => 'details',
        ], 400)->withException(new RuntimeException('private')));
        $this->getJson('/api-error')->assertStatus(400)->assertExactJson([
            'success' => false, 'apiCode' => 400, 'message' => 'Bad Request', 'data' => [],
        ]);
    }

    public function test_local_debugging_and_explicit_opt_out(): void
    {
        $this->app['env'] = 'local';
        config(['app.debug' => true]);
        $this->getJson('/failure')->assertJsonPath('message', 'private server details');
        config(['app.debug' => false]);
        $this->getJson('/missing')->assertDontSee('Team');
        config(['laravel-security.safe_exceptions' => false]);
        $this->getJson('/missing')->assertSee('Team');
    }

    public function test_strict_deployment_checks(): void
    {
        config(['app.env' => 'production', 'app.url' => 'https://example.org',
            'session.secure' => true, 'session.http_only' => true, 'laravel-security.mode' => 'enforce']);
        $this->artisan('security:check production --strict')->assertSuccessful();
        foreach (['app.url' => 'http://example.org', 'session.secure' => false, 'session.http_only' => false,
            'laravel-security.mode' => 'report', 'laravel-security.safe_exceptions' => false,
            'laravel-security.hsts.max_age' => 2592000] as $key => $value) {
            $old = config($key);
            config([$key => $value]);
            $this->artisan('security:check production --strict')->assertFailed();
            config([$key => $old]);
        }
        config(['laravel-security.hsts.enabled' => false]);
        $this->artisan('security:check production --strict')->assertFailed();
        $this->artisan('security:check production --strict --external-hsts')->assertSuccessful();
        config(['app.env' => 'qas', 'laravel-security.indexing' => 'public']);
        $this->artisan('security:check qas --strict --external-hsts')->assertFailed();
    }

    public function test_deployment_rejects_development_origins_and_hot_files(): void
    {
        config(['app.env' => 'production', 'laravel-security.sources' => ['style-src' => ['https://demo.test:5173']]]);
        $this->artisan('security:check production')->assertFailed();
        config(['laravel-security.sources' => []]);
        Vite::useHotFile(__FILE__);
        $this->artisan('security:check production')->assertFailed();
    }

    public function test_invalid_policies_always_block_deployment(): void
    {
        config(['app.env' => 'production']);
        foreach (['laravel-security.hsts.preload' => true, 'laravel-security.hsts.max_age' => 0,
            'laravel-security.indexing' => 'invalid', 'laravel-security.sources' => ['script-src' => ['*']]] as $key => $value) {
            $old = config($key);
            config([$key => $value]);
            $this->artisan('security:check production')->assertFailed();
            config([$key => $old]);
        }
    }
}
