<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

final class SecurityServiceProvider extends PackageServiceProvider
{
    public function configurePackage(Package $package): void
    {
        $package->name('laravel-security')->hasConfigFile('laravel-security');
    }

    public function packageBooted(): void
    {
        if (config('laravel-security.filament_v3_nonces', false)) {
            $this->callAfterResolving('blade.compiler', function ($compiler): void {
                $compiler->prepareStringsForCompilationUsing(static function (string $source) use ($compiler): string {
                    $path = $compiler->getPath();
                    if (! $path || ! in_array(str_replace('\\', '/', $path), [
                        str_replace('\\', '/', base_path('vendor/filament/filament/resources/views/components/layout/base.blade.php')),
                        str_replace('\\', '/', base_path('vendor/filament/filament/resources/views/components/layout/index.blade.php')),
                        str_replace('\\', '/', base_path('vendor/filament/filament/resources/views/components/sidebar/index.blade.php')),
                        str_replace('\\', '/', base_path('vendor/filament/filament/resources/views/components/unsaved-action-changes-alert.blade.php')),
                        str_replace('\\', '/', base_path('vendor/filament/filament/resources/views/components/page/unsaved-data-changes-alert.blade.php')),
                        str_replace('\\', '/', base_path('vendor/filament/support/resources/views/assets.blade.php')),
                    ], true) || $source !== file_get_contents($path)) {
                        return $source;
                    }

                    // Only literal tags in the selected trusted Filament templates, before rendering.
                    return str_replace('<script>', '<script nonce="{{ \Illuminate\Support\Facades\Vite::cspNonce() }}">', $source);
                });
            });
        }
        if ($this->app->runningInConsole()) {
            $this->commands([CheckEnvironment::class]);
        }
    }
}
