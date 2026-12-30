<?php

declare(strict_types=1);

namespace UlinziLogs\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\ServiceProvider;
use UlinziLogs\Agent;
use UlinziLogs\Steps;

/** Laravel finds this by itself. Set ULINZI_API_KEY in .env and it starts watching. */
final class UlinziServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/ulinzilogs.php', 'ulinzilogs');
        $this->app->singleton(Agent::class, static function (Application $app): Agent {
            $config = $app['config'];
            $options = $config->get('ulinzilogs', []);
            return new Agent([
                'app_name' => $options['app_name'] ?? $config->get('app.name'),
                'storage_path' => $options['storage_path'] ?? $app->storagePath('framework/cache/ulinzilogs'),
                'explain' => $options['explain'] ?? (bool) $config->get('app.debug'),
                'root' => $app->basePath(),
                'environment' => $options['environment'] ?? $app->environment(),
                'entry_files' => [$app->basePath('public/index.php'), $app->basePath('server.php')],
            ] + $options);
        });
    }

    public function boot(): void
    {
        $this->publishes([__DIR__ . '/../../config/ulinzilogs.php' => $this->app->configPath('ulinzilogs.php')], 'ulinzilogs-config');
        if (!$this->app['config']->get('ulinzilogs.api_key')) {
            return;
        }
        // Your own Log::info() lines, kept only if the request fails.
        $this->app['events']->listen(MessageLogged::class, static function (MessageLogged $line): void {
            if ($line->level !== 'debug' && !isset($line->context['exception'])) {
                Steps::add((string) $line->level, $line->message);
            }
        });
        $kernel = $this->app->make(Kernel::class);
        if (method_exists($kernel, 'prependMiddleware')) {
            $kernel->prependMiddleware(UlinziMiddleware::class);
        }
    }
}
