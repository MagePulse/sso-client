<?php

namespace MagePulse\Sso;

use Illuminate\Support\ServiceProvider;
use LogicException;

class SsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Not mergeConfigFrom(): it does nothing while the config is cached, so a cache made before this package was
        // installed would stop the whole app. With such a cache the client ID is empty, and sign-in refuses until it is rebuilt.
        config(['magepulse-sso' => (array) config('magepulse-sso') + (array) require __DIR__.'/../config/magepulse-sso.php']);
    }

    public function boot(): void
    {
        if (config('magepulse-sso.mode') !== 'sso') {
            throw new LogicException('AUTH_MODE must be "sso": no other sign-in mode exists.');
        }

        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        if ($this->app->bound(ReportsUsage::class)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/usage.php');
        }
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'magepulse-sso');
    }
}
