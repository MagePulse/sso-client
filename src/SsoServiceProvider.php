<?php

namespace MagePulse\Sso;

use Illuminate\Support\ServiceProvider;
use LogicException;

class SsoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/magepulse-sso.php', 'magepulse-sso');
    }

    public function boot(): void
    {
        if (config('magepulse-sso.mode') !== 'sso') {
            throw new LogicException('AUTH_MODE must be "sso": no other sign-in mode exists.');
        }

        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'magepulse-sso');
    }
}
