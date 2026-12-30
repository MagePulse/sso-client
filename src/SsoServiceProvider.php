<?php

namespace MagePulse\Sso;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use LogicException;

class SsoServiceProvider extends ServiceProvider
{
    /** Requests a minute. People in one office share an address, and Accounts sends all sign-out messages and usage requests from one. */
    private const RATE_LIMITS = ['login' => 60, 'callback' => 30, 'logout' => 20, 'backchannel-logout' => 60, 'usage' => 300];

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

        foreach (self::RATE_LIMITS as $route => $default) {
            RateLimiter::for("sso-{$route}", function (Request $request) use ($route, $default): Limit {
                // A missing or unusable number gets the default, so a slip in the config can't stop sign-in. env() gives strings.
                $limit = filter_var(config("magepulse-sso.rate_limits.{$route}"), FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

                return Limit::perMinute($limit ?: $default)->by($request->user()?->getAuthIdentifier() ?? $request->ip());
            });
        }

        $this->loadRoutesFrom(__DIR__.'/../routes/web.php');
        if ($this->app->bound(ReportsUsage::class)) {
            $this->loadRoutesFrom(__DIR__.'/../routes/usage.php');
        }
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'magepulse-sso');
    }
}
