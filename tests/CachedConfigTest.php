<?php

namespace MagePulse\Sso\Tests;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use LogicException;
use MagePulse\Sso\InviteOnly;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\SsoServiceProvider;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\TestWith;

/**
 * An app deployed with a config cache from before the package, or one of its settings, existed.
 */
class CachedConfigTest extends TestCase
{
    /**
     * Starts the package the way Laravel does when the config is cached with these settings.
     *
     * @param  array<string, mixed>|null  $cached
     */
    private function startWith(?array $cached): void
    {
        $this->app->instance('config_loaded_from_cache', true);
        config(['magepulse-sso' => $cached]);

        $provider = new SsoServiceProvider($this->app);
        $provider->register();
        $provider->boot();
    }

    public function test_the_app_starts_but_nobody_can_sign_in(): void
    {
        $this->startWith(null);

        $this->get('/login')->assertServiceUnavailable()->assertSee('not set up');
        Http::assertNothingSent();
    }

    /**
     * The token is good apart from its audience: this app doesn't know its own client ID yet.
     */
    public function test_a_sign_out_token_is_refused_and_ends_nothing(): void
    {
        $this->app->bind(ProvisionsUsers::class, fn () => new InviteOnly(User::class, requiresMfa: fn (User $user) => false));
        $this->addSession('ada', $this->user(['sso_subject' => '01JZZZZZZZZZZZZZZZZZZZZZZZ']));
        $this->startWith(null);
        $issuer = config()->string('magepulse-sso.issuer');
        Http::fake(["{$issuer}/oauth/jwks" => Http::response(['keys' => [$this->accounts->jwk()]])]);
        Log::spy();

        foreach ([[], ['aud' => '']] as $claims) {
            $this->post('/auth/backchannel-logout', ['logout_token' => $this->accounts->logoutToken(['iss' => $issuer, ...$claims])])->assertBadRequest();
        }

        Log::shouldHaveReceived('warning')->with('Back-channel logout refused: Logout token: wrong audience.')->twice();
        $this->assertSame(1, DB::table('sessions')->where('id', 'ada')->count());
    }

    #[TestWith(['client_id'])]
    #[TestWith(['client_secret'])]
    #[TestWith(['issuer'])]
    public function test_an_empty_required_setting_still_refuses_sign_in(string $setting): void
    {
        $this->startWith([...config()->array('magepulse-sso'), $setting => null]);

        $this->get('/login')->assertServiceUnavailable()->assertSee('not set up');
    }

    public function test_cached_settings_win_and_only_missing_ones_are_filled_in(): void
    {
        $this->startWith(['issuer' => 'https://cached.example.test', 'client_id' => 'cached-id', 'client_secret' => 'cached-secret']);

        $this->assertSame(['https://cached.example.test', 'cached-id', '/dashboard'], [
            config('magepulse-sso.issuer'), config('magepulse-sso.client_id'), config('magepulse-sso.home'),
        ]);
        $this->assertStringStartsWith('https://cached.example.test/oauth/authorize?', (string) $this->get('/login')->headers->get('Location'));
    }

    public function test_a_cached_mode_other_than_sso_still_stops_the_app(): void
    {
        $this->expectException(LogicException::class);

        $this->startWith(['mode' => 'local']);
    }
}
