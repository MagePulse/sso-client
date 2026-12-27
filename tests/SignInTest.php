<?php

namespace MagePulse\Sso\Tests;

use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use LogicException;
use MagePulse\Sso\InviteOnly;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\SsoServiceProvider;
use MagePulse\Sso\Testing\FakeIdentityProvider;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;

/**
 * The browser's side of signing in and out, whichever resolver the app binds.
 */
class SignInTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->app->bind(ProvisionsUsers::class, fn () => new InviteOnly(User::class, requiresMfa: fn (User $user) => $user->is_admin));
    }

    public function test_a_guest_is_sent_to_accounts_with_pkce_state_and_nonce(): void
    {
        $this->get('/invitations/abc')->assertRedirect(route('login'));

        $location = (string) $this->get('/login')->assertRedirect()->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $this->assertStringStartsWith(FakeIdentityProvider::ISSUER.'/oauth/authorize?', $location);
        $this->assertSame('code', $query['response_type']);
        $this->assertSame(FakeIdentityProvider::CLIENT_ID, $query['client_id']);
        $this->assertSame(config('app.url').'/auth/callback', $query['redirect_uri']);
        $this->assertSame('openid email profile', $query['scope']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame(43, strlen($query['code_challenge']));
        $this->assertSame(40, strlen($query['state']));
        $this->assertSame(40, strlen($query['nonce']));
        $this->assertNotSame($query['state'], $query['nonce']);
        $this->assertArrayNotHasKey('prompt', $query);
        $this->assertStringNotContainsString('secret', $location);
    }

    public function test_an_invited_person_signs_in_and_lands_on_the_page_they_asked_for(): void
    {
        $user = $this->user();
        $this->get('/invitations/abc')->assertRedirect(route('login'));
        $before = session()->getId();

        $this->signIn(['sub' => 'subject-1', 'email' => 'Ada@Example.test'])->assertRedirect('/invitations/abc');

        $this->assertAuthenticatedAs($user);
        $this->assertNotSame($before, session()->getId());
        $user->refresh();
        $this->assertSame('subject-1', $user->sso_subject);
        $this->assertSame('Ada Lovelace', $user->name);
        $this->assertNotNull($user->email_verified_at);
        $this->get('/login')->assertRedirect('/dashboard');
    }

    /**
     * @return array<string, array{list<string>|null, bool}>
     */
    public static function signInMethods(): array
    {
        return [
            'password only' => [['pwd'], false],
            'unknown' => [null, false],
            'password and code' => [['pwd', 'otp', 'mfa'], true],
            'passkey' => [['hwk', 'user', 'mfa'], true],
        ];
    }

    /**
     * @param  list<string>|null  $amr
     */
    #[DataProvider('signInMethods')]
    public function test_a_super_admin_needs_a_second_factor(?array $amr, bool $allowed): void
    {
        $this->assertTrue($this->user(['is_admin' => true])->is_admin);

        $response = $this->signIn(['amr' => $amr]);

        if ($allowed) {
            $response->assertRedirect('/dashboard');
            $this->assertAuthenticated();

            return;
        }

        // Sent back once for a real sign-in.
        $this->assertStringContainsString('prompt=login', (string) $response->assertRedirect()->headers->get('Location'));
        $this->assertGuest();

        // Still no second factor: a page, not another redirect.
        $this->get($this->accounts->approve($response, ['amr' => $amr]))
            ->assertForbidden()->assertSee('two-factor')->assertSee('prompt=login');
        $this->assertGuest();
        $this->assertNull(session('magepulse-sso.pending'));
    }

    public function test_a_remembered_super_admin_gets_in_after_one_fresh_sign_in(): void
    {
        $user = $this->user(['is_admin' => true]);
        $this->get('/invitations/abc')->assertRedirect(route('login'));
        $first = $this->get('/login');

        $second = $this->get($this->accounts->approve($first, ['amr' => null, 'auth_time' => null]));

        $location = (string) $second->assertRedirect()->headers->get('Location');
        $this->assertStringStartsWith(FakeIdentityProvider::ISSUER.'/oauth/authorize?', $location);
        parse_str((string) parse_url((string) $first->headers->get('Location'), PHP_URL_QUERY), $before);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $after);
        $this->assertSame('login', $after['prompt']);
        foreach (['state', 'nonce', 'code_challenge'] as $once) {
            $this->assertNotSame($before[$once], $after[$once]);
        }
        $this->assertGuest();

        $this->get($this->accounts->approve($second, ['amr' => ['pwd', 'otp', 'mfa']]))->assertRedirect('/invitations/abc');
        $this->assertAuthenticatedAs($user);
    }

    public function test_a_super_admin_who_already_signed_in_afresh_is_not_sent_back_again(): void
    {
        $this->user(['is_admin' => true]);

        $this->get($this->accounts->approve($this->get('/login?prompt=login'), ['amr' => ['pwd']]))->assertForbidden();
        $this->assertGuest();
    }

    public function test_everyone_else_may_sign_in_without_a_second_factor(): void
    {
        $this->user();
        $this->signIn(['amr' => null])->assertRedirect('/dashboard');
        $this->assertAuthenticated();
    }

    public function test_signing_in_again_asks_accounts_for_a_fresh_login(): void
    {
        $this->assertStringContainsString('prompt=login', (string) $this->get('/login?prompt=login')->headers->get('Location'));
    }

    public function test_the_callback_needs_the_state_from_this_browser(): void
    {
        $this->user();
        $callback = $this->accounts->approve($this->get('/login'));

        $this->get(preg_replace('/state=\w+/', 'state=wrong', $callback))->assertForbidden();
        // The failed attempt used up the state.
        $this->get($callback)->assertForbidden();
        $this->get('/auth/callback?code=x')->assertForbidden();
        $this->get('/auth/callback?code=x&state[]=y')->assertForbidden();

        $this->assertGuest();
        Http::assertNothingSent();
    }

    public function test_a_callback_works_once(): void
    {
        $this->user();
        $callback = $this->accounts->approve($this->get('/login'));
        $this->get($callback)->assertRedirect('/dashboard');
        $this->post('/logout');

        $this->get($callback)->assertForbidden();
        $this->assertGuest();
    }

    public function test_a_stale_callback_in_a_second_tab_goes_on_when_already_signed_in(): void
    {
        $this->user();
        $callback = $this->accounts->approve($this->get('/login'));
        $this->get($callback);

        $this->get($callback)->assertRedirect('/dashboard');
        $this->assertAuthenticated();
    }

    public function test_a_token_for_another_sign_in_is_refused(): void
    {
        $this->user();
        $this->signIn(['nonce' => 'another-nonce'])->assertForbidden();
        $this->assertGuest();
    }

    public function test_a_code_is_useless_without_its_pkce_verifier(): void
    {
        $this->user();
        $callback = $this->accounts->approve($this->get('/login'));
        session()->put('magepulse-sso.pending.verifier', 'another-verifier');

        $this->get($callback)->assertServiceUnavailable();
        $this->assertGuest();
    }

    public function test_an_error_from_accounts_shows_a_page_and_does_not_loop(): void
    {
        parse_str((string) parse_url((string) $this->get('/login')->headers->get('Location'), PHP_URL_QUERY), $query);

        $this->get('/auth/callback?error=access_denied&error_description=<script>x&state='.$query['state'])
            ->assertForbidden()->assertSee('cancelled or refused')->assertDontSee('<script>x', false);
        $this->assertGuest();
    }

    public function test_an_accounts_outage_shows_a_page(): void
    {
        $callback = $this->accounts->approve($this->get('/login'));
        Http::swap(new Factory);
        Http::fake(fn () => Http::failedConnection());

        $this->get($callback)->assertServiceUnavailable()->assertSee('did not respond');
        $this->assertGuest();
    }

    public function test_signing_keys_are_cached_and_refetched_for_an_unknown_key_id(): void
    {
        $this->user();
        $this->signIn()->assertRedirect('/dashboard');
        $this->post('/logout');
        $this->signIn()->assertRedirect('/dashboard');
        $this->assertSame(1, $this->accounts->jwksRequests);
        $this->post('/logout');

        $this->accounts->kid = 'test-key-2';
        $this->signIn()->assertRedirect('/dashboard');
        $this->assertSame(2, $this->accounts->jwksRequests);
        $this->assertAuthenticated();
    }

    /**
     * Anyone can post a made-up key ID to the sign-out address, and each refetch is a request to Accounts.
     */
    public function test_made_up_key_ids_cause_one_refetch_in_five_minutes(): void
    {
        $this->user();
        $this->signIn()->assertRedirect('/dashboard');
        $this->post('/logout');

        $this->accounts->kid = 'made-up';
        $token = $this->accounts->logoutToken();
        $this->accounts->kid = 'test-key-1';
        foreach (range(1, 5) as $ignored) {
            $this->post('/auth/backchannel-logout', ['logout_token' => $token])->assertBadRequest();
        }
        $this->assertSame(2, $this->accounts->jwksRequests);
        // People with a known key are not affected.
        $this->signIn()->assertRedirect('/dashboard');
        $this->assertSame(2, $this->accounts->jwksRequests);
        $this->post('/logout');

        $this->travel(301)->seconds();
        $this->accounts->kid = 'test-key-2';
        $this->signIn()->assertRedirect('/dashboard');
        $this->assertSame(3, $this->accounts->jwksRequests);
    }

    /**
     * @return array<string, array{int|null, bool}> seconds from the start of the sign-in to auth_time
     */
    public static function signInTimes(): array
    {
        return [
            'after it started' => [5, true],
            'clocks a little apart' => [-20, true],
            'an old session' => [-60, false],
            'not said' => [null, false],
        ];
    }

    #[DataProvider('signInTimes')]
    public function test_a_forced_sign_in_must_be_a_fresh_one(?int $offset, bool $allowed): void
    {
        $user = $this->user(['is_admin' => true]);
        $authTime = $offset === null ? null : time() + $offset;

        $response = $this->get($this->accounts->approve($this->get('/login?prompt=login'), ['amr' => ['pwd', 'otp', 'mfa'], 'auth_time' => $authTime]));

        if ($allowed) {
            $response->assertRedirect('/dashboard');
            $this->assertAuthenticatedAs($user);
        } else {
            $response->assertForbidden()->assertSee('did not ask you to sign in again');
            $this->assertGuest();
            $this->assertNull($user->refresh()->sso_subject);
        }
    }

    public function test_an_old_session_at_accounts_is_fine_when_no_fresh_sign_in_was_asked_for(): void
    {
        $this->user(['is_admin' => true]);

        $this->signIn(['amr' => ['pwd', 'otp', 'mfa'], 'auth_time' => time() - 86400])->assertRedirect('/dashboard');
    }

    public function test_missing_client_credentials_stop_sign_in_but_not_the_app(): void
    {
        config(['magepulse-sso.client_secret' => null]);

        $this->get('/login')->assertServiceUnavailable()->assertSee('not set up');
    }

    public function test_an_inertia_visit_leaves_the_app_with_a_full_page_load(): void
    {
        $response = $this->get('/login', ['X-Inertia' => 'true']);

        $response->assertStatus(409);
        $this->assertStringStartsWith(FakeIdentityProvider::ISSUER, (string) $response->headers->get('X-Inertia-Location'));
    }

    #[TestWith([null])]
    #[TestWith([''])]
    public function test_signing_out_also_ends_the_accounts_session(?string $unset): void
    {
        config(['magepulse-sso.end_session_endpoint' => $unset]);
        $this->user();
        $this->signIn();
        $idToken = session('magepulse-sso.id_token');

        $location = (string) $this->post('/logout')->assertRedirect()->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);

        $this->assertStringStartsWith(FakeIdentityProvider::ISSUER.'/oauth/logout?', $location);
        $this->assertSame(['id_token_hint' => $idToken, 'client_id' => FakeIdentityProvider::CLIENT_ID, 'post_logout_redirect_uri' => config('app.url')], $query);
        $this->assertGuest();
        $this->assertNull(session('magepulse-sso.id_token'));

        // An Inertia request gets the same address as a full page visit.
        $this->post('/logout', [], ['X-Inertia' => 'true'])->assertStatus(409)->assertHeader('X-Inertia-Location');
    }

    public function test_the_accounts_sign_out_address_can_be_overridden(): void
    {
        config(['magepulse-sso.end_session_endpoint' => 'https://other.example.test/end']);

        $this->assertStringStartsWith('https://other.example.test/end?', (string) $this->post('/logout')->headers->get('Location'));
    }

    public function test_any_other_auth_mode_stops_the_app(): void
    {
        config(['magepulse-sso.mode' => 'local']);

        $this->expectException(LogicException::class);
        (new SsoServiceProvider($this->app))->boot();
    }

    /**
     * A blank line in .env must not turn into a relative or insecure address.
     */
    #[TestWith([''])]
    #[TestWith([null])]
    #[TestWith(['http://accounts.example.test'])]
    #[TestWith(['accounts.example.test'])]
    public function test_an_issuer_that_is_not_https_stops_sign_in(?string $issuer): void
    {
        config(['magepulse-sso.issuer' => $issuer]);

        $this->get('/login')->assertServiceUnavailable()->assertSee('not set up');
        $this->post('/logout')->assertServiceUnavailable();
    }

    /**
     * Only the app can choose where people land, so a link can't send them to another site.
     */
    public function test_the_page_to_return_to_cannot_come_from_the_address(): void
    {
        $this->user();
        $this->get('/login?intended=https://evil.example.test&redirect=https://evil.example.test&return=//evil.example.test');

        $this->signIn()->assertRedirect('/dashboard');
    }

    public function test_the_page_asked_for_survives_a_refused_sign_in(): void
    {
        $this->get('/invitations/abc');
        $this->signIn(['email_verified' => false])->assertForbidden();
        $this->user();

        $this->signIn()->assertRedirect('/invitations/abc');
    }
}
