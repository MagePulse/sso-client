<?php

namespace MagePulse\Sso\Tests;

use Firebase\JWT\JWT;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use LogicException;
use MagePulse\Sso\InviteOnly;
use MagePulse\Sso\LogoutTokenValidator;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\Testing\FakeIdentityProvider;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use stdClass;
use Symfony\Component\HttpFoundation\Response;

/**
 * Asserts on rows in `sessions`, because the test client keeps its own sign-in state in memory.
 */
class BackChannelLogoutTest extends TestCase
{
    private const SUBJECT = '01JZZZZZZZZZZZZZZZZZZZZZZZ';

    private const EVERYONE = ['ada-laptop', 'ada-phone', 'grace', 'guest'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->bind(ProvisionsUsers::class, fn () => new InviteOnly(User::class, requiresMfa: fn (User $user) => false));

        $ada = $this->user(['sso_subject' => self::SUBJECT, 'remember_token' => 'ada-token']);
        $grace = $this->user(['email' => 'grace@example.test', 'sso_subject' => 'subject-grace', 'remember_token' => 'grace-token']);
        // Invited, but has never signed in.
        $this->user(['email' => 'invited@example.test']);

        foreach (['ada-laptop' => $ada, 'ada-phone' => $ada, 'grace' => $grace, 'guest' => null] as $id => $user) {
            $this->addSession($id, $user);
        }
    }

    /**
     * @return TestResponse<Response>
     */
    private function send(mixed $token): TestResponse
    {
        return $this->post('/auth/backchannel-logout', ['logout_token' => $token]);
    }

    /**
     * @param  list<string>  $ids
     */
    private function assertSessionsLeft(array $ids): void
    {
        $this->assertSame($ids, DB::table('sessions')->orderBy('id')->pluck('id')->all());
    }

    public function test_a_valid_token_ends_every_session_of_that_person_only(): void
    {
        $response = $this->send($this->accounts->logoutToken())->assertOk();

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertSame([], $response->headers->getCookies());
        $this->assertSessionsLeft(['grace', 'guest']);
        $this->assertSame([null, 'grace-token'], User::whereNotNull('sso_subject')->orderBy('id')->pluck('remember_token')->all());
    }

    /**
     * MySQL finds this row for the wrong subject too.
     */
    public function test_a_subject_that_only_looks_equal_ends_nothing(): void
    {
        User::where('sso_subject', self::SUBJECT)->update(['sso_subject' => 'subject-ada']);
        $this->compareLikeMysql('sso_subject');
        $this->assertTrue(User::where('sso_subject', 'SUBJECT-ADA')->exists());

        $this->send($this->accounts->logoutToken(['sub' => 'SUBJECT-ADA']))->assertOk();
        $this->assertSessionsLeft(self::EVERYONE);
    }

    public function test_a_session_made_by_signing_in_is_ended(): void
    {
        DB::table('sessions')->delete();
        $this->signIn()->assertRedirect('/dashboard');
        $this->assertSame(1, DB::table('sessions')->whereNotNull('user_id')->count());

        $this->send($this->accounts->logoutToken())->assertOk();

        $this->assertSame(0, DB::table('sessions')->whereNotNull('user_id')->count());
    }

    public function test_someone_the_app_does_not_know_gets_the_same_answer(): void
    {
        $this->send($this->accounts->logoutToken(['sub' => 'nobody']))->assertOk();
        $this->assertSessionsLeft(self::EVERYONE);
    }

    public function test_one_of_several_audiences_is_enough(): void
    {
        $this->send($this->accounts->logoutToken(['aud' => ['another-client', FakeIdentityProvider::CLIENT_ID]]))->assertOk();
        $this->assertSessionsLeft(['grace', 'guest']);
    }

    public function test_a_small_clock_difference_is_allowed(): void
    {
        $this->send($this->accounts->logoutToken(['iat' => time() + 10]))->assertOk();
        $this->send($this->accounts->logoutToken(['exp' => time() - 10]))->assertOk();
    }

    /**
     * Each token is valid in all other respects, so each case proves one check.
     *
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function badClaims(): array
    {
        return [
            'wrong issuer' => [['iss' => 'https://evil.example.test'], 'wrong issuer'],
            'no issuer' => [['iss' => null], 'wrong issuer'],
            'wrong audience' => [['aud' => 'another-client'], 'wrong audience'],
            'wrong audiences' => [['aud' => ['another-client', 'a-third']], 'wrong audience'],
            'no audience' => [['aud' => null], 'wrong audience'],
            'expired' => [['iat' => time() - 400, 'exp' => time() - 60], 'Expired token'],
            'no expiry' => [['exp' => null], 'no expiry or issue time'],
            'issued in the future' => [['iat' => time() + 120, 'exp' => time() + 240], 'prior to'],
            'no issue time' => [['iat' => null], 'no expiry or issue time'],
            'no events' => [['events' => null], 'not a back-channel logout event'],
            'another event' => [['events' => ['http://example.test/event' => new stdClass]], 'not a back-channel logout event'],
            'events is a list' => [['events' => [LogoutTokenValidator::EVENT]], 'not a back-channel logout event'],
            'nonce present' => [['nonce' => 'a-nonce'], 'has a nonce'],
            'no subject' => [['sub' => null], 'no subject'],
            'empty subject' => [['sub' => ''], 'no subject'],
            'no token ID' => [['jti' => null], 'no token ID'],
        ];
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    #[DataProvider('badClaims')]
    public function test_a_bad_claim_is_refused_and_sessions_survive(array $claims, string $reason): void
    {
        $this->assertRefused($reason, $this->accounts->logoutToken($claims));
    }

    public function test_another_token_type_is_refused_and_sessions_survive(): void
    {
        $this->assertRefused('wrong type', $this->accounts->logoutToken(type: 'JWT'));
        $this->assertRefused('wrong type', $this->accounts->idToken());
    }

    public function test_a_null_nonce_is_refused_and_sessions_survive(): void
    {
        // The fake drops null claims, so this one is signed by hand, with a key the fake then publishes.
        $claims = json_decode(JWT::urlsafeB64Decode(explode('.', $this->accounts->logoutToken())[1]), true);
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $rsa = openssl_pkey_get_details($key)['rsa'];
        cache()->put('magepulse-sso.jwks', [['kty' => 'RSA', 'kid' => 'by-hand', 'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e'])]]);

        $this->assertRefused('has a nonce', JWT::encode(['nonce' => null] + $claims, $key, 'RS256', 'by-hand', ['typ' => 'logout+jwt']));
    }

    public function test_a_bad_signature_is_refused_and_sessions_survive(): void
    {
        [$header, , $signature] = explode('.', $this->accounts->logoutToken(['sub' => 'nobody']));
        [, $payload] = explode('.', $this->accounts->logoutToken());

        $this->assertRefused('Signature verification failed', "{$header}.{$payload}.{$signature}");
    }

    public function test_an_unknown_key_is_refused_and_sessions_survive(): void
    {
        $token = $this->accounts->logoutToken();
        $this->accounts->kid = 'test-key-2';

        $this->assertRefused('unknown signing key', $token);
    }

    public function test_a_request_without_a_token_is_refused(): void
    {
        $this->post('/auth/backchannel-logout')->assertBadRequest();
        $this->post('/auth/backchannel-logout?logout_token='.$this->accounts->logoutToken())->assertBadRequest();
        $this->send(['a', 'b'])->assertBadRequest();
        $this->send('garbage')->assertBadRequest();
        $this->assertSessionsLeft(self::EVERYONE);
    }

    public function test_a_token_works_once(): void
    {
        $token = $this->accounts->logoutToken();
        $this->send($token)->assertOk();
        // They sign in again.
        DB::table('sessions')->insert(['id' => 'ada-again', 'user_id' => User::where('sso_subject', self::SUBJECT)->sole()->id, 'payload' => '', 'last_activity' => time()]);

        $this->travel(140)->seconds();
        $this->send($token)->assertBadRequest();
        $this->assertSessionsLeft(['ada-again', 'grace', 'guest']);

        $this->send($this->accounts->logoutToken())->assertOk();
        $this->assertSessionsLeft(['grace', 'guest']);
    }

    /**
     * Not a 400: the token may be fine, and Accounts will try again.
     */
    public function test_an_accounts_outage_is_not_blamed_on_the_token(): void
    {
        $token = $this->accounts->logoutToken();
        Http::swap(new Factory);
        Http::fake(fn () => Http::failedConnection());

        $this->send($token)->assertServiceUnavailable();
        $this->assertSessionsLeft(self::EVERYONE);
    }

    public function test_a_session_driver_it_cannot_clear_is_an_error_not_a_success(): void
    {
        config(['session.driver' => 'file']);

        $this->send($this->accounts->logoutToken())->assertServerError();
    }

    /**
     * Such a cache forgets used tokens, so a copy of one would work again.
     */
    #[TestWith(['array'])]
    #[TestWith(['null'])]
    #[TestWith(['session'])]
    public function test_a_cache_that_forgets_used_tokens_is_an_error_and_ends_nothing(string $store): void
    {
        config(['cache.default' => $store, 'cache.stores.null' => ['driver' => 'null'], 'cache.stores.session' => ['driver' => 'session']]);
        $this->app->forgetInstance('cache.store');
        $this->withoutExceptionHandling();

        try {
            $this->send($this->accounts->logoutToken());
            $this->fail('The token was accepted.');
        } catch (LogicException $e) {
            $this->assertStringContainsString('CACHE_STORE', $e->getMessage());
        }
        $this->assertSessionsLeft(self::EVERYONE);
    }

    public function test_an_app_that_reports_no_usage_has_no_usage_endpoint(): void
    {
        $this->assertNull(Route::getRoutes()->getByName('sso.usage'));
        $this->get('/auth/usage', ['Authorization' => 'Bearer '.$this->accounts->usageToken()])->assertNotFound();
    }

    /**
     * Tests skip the CSRF check, so look at the route itself.
     */
    public function test_the_route_has_no_session_or_csrf_check_and_is_rate_limited(): void
    {
        $this->assertSame(['throttle:sso-backchannel-logout'], Route::getRoutes()->getByName('sso.backchannel-logout')?->gatherMiddleware());
        $this->get('/auth/backchannel-logout')->assertMethodNotAllowed();
    }

    private function assertRefused(string $reason, string $token): void
    {
        Log::spy();

        $response = $this->send($token)->assertBadRequest();

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        Log::shouldHaveReceived('warning')->withArgs(fn (string $line) => str_contains($line, $reason) && ! str_contains($line, $token));
        $this->assertSessionsLeft(self::EVERYONE);
    }
}
