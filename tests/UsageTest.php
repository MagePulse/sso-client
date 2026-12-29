<?php

namespace MagePulse\Sso\Tests;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use MagePulse\Sso\OpenSignUp;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\ReportsUsage;
use MagePulse\Sso\Testing\FakeIdentityProvider;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Response;

class UsageTest extends TestCase
{
    private const SUBJECT = '01JZZZZZZZZZZZZZZZZZZZZZZZ';

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app->bind(ProvisionsUsers::class, fn () => new OpenSignUp(User::class, requiresMfa: fn (User $user) => false));
        $app->bind(ReportsUsage::class, fn () => new class implements ReportsUsage
        {
            public function usageFor(Authenticatable $user): array
            {
                return ['Domains monitored' => $user instanceof User && $user->name === 'Ada' ? 12 : 99, 'Open problems' => 0];
            }
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->user(['name' => 'Grace', 'email' => 'grace@example.test', 'sso_subject' => 'subject-grace']);
        $this->user(['name' => 'Ada', 'sso_subject' => self::SUBJECT]);
    }

    /**
     * @return TestResponse<Response>
     */
    private function ask(string $token): TestResponse
    {
        return $this->get('/auth/usage', ['Authorization' => 'Bearer '.$token]);
    }

    public function test_it_reports_the_figures_of_the_person_in_the_token(): void
    {
        $response = $this->ask($this->accounts->usageToken())->assertOk()
            ->assertExactJson(['figures' => [['label' => 'Domains monitored', 'value' => 12], ['label' => 'Open problems', 'value' => 0]]]);

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        $this->assertSame([], $response->headers->getCookies());
        $this->ask($this->accounts->usageToken(['sub' => 'subject-grace']))->assertJsonPath('figures.0.value', 99);
        $this->assertGuest();
    }

    public function test_a_token_may_last_up_to_five_minutes(): void
    {
        $this->ask($this->accounts->usageToken(['exp' => ($now = time()) + 300, 'iat' => $now]))->assertOk();
    }

    public function test_someone_the_app_does_not_know_gets_nothing_and_is_not_created(): void
    {
        $this->ask($this->accounts->usageToken(['sub' => 'nobody', 'email' => 'ada@example.test']))->assertOk()->assertExactJson(['figures' => []]);

        $this->assertSame(2, User::count());
        $this->assertSame(0, DB::table('sessions')->count());
    }

    /**
     * MySQL finds this row for the wrong subject too.
     */
    public function test_a_subject_that_only_looks_equal_gets_nothing(): void
    {
        $this->compareLikeMysql('sso_subject');
        $this->assertTrue(User::where('sso_subject', 'SUBJECT-GRACE')->exists());

        $this->ask($this->accounts->usageToken(['sub' => 'SUBJECT-GRACE']))->assertExactJson(['figures' => []]);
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
            'a list of audiences' => [['aud' => [FakeIdentityProvider::CLIENT_ID, 'another-client']], 'wrong audience'],
            'no audience' => [['aud' => null], 'wrong audience'],
            'expired' => [['iat' => time() - 400, 'exp' => time() - 60], 'Expired token'],
            'no expiry' => [['exp' => null], 'no expiry or issue time'],
            'issued in the future' => [['iat' => time() + 120, 'exp' => time() + 180], 'prior to'],
            'no issue time' => [['iat' => null], 'no expiry or issue time'],
            'lasts too long' => [['iat' => time() - 1, 'exp' => time() + 300], 'lasts too long'],
            'another purpose' => [['purpose' => 'delete'], 'wrong purpose'],
            'no purpose' => [['purpose' => null], 'wrong purpose'],
            'no subject' => [['sub' => null], 'no subject'],
            'empty subject' => [['sub' => ''], 'no subject'],
        ];
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    #[DataProvider('badClaims')]
    public function test_a_bad_claim_is_refused(array $claims, string $reason): void
    {
        $this->assertRefused($reason, $this->accounts->usageToken($claims));
    }

    public function test_other_tokens_from_accounts_are_refused(): void
    {
        $this->assertRefused('wrong type', $this->accounts->idToken());
        $this->assertRefused('wrong type', $this->accounts->logoutToken());
        $this->assertRefused('wrong type', $this->accounts->usageToken(type: 'JWT'));
        // The right type is not enough.
        $this->assertRefused('wrong purpose', $this->accounts->logoutToken(type: 'usage+jwt'));
    }

    public function test_a_usage_token_cannot_sign_anyone_out(): void
    {
        $this->addSession('ada', User::where('sso_subject', self::SUBJECT)->sole());

        $this->post('/auth/backchannel-logout', ['logout_token' => $this->accounts->usageToken()])->assertBadRequest();
        $this->post('/auth/backchannel-logout', ['logout_token' => $this->accounts->usageToken(type: 'logout+jwt')])->assertBadRequest();

        $this->assertSame(1, DB::table('sessions')->where('id', 'ada')->count());
    }

    public function test_a_usage_token_cannot_sign_anyone_in(): void
    {
        $this->get('/login');
        Http::swap(new Factory);
        Http::fake([
            FakeIdentityProvider::ISSUER.'/oauth/token' => Http::response(['id_token' => $this->accounts->usageToken()]),
            FakeIdentityProvider::ISSUER.'/oauth/jwks' => Http::response(['keys' => [$this->accounts->jwk()]]),
        ]);
        Log::spy();
        parse_str((string) parse_url((string) $this->get('/login')->headers->get('Location'), PHP_URL_QUERY), $query);

        $this->get('/auth/callback?'.http_build_query(['code' => 'a-code', 'state' => $query['state']]))->assertForbidden();

        $this->assertGuest();
        Log::shouldHaveReceived('warning')->withArgs(fn (string $line) => str_contains($line, 'wrong nonce'));
    }

    public function test_a_bad_signature_or_unknown_key_is_refused(): void
    {
        [$header, , $signature] = explode('.', $this->accounts->usageToken(['sub' => 'nobody']));
        [, $payload] = explode('.', $token = $this->accounts->usageToken());
        $this->assertRefused('Signature verification failed', "{$header}.{$payload}.{$signature}");

        $this->accounts->kid = 'test-key-2';
        cache()->flush();
        $this->assertRefused('unknown signing key', $token);
    }

    public function test_the_token_is_read_only_from_the_header(): void
    {
        $token = $this->accounts->usageToken();

        $this->get('/auth/usage')->assertUnauthorized();
        $this->get('/auth/usage?access_token='.$token)->assertUnauthorized();
        $this->get('/auth/usage', ['Authorization' => $token])->assertUnauthorized();
        $this->post('/auth/usage', ['access_token' => $token])->assertMethodNotAllowed();
    }

    public function test_an_accounts_outage_is_not_blamed_on_the_token(): void
    {
        $token = $this->accounts->usageToken();
        Http::swap(new Factory);
        Http::fake(fn () => Http::failedConnection());

        $this->ask($token)->assertServiceUnavailable();
    }

    public function test_the_route_has_no_session_and_is_rate_limited(): void
    {
        $this->assertSame(['throttle:300,1,sso-usage'], Route::getRoutes()->getByName('sso.usage')?->gatherMiddleware());
    }

    /**
     * Both kinds of request come from Accounts' one address, so they need separate limits.
     */
    public function test_asking_for_usage_does_not_use_up_the_sign_out_limit(): void
    {
        for ($i = 0; $i < 60; $i++) {
            $this->get('/auth/usage')->assertUnauthorized();
        }

        $this->post('/auth/backchannel-logout', ['logout_token' => $this->accounts->logoutToken()])->assertOk();
    }

    private function assertRefused(string $reason, string $token): void
    {
        Log::spy();

        $response = $this->ask($token)->assertUnauthorized()->assertJsonMissingPath('figures');

        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        Log::shouldHaveReceived('warning')->withArgs(fn (string $line) => str_contains($line, $reason) && ! str_contains($line, $token));
    }
}
