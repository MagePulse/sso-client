<?php

namespace MagePulse\Sso\Testing;

use Firebase\JWT\JWT;
use Illuminate\Foundation\Testing\TestCase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use MagePulse\Sso\LogoutTokenValidator;
use MagePulse\Sso\UsageTokenValidator;
use OpenSSLAsymmetricKey;
use RuntimeException;
use stdClass;
use Symfony\Component\HttpFoundation\Response;

/**
 * Stands in for MagePulse Accounts in feature tests. Only test code can switch it on.
 *
 *     $accounts = FakeIdentityProvider::start();
 *     $accounts->signIn($this, ['email' => 'ada@example.test'])->assertRedirect('/dashboard');
 */
class FakeIdentityProvider
{
    public const ISSUER = 'https://accounts.example.test';

    public const CLIENT_ID = 'test-client';

    private const CLIENT_SECRET = 'test-client-secret';

    /** @var array<string, OpenSSLAsymmetricKey> */
    private static array $keys = [];

    public string $kid = 'test-key-1';

    public int $jwksRequests = 0;

    /** @var array<string, array{challenge: string, redirect_uri: string, id_token: string}> */
    private array $codes = [];

    public static function start(): self
    {
        $fake = new self;
        config([
            'magepulse-sso.issuer' => self::ISSUER,
            'magepulse-sso.client_id' => self::CLIENT_ID,
            'magepulse-sso.client_secret' => self::CLIENT_SECRET,
        ]);
        Http::fake([
            self::ISSUER.'/oauth/token' => fn (Request $request) => $fake->token($request),
            self::ISSUER.'/oauth/jwks' => fn () => $fake->jwks(),
        ]);

        return $fake;
    }

    /**
     * The whole sign-in, as a browser would do it.
     *
     * @param  array<string, mixed>  $claims  merged over a normal person's claims; null removes one
     * @return TestResponse<Response>
     */
    public function signIn(TestCase $test, array $claims = []): TestResponse
    {
        return $test->get($this->approve($test->get('/login'), $claims));
    }

    /**
     * What Accounts does once the person has signed in there: returns the callback URL to visit.
     *
     * @param  TestResponse<Response>  $redirect
     * @param  array<string, mixed>  $claims
     */
    public function approve(TestResponse $redirect, array $claims = []): string
    {
        parse_str((string) parse_url((string) $redirect->headers->get('Location'), PHP_URL_QUERY), $parameters);
        $query = array_filter($parameters, is_string(...));
        $code = Str::random(32);
        $this->codes[$code] = [
            'challenge' => $query['code_challenge'],
            'redirect_uri' => $query['redirect_uri'],
            'id_token' => $this->idToken(['nonce' => $query['nonce'], ...$claims]),
        ];

        return $query['redirect_uri'].'?'.http_build_query(['code' => $code, 'state' => $query['state']]);
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    public function idToken(array $claims = []): string
    {
        return JWT::encode(array_filter([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'sub' => '01JZZZZZZZZZZZZZZZZZZZZZZZ',
            'iat' => time(),
            'exp' => time() + 300,
            'auth_time' => time(),
            'amr' => ['pwd'],
            'email' => 'ada@example.test',
            'email_verified' => true,
            'name' => 'Ada Lovelace',
            ...$claims,
        ], fn ($value) => $value !== null), $this->key(), 'RS256', $this->kid);
    }

    /**
     * What Accounts posts to the app when someone signs out there.
     *
     * @param  array<string, mixed>  $claims  merged over a normal token's claims; null removes one
     */
    public function logoutToken(array $claims = [], string $type = LogoutTokenValidator::TYPE): string
    {
        return JWT::encode(array_filter([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'sub' => '01JZZZZZZZZZZZZZZZZZZZZZZZ',
            'iat' => time(),
            'exp' => time() + 120,
            'jti' => (string) Str::uuid(),
            'events' => [LogoutTokenValidator::EVENT => new stdClass],
            ...$claims,
        ], fn ($value) => $value !== null), $this->key(), 'RS256', $this->kid, ['typ' => $type]);
    }

    /**
     * What Accounts sends to ask for a person's usage figures.
     *
     * @param  array<string, mixed>  $claims  merged over a normal token's claims; null removes one
     */
    public function usageToken(array $claims = [], string $type = UsageTokenValidator::TYPE): string
    {
        return JWT::encode(array_filter([
            'iss' => self::ISSUER,
            'aud' => self::CLIENT_ID,
            'sub' => '01JZZZZZZZZZZZZZZZZZZZZZZZ',
            'iat' => time(),
            'exp' => time() + 60,
            'jti' => (string) Str::uuid(),
            'purpose' => UsageTokenValidator::PURPOSE,
            ...$claims,
        ], fn ($value) => $value !== null), $this->key(), 'RS256', $this->kid, ['typ' => $type]);
    }

    /**
     * @return array<string, string>
     */
    public function jwk(): array
    {
        $details = openssl_pkey_get_details($this->key());
        $rsa = $details === false ? null : $details['rsa'];
        if (! is_array($rsa) || ! is_string($rsa['n'] ?? null) || ! is_string($rsa['e'] ?? null)) {
            throw new RuntimeException('Could not read the test key.');
        }

        return ['kty' => 'RSA', 'alg' => 'RS256', 'use' => 'sig', 'kid' => $this->kid, 'n' => JWT::urlsafeB64Encode($rsa['n']), 'e' => JWT::urlsafeB64Encode($rsa['e'])];
    }

    private function key(): OpenSSLAsymmetricKey
    {
        return self::$keys[$this->kid] ??= openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA])
            ?: throw new RuntimeException('Could not make a test key.');
    }

    private function jwks(): mixed
    {
        $this->jwksRequests++;

        return Http::response(['keys' => [$this->jwk()]]);
    }

    /**
     * Checks what the real token endpoint checks, so a broken client fails here too.
     */
    private function token(Request $request): mixed
    {
        $form = array_filter($request->data(), is_string(...)) + array_fill_keys(['grant_type', 'client_id', 'client_secret', 'redirect_uri', 'code', 'code_verifier'], '');
        $issued = $this->codes[$form['code']] ?? null;
        unset($this->codes[$form['code']]);

        $valid = $issued !== null
            && $form['grant_type'] === 'authorization_code'
            && $form['client_id'] === self::CLIENT_ID
            && $form['client_secret'] === self::CLIENT_SECRET
            && $form['redirect_uri'] === $issued['redirect_uri']
            && JWT::urlsafeB64Encode(hash('sha256', $form['code_verifier'], true)) === $issued['challenge'];

        return $valid
            ? Http::response(['token_type' => 'Bearer', 'access_token' => 'unused', 'id_token' => $issued['id_token']])
            : Http::response(['error' => 'invalid_grant'], 400);
    }
}
