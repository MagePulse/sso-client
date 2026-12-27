<?php

namespace MagePulse\Sso\Tests;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use MagePulse\Sso\Identity;
use MagePulse\Sso\IdTokenValidator;
use MagePulse\Sso\SignInRefused;
use MagePulse\Sso\Testing\FakeIdentityProvider;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Every refused token is valid in all other respects, so each test proves one check.
 */
class IdTokenValidatorTest extends TestCase
{
    private const NONCE = 'the-nonce';

    private FakeIdentityProvider $accounts;

    protected function setUp(): void
    {
        $this->accounts = new FakeIdentityProvider;
    }

    private function validate(string $token, string $nonce = self::NONCE, string $clientId = FakeIdentityProvider::CLIENT_ID): Identity
    {
        $jwk = $this->accounts->jwk();
        $find = fn (string $kid): ?Key => $kid === $jwk['kid'] ? JWK::parseKey($jwk) : null;

        return (new IdTokenValidator($find, FakeIdentityProvider::ISSUER, $clientId))->validate($token, $nonce);
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function token(array $claims = []): string
    {
        return $this->accounts->idToken(['nonce' => self::NONCE, ...$claims]);
    }

    private function assertRefused(string $reason, string $token, string $nonce = self::NONCE, string $clientId = FakeIdentityProvider::CLIENT_ID): void
    {
        try {
            $this->validate($token, $nonce, $clientId);
        } catch (SignInRefused $e) {
            $this->assertStringContainsString($reason, $e->getMessage());

            return;
        }
        $this->fail("Accepted a token that should fail with: {$reason}");
    }

    public function test_a_valid_token_gives_the_identity(): void
    {
        $identity = $this->validate($this->token(['sub' => 'subject-1', 'auth_time' => 1790000000, 'amr' => ['pwd', 'otp', 'mfa']]));

        $this->assertEquals(new Identity('subject-1', 'ada@example.test', 'Ada Lovelace', ['pwd', 'otp', 'mfa'], 1790000000), $identity);
        $this->assertTrue($identity->usedMfa());
    }

    /**
     * Accounts leaves both out when a "remember me" cookie restored the session.
     */
    public function test_missing_amr_and_auth_time_are_accepted_but_are_not_mfa(): void
    {
        $identity = $this->validate($this->token(['amr' => null, 'auth_time' => null]));

        $this->assertSame([], $identity->amr);
        $this->assertNull($identity->authTime);
        $this->assertFalse($identity->usedMfa());
    }

    public function test_an_amr_that_is_not_a_list_of_strings_is_not_mfa(): void
    {
        $this->assertFalse($this->validate($this->token(['amr' => 'mfa']))->usedMfa());
        $this->assertFalse($this->validate($this->token(['amr' => [true, 1]]))->usedMfa());
        $this->assertFalse($this->validate($this->token(['amr' => ['pwd', 'otp']]))->usedMfa());
    }

    /**
     * @return array<string, array{array<string, mixed>, string}>
     */
    public static function badClaims(): array
    {
        return [
            'another issuer' => [['iss' => 'https://evil.example.test'], 'wrong issuer'],
            'issuer with a trailing slash' => [['iss' => FakeIdentityProvider::ISSUER.'/'], 'wrong issuer'],
            'no issuer' => [['iss' => null], 'wrong issuer'],
            'another app' => [['aud' => 'another-client'], 'wrong audience'],
            'several audiences' => [['aud' => [FakeIdentityProvider::CLIENT_ID, 'another-client']], 'wrong audience'],
            'no audience' => [['aud' => null], 'wrong audience'],
            'expired' => [['iat' => time() - 400, 'exp' => time() - 60], 'Expired token'],
            'no expiry' => [['exp' => null], 'no expiry'],
            'no issue time' => [['iat' => null], 'no expiry or issue time'],
            'issued in the future' => [['iat' => time() + 120], 'prior to'],
            'another nonce' => [['nonce' => 'another-nonce'], 'wrong nonce'],
            'no nonce' => [['nonce' => null], 'wrong nonce'],
            'nonce is not a string' => [['nonce' => true], 'wrong nonce'],
            'no subject' => [['sub' => null], 'no subject'],
            'empty subject' => [['sub' => ''], 'no subject'],
            'subject is not a string' => [['sub' => 1], 'no subject'],
            'no email' => [['email' => null], 'no email or name'],
            'empty email' => [['email' => ''], 'no email or name'],
            'no name' => [['name' => null], 'no email or name'],
            'unverified email' => [['email_verified' => false], 'email not verified'],
            'no email_verified' => [['email_verified' => null], 'email not verified'],
            'email_verified is not a boolean' => [['email_verified' => 'true'], 'email not verified'],
        ];
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    #[DataProvider('badClaims')]
    public function test_a_bad_claim_is_refused(array $claims, string $reason): void
    {
        $this->assertRefused($reason, $this->token($claims));
    }

    public function test_an_empty_expected_nonce_or_client_id_never_matches(): void
    {
        $this->assertRefused('wrong nonce', $this->token(['nonce' => '']), nonce: '');
        $this->assertRefused('wrong audience', $this->token(['aud' => '']), clientId: '');
    }

    public function test_a_small_clock_difference_is_allowed(): void
    {
        $this->assertSame('ada@example.test', $this->validate($this->token(['iat' => time() + 10]))->email);
        $this->assertSame('ada@example.test', $this->validate($this->token(['exp' => time() - 10]))->email);
    }

    public function test_the_clock_allowance_does_not_leak_into_the_rest_of_the_app(): void
    {
        JWT::$leeway = 5;
        try {
            $this->validate($this->token());
            $this->assertRefused('Expired token', $this->token(['exp' => time() - 60]));

            $this->assertSame(5, JWT::$leeway);
        } finally {
            JWT::$leeway = 0;
        }
    }

    public function test_changed_claims_are_refused(): void
    {
        [$header, , $signature] = explode('.', $this->token());
        [, $payload] = explode('.', $this->token(['sub' => 'someone-else']));

        $this->assertRefused('Signature verification failed', "{$header}.{$payload}.{$signature}");
    }

    public function test_a_token_signed_by_another_key_with_our_key_id_is_refused(): void
    {
        $attacker = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);

        $this->assertRefused('Signature verification failed', JWT::encode($this->claims(), $attacker, 'RS256', $this->accounts->kid));
    }

    public function test_an_unknown_key_id_is_refused(): void
    {
        $token = $this->token();
        $this->accounts->kid = 'test-key-2';

        $this->assertRefused('unknown signing key', $token);
    }

    public function test_other_algorithms_are_refused(): void
    {
        $publicKey = openssl_pkey_get_details(JWK::parseKey($this->accounts->jwk())->getKeyMaterial())['key'];
        $unsigned = JWT::urlsafeB64Encode('{"alg":"none","kid":"test-key-1"}').'.'.explode('.', $this->token())[1].'.';

        // Signed with our public key as if it were a shared secret.
        $this->assertRefused('not RS256', JWT::encode($this->claims(), $publicKey, 'HS256', $this->accounts->kid));
        $this->assertRefused('not RS256', $unsigned);
    }

    public function test_a_token_without_a_key_id_or_that_is_not_a_token_is_refused(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);

        $this->assertRefused('not RS256 with a key ID', JWT::encode($this->claims(), $key, 'RS256'));
        $this->assertRefused('not RS256', 'garbage');
        $this->assertRefused('not RS256', '');
    }

    /**
     * @return array<string, mixed>
     */
    private function claims(): array
    {
        return json_decode(JWT::urlsafeB64Decode(explode('.', $this->token())[1]), true);
    }
}
