<?php

namespace MagePulse\Sso;

use Closure;
use Firebase\JWT\Key;

/**
 * Checks an ID token (OpenID Connect Core 3.1.3.7) and returns who it identifies.
 */
class IdTokenValidator
{
    /**
     * @param  Closure(string): ?Key  $findKey  looks up a signing key by its key ID
     */
    public function __construct(
        private readonly Closure $findKey,
        private readonly string $issuer,
        private readonly string $clientId,
    ) {}

    /**
     * @throws SignInRefused
     */
    public function validate(string $idToken, string $nonce): Identity
    {
        $claims = SignedToken::claims($idToken, $this->findKey, 'ID token');

        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new SignInRefused('ID token: wrong issuer.');
        }
        // Accounts sends one audience as a string, so a list is refused too.
        if ($this->clientId === '' || ($claims['aud'] ?? null) !== $this->clientId) {
            throw new SignInRefused('ID token: wrong audience.');
        }
        // The library checks these only when they are present.
        if (! is_int($claims['exp'] ?? null) || ! is_int($claims['iat'] ?? null)) {
            throw new SignInRefused('ID token: no expiry or issue time.');
        }
        if ($nonce === '' || ! is_string($claims['nonce'] ?? null) || ! hash_equals($nonce, $claims['nonce'])) {
            throw new SignInRefused('ID token: wrong nonce.');
        }
        if (! is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new SignInRefused('ID token: no subject.');
        }
        if (! is_string($claims['email'] ?? null) || $claims['email'] === '' || ! is_string($claims['name'] ?? null)) {
            throw new SignInRefused('ID token: no email or name.');
        }
        if (($claims['email_verified'] ?? null) !== true) {
            throw new SignInRefused('ID token: email not verified.', 'Verify your email address in MagePulse Accounts, then sign in again.');
        }

        // Accounts leaves out amr and auth_time when a "remember me" cookie restored the session.
        $amr = $claims['amr'] ?? [];

        return new Identity(
            subject: $claims['sub'],
            email: $claims['email'],
            name: $claims['name'],
            amr: is_array($amr) ? array_values(array_filter($amr, is_string(...))) : [],
            authTime: is_int($claims['auth_time'] ?? null) ? $claims['auth_time'] : null,
        );
    }
}
