<?php

namespace MagePulse\Sso;

use Closure;
use Firebase\JWT\Key;
use stdClass;

/**
 * Checks a logout token (OpenID Connect Back-Channel Logout 1.0, section 2.6).
 */
class LogoutTokenValidator
{
    public const TYPE = 'logout+jwt';

    public const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * @param  Closure(string): ?Key  $findKey  looks up a signing key by its key ID
     */
    public function __construct(
        private readonly Closure $findKey,
        private readonly string $issuer,
        private readonly string $clientId,
    ) {}

    /**
     * @return array{sub: string, jti: string, exp: int}
     *
     * @throws SignInRefused
     */
    public function validate(string $token): array
    {
        $claims = SignedToken::claims($token, $this->findKey, 'Logout token', self::TYPE);

        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new SignInRefused('Logout token: wrong issuer.');
        }
        if ($this->clientId === '' || ! in_array($this->clientId, (array) ($claims['aud'] ?? null), true)) {
            throw new SignInRefused('Logout token: wrong audience.');
        }
        // The library checks these only when they are present.
        if (! is_int($claims['exp'] ?? null) || ! is_int($claims['iat'] ?? null)) {
            throw new SignInRefused('Logout token: no expiry or issue time.');
        }
        if (! ($claims['events'] ?? null) instanceof stdClass || ! property_exists($claims['events'], self::EVENT)) {
            throw new SignInRefused('Logout token: not a back-channel logout event.');
        }
        // Even a null nonce is refused: it marks a token made for signing in.
        if (array_key_exists('nonce', $claims)) {
            throw new SignInRefused('Logout token: has a nonce.');
        }
        if (! is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new SignInRefused('Logout token: no subject.');
        }
        if (! is_string($claims['jti'] ?? null) || $claims['jti'] === '') {
            throw new SignInRefused('Logout token: no token ID.');
        }

        return ['sub' => $claims['sub'], 'jti' => $claims['jti'], 'exp' => $claims['exp']];
    }
}
