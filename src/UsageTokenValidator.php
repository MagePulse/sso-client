<?php

namespace MagePulse\Sso;

use Closure;
use Firebase\JWT\Key;

/**
 * Checks the token Accounts sends when it asks for one person's usage figures.
 */
class UsageTokenValidator
{
    public const TYPE = 'usage+jwt';

    public const PURPOSE = 'usage';

    /** Accounts' tokens last 60 seconds. This stops a long-lived one being accepted by mistake. */
    private const MAX_LIFETIME_SECONDS = 300;

    /**
     * @param  Closure(string): ?Key  $findKey  looks up a signing key by its key ID
     */
    public function __construct(
        private readonly Closure $findKey,
        private readonly string $issuer,
        private readonly string $clientId,
    ) {}

    /**
     * @return string the Accounts ID of the person to report on
     *
     * @throws SignInRefused
     */
    public function validate(string $token): string
    {
        $claims = SignedToken::claims($token, $this->findKey, 'Usage token', self::TYPE);

        if (($claims['iss'] ?? null) !== $this->issuer) {
            throw new SignInRefused('Usage token: wrong issuer.');
        }
        // Accounts sends one audience as a string, so a list is refused too.
        if ($this->clientId === '' || ($claims['aud'] ?? null) !== $this->clientId) {
            throw new SignInRefused('Usage token: wrong audience.');
        }
        // The library checks these only when they are present.
        if (! is_int($claims['exp'] ?? null) || ! is_int($claims['iat'] ?? null)) {
            throw new SignInRefused('Usage token: no expiry or issue time.');
        }
        if ($claims['exp'] - $claims['iat'] > self::MAX_LIFETIME_SECONDS) {
            throw new SignInRefused('Usage token: lasts too long.');
        }
        if (($claims['purpose'] ?? null) !== self::PURPOSE) {
            throw new SignInRefused('Usage token: wrong purpose.');
        }
        if (! is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new SignInRefused('Usage token: no subject.');
        }

        return $claims['sub'];
    }
}
