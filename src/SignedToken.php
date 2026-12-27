<?php

namespace MagePulse\Sso;

use Closure;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Throwable;

/**
 * Checks what every token from Accounts has in common: the signature, and exp and iat when present.
 */
class SignedToken
{
    public const LEEWAY_SECONDS = 30;

    /**
     * @param  Closure(string): ?Key  $findKey  looks up a signing key by its key ID
     * @param  string  $kind  starts each refusal in the log, e.g. "ID token"
     * @param  string|null  $type  the "typ" header it must have; null accepts any
     * @return array<mixed>
     *
     * @throws SignInRefused
     */
    public static function claims(string $token, Closure $findKey, string $kind, ?string $type = null): array
    {
        $header = json_decode((string) base64_decode(strtr(explode('.', $token)[0], '-_', '+/')), true);

        // Pinned here, so neither the token nor the key set can choose the algorithm.
        if (! is_array($header) || ($header['alg'] ?? null) !== 'RS256' || ! is_string($header['kid'] ?? null)) {
            throw new SignInRefused("{$kind}: not RS256 with a key ID.");
        }
        if ($type !== null && ($header['typ'] ?? null) !== $type) {
            throw new SignInRefused("{$kind}: wrong type.");
        }

        $key = $findKey($header['kid']);
        if ($key === null) {
            throw new SignInRefused("{$kind}: unknown signing key.");
        }

        // Static in the library, so put it back for any other code in the app that checks tokens.
        $leeway = JWT::$leeway;
        try {
            JWT::$leeway = self::LEEWAY_SECONDS;

            return (array) JWT::decode($token, new Key($key->getKeyMaterial(), 'RS256'));
        } catch (Throwable $e) {
            throw new SignInRefused("{$kind}: ".$e->getMessage(), previous: $e);
        } finally {
            JWT::$leeway = $leeway;
        }
    }
}
