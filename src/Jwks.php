<?php

namespace MagePulse\Sso;

use Firebase\JWT\JWK;
use Firebase\JWT\Key;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Client\Factory;

/**
 * The public keys Accounts signs ID tokens with.
 */
class Jwks
{
    private const CACHE_KEY = 'magepulse-sso.jwks';

    private const REFETCHED_KEY = 'magepulse-sso.jwks-refetched';

    // The max-age Accounts sends, which its key rotation allows for.
    private const CACHE_SECONDS = 300;

    public function __construct(
        private readonly Factory $http,
        private readonly Repository $cache,
        private readonly string $url,
    ) {}

    /**
     * The key with this ID, refetching in case Accounts has just rotated its keys. Anyone can send a made-up key ID,
     * so that happens once per cache lifetime. Accounts publishes a new key before using it, so nobody should notice.
     */
    public function find(string $kid): ?Key
    {
        $cached = $this->cache->get(self::CACHE_KEY);

        if (! is_array($cached)) {
            return $this->pick($this->fetch(), $kid);
        }

        return $this->pick($cached, $kid)
            ?? ($this->cache->add(self::REFETCHED_KEY, true, self::CACHE_SECONDS) ? $this->pick($this->fetch(), $kid) : null);
    }

    /**
     * @param  array<mixed>  $keys
     */
    private function pick(array $keys, string $kid): ?Key
    {
        foreach ($keys as $jwk) {
            if (is_array($jwk) && ($jwk['kid'] ?? null) === $kid && ($jwk['kty'] ?? null) === 'RSA' && ($jwk['use'] ?? 'sig') === 'sig') {
                return JWK::parseKey(['alg' => 'RS256'] + $jwk);
            }
        }

        return null;
    }

    /**
     * @return array<mixed>
     */
    private function fetch(): array
    {
        $keys = $this->http->timeout(5)->withoutRedirecting()->acceptJson()->get($this->url)->throw()->json('keys');
        if (! is_array($keys) || $keys === []) {
            throw new SignInRefused('Accounts returned no signing keys.', status: 503);
        }

        $this->cache->put(self::CACHE_KEY, $keys, self::CACHE_SECONDS);

        return $keys;
    }
}
