<?php

namespace MagePulse\Sso;

use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\NullStore;
use Illuminate\Cache\SessionStore;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\HttpClientException;
use Illuminate\Http\Client\RequestException;
use LogicException;
use MagePulse\Sso\Http\SignInController;

/**
 * Talks to MagePulse Accounts: authorisation code flow with PKCE, as a confidential client.
 */
class AccountsClient
{
    public function __construct(
        private readonly Factory $http,
        private readonly Repository $cache,
    ) {}

    public function authorizeUrl(string $state, string $nonce, string $verifier, bool $forceLogin = false): string
    {
        if ($this->config('client_id') === '' || $this->config('client_secret') === '') {
            throw new SignInRefused('ACCOUNTS_CLIENT_ID or ACCOUNTS_CLIENT_SECRET is not set.', 'Sign-in is not set up yet.', 503);
        }

        return $this->issuer().'/oauth/authorize?'.http_build_query([
            'response_type' => 'code',
            'client_id' => $this->config('client_id'),
            'redirect_uri' => $this->redirectUri(),
            'scope' => 'openid email profile',
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
            ...($forceLogin ? ['prompt' => 'login'] : []),
        ]);
    }

    /**
     * Swap the one-time code for an ID token. The access token is dropped: apps don't need it.
     */
    public function exchangeCode(string $code, string $verifier): string
    {
        try {
            $idToken = $this->http->asForm()->acceptJson()->timeout(10)->withoutRedirecting()
                ->post($this->issuer().'/oauth/token', [
                    'grant_type' => 'authorization_code',
                    'client_id' => $this->config('client_id'),
                    'client_secret' => $this->config('client_secret'),
                    'redirect_uri' => $this->redirectUri(),
                    'code' => $code,
                    'code_verifier' => $verifier,
                ])->throw()->json('id_token');
        } catch (HttpClientException $e) {
            throw $this->unavailable($e);
        }

        return is_string($idToken) ? $idToken : throw new SignInRefused('Accounts returned no ID token.', status: 503);
    }

    public function identify(string $idToken, string $nonce): Identity
    {
        try {
            return (new IdTokenValidator($this->jwks()->find(...), $this->issuer(), $this->config('client_id')))->validate($idToken, $nonce);
        } catch (HttpClientException $e) {
            throw $this->unavailable($e);
        }
    }

    /**
     * Who Accounts says has signed out. Each token works once, so a copy can't end a later session.
     */
    public function loggedOutSubject(string $logoutToken): string
    {
        $store = $this->cache->getStore();
        if ($store instanceof ArrayStore || $store instanceof NullStore || $store instanceof SessionStore) {
            throw new LogicException('CACHE_STORE must keep data between requests (not "array", "null" or "session"), or a used logout token could be used again.');
        }

        try {
            $claims = (new LogoutTokenValidator($this->jwks()->find(...), $this->issuer(), $this->config('client_id')))->validate($logoutToken);
        } catch (HttpClientException $e) {
            throw $this->unavailable($e);
        }

        if (! $this->cache->add('magepulse-sso.logout.'.hash('sha256', $claims['jti']), true, $claims['exp'] - time() + SignedToken::LEEWAY_SECONDS)) {
            throw new SignInRefused('Logout token: already used.');
        }

        return $claims['sub'];
    }

    /**
     * Whose figures Accounts is asking for. A copied token could only read the same counts for its last few seconds, so
     * unlike a logout token it isn't remembered.
     */
    public function usageSubject(string $usageToken): string
    {
        try {
            return (new UsageTokenValidator($this->jwks()->find(...), $this->issuer(), $this->config('client_id')))->validate($usageToken);
        } catch (HttpClientException $e) {
            throw $this->unavailable($e);
        }
    }

    /**
     * Where to send the browser to end the Accounts session too.
     */
    public function endSessionUrl(?string $idToken): string
    {
        // Here, not in the config file: a key left blank in .env is '', which env()'s default doesn't replace.
        $endpoint = $this->config('end_session_endpoint') ?: $this->issuer().'/oauth/logout';

        return $endpoint.'?'.http_build_query(array_filter([
            'id_token_hint' => $idToken,
            'client_id' => $this->config('client_id'),
            'post_logout_redirect_uri' => $this->appUrl(),
        ]));
    }

    private function jwks(): Jwks
    {
        return new Jwks($this->http, $this->cache, $this->issuer().'/oauth/jwks');
    }

    /**
     * Never a fallback: a blank or plain http address would send the client secret to the wrong place, or in the clear.
     */
    private function issuer(): string
    {
        $issuer = $this->config('issuer');

        return str_starts_with($issuer, 'https://') ? $issuer
            : throw new SignInRefused('ACCOUNTS_ISSUER is not an https address.', 'Sign-in is not set up yet.', 503);
    }

    // Built from APP_URL, not the request, because Accounts matches it exactly.
    private function redirectUri(): string
    {
        return $this->appUrl().'/'.SignInController::CALLBACK_PATH;
    }

    private function appUrl(): string
    {
        return rtrim(config()->string('app.url'), '/');
    }

    private function config(string $key): string
    {
        $value = config("magepulse-sso.{$key}");

        return is_string($value) ? $value : '';
    }

    private function unavailable(HttpClientException $e): SignInRefused
    {
        // The status only: the response or request could hold the code or the secret.
        $status = $e instanceof RequestException ? 'HTTP '.$e->response->status() : 'no connection';

        return new SignInRefused("Accounts request failed: {$status}.", 'MagePulse Accounts did not respond as expected. Please try again.', 503);
    }
}
