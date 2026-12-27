<?php

namespace MagePulse\Sso\Http;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use MagePulse\Sso\AccountsClient;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\SignedToken;
use MagePulse\Sso\SignInRefused;
use Symfony\Component\HttpFoundation\Response;

class SignInController
{
    public const CALLBACK_PATH = 'auth/callback';

    private const PENDING = 'magepulse-sso.pending';

    private const ID_TOKEN = 'magepulse-sso.id_token';

    public function __construct(private readonly AccountsClient $accounts) {}

    public function redirect(Request $request): Response
    {
        if (Auth::check()) {
            return redirect()->intended(config('magepulse-sso.home'));
        }

        return $this->start($request, $request->query('prompt') === 'login');
    }

    public function callback(Request $request, ProvisionsUsers $users): Response
    {
        // Pulled, so each state works once.
        $pending = $this->pending($request);
        $state = $request->query('state');
        $code = $request->query('code');

        try {
            if ($pending === null || ! is_string($state) || ! hash_equals($pending['state'], $state)) {
                // Another tab may have finished signing in first.
                return Auth::check()
                    ? redirect()->intended(config('magepulse-sso.home'))
                    : throw new SignInRefused('Callback state does not match.', 'Your sign-in expired. Please try again.');
            }
            if (! is_string($code) || $code === '') {
                throw new SignInRefused('Accounts sent no code.', 'Sign-in was cancelled or refused by MagePulse Accounts.');
            }

            $idToken = $this->accounts->exchangeCode($code, $pending['verifier']);
            $identity = $this->accounts->identify($idToken, $pending['nonce']);
            // prompt=login only asks. This proves Accounts did it, and didn't reuse an old session.
            if ($pending['forced'] && ($identity->authTime ?? 0) < $pending['started'] - SignedToken::LEEWAY_SECONDS) {
                throw new SignInRefused('No fresh sign-in at Accounts after prompt=login.', 'MagePulse Accounts did not ask you to sign in again. Please try again.');
            }
            $user = $users->findOrCreateUser($identity);

            if ($users->requiresMfa($user) && ! $identity->usedMfa()) {
                // "Remember me" at Accounts skips the second factor, so ask once for a real sign-in. Only once, or it could loop.
                if (! $pending['forced']) {
                    return $this->start($request, true);
                }

                throw new SignInRefused('Super admin signed in without a second factor.', 'Your account needs two-factor authentication or a passkey. Set one up in MagePulse Accounts, then sign in with it.');
            }
        } catch (SignInRefused $e) {
            return $this->refused($e);
        }

        Auth::login($user);
        $request->session()->regenerate();
        $request->session()->put(self::ID_TOKEN, $idToken);

        return redirect()->intended(config('magepulse-sso.home'));
    }

    public function logout(Request $request): Response
    {
        $idToken = $request->session()->get(self::ID_TOKEN);

        Auth::logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        try {
            return $this->leaveTo($request, $this->accounts->endSessionUrl(is_string($idToken) ? $idToken : null));
        } catch (SignInRefused $e) {
            return $this->refused($e);
        }
    }

    private function start(Request $request, bool $forceLogin): Response
    {
        $pending = ['state' => Str::random(40), 'nonce' => Str::random(40), 'verifier' => Str::random(64), 'forced' => $forceLogin, 'started' => time()];

        try {
            $url = $this->accounts->authorizeUrl($pending['state'], $pending['nonce'], $pending['verifier'], $forceLogin);
        } catch (SignInRefused $e) {
            return $this->refused($e);
        }

        $request->session()->put(self::PENDING, $pending);

        return $this->leaveTo($request, $url);
    }

    /**
     * @return array{state: string, nonce: string, verifier: string, forced: bool, started: int}|null
     */
    private function pending(Request $request): ?array
    {
        $pending = $request->session()->pull(self::PENDING);
        if (! is_array($pending) || ! is_string($pending['state'] ?? null) || ! is_string($pending['nonce'] ?? null) || ! is_string($pending['verifier'] ?? null) || ! is_int($pending['started'] ?? null)) {
            return null;
        }

        return ['state' => $pending['state'], 'nonce' => $pending['nonce'], 'verifier' => $pending['verifier'], 'forced' => ($pending['forced'] ?? null) === true, 'started' => $pending['started']];
    }

    /**
     * Inertia's requests can't follow a redirect to another site, so they get a full page visit.
     */
    private function leaveTo(Request $request, string $url): Response
    {
        return $request->headers->has('X-Inertia')
            ? response('', 409, ['X-Inertia-Location' => $url])
            : redirect()->away($url);
    }

    /**
     * A page, not a redirect, so a refusal can't loop.
     */
    private function refused(SignInRefused $e): Response
    {
        Log::warning('Sign-in refused: '.$e->getMessage());

        return response()->view('magepulse-sso::refused', ['reason' => $e->publicMessage], $e->status);
    }
}
