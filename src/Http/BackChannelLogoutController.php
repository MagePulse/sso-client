<?php

namespace MagePulse\Sso\Http;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Log;
use MagePulse\Sso\AccountsClient;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\SignInRefused;

/**
 * Accounts calls this, server to server, when someone signs out there.
 */
class BackChannelLogoutController
{
    public const PATH = 'auth/backchannel-logout';

    public function __invoke(Request $request, AccountsClient $accounts, ProvisionsUsers $users): Response
    {
        $token = $request->post('logout_token');

        try {
            $subject = $accounts->loggedOutSubject(is_string($token) ? $token : '');
        } catch (SignInRefused $e) {
            Log::warning('Back-channel logout refused: '.$e->getMessage());

            // 503 means Accounts' keys could not be fetched, so the token may be fine.
            return $this->answer($e->status === 503 ? 503 : 400);
        }

        $users->endSessions($subject);

        return $this->answer(200);
    }

    private function answer(int $status): Response
    {
        return response('', $status, ['Cache-Control' => 'no-store']);
    }
}
