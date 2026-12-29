<?php

namespace MagePulse\Sso\Http;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Log;
use LogicException;
use MagePulse\Sso\AccountsClient;
use MagePulse\Sso\LocalUsers;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\ReportsUsage;
use MagePulse\Sso\SignInRefused;

/**
 * Accounts calls this, server to server, to show one person's figures on their dashboard. Read-only.
 */
class UsageController
{
    public const PATH = 'auth/usage';

    public function __invoke(Request $request, AccountsClient $accounts, ProvisionsUsers $users, ReportsUsage $usage): JsonResponse
    {
        if (! $users instanceof LocalUsers) {
            throw new LogicException('To report usage, the ProvisionsUsers binding must extend InviteOnly or OpenSignUp.');
        }

        try {
            // Not bearerToken(): that also reads the token from the address or the body.
            $header = (string) $request->headers->get('Authorization');
            $subject = $accounts->usageSubject(str_starts_with($header, 'Bearer ') ? substr($header, 7) : '');
        } catch (SignInRefused $e) {
            Log::warning('Usage request refused: '.$e->getMessage());

            // 503 means Accounts' keys could not be fetched, so the token may be fine.
            return $this->answer(['message' => 'Refused.'], $e->status === 503 ? 503 : 401);
        }

        $user = $users->knownUser($subject);
        $figures = [];
        foreach ($user === null ? [] : $usage->usageFor($user) as $label => $value) {
            $figures[] = ['label' => $label, 'value' => $value];
        }

        return $this->answer(['figures' => $figures], 200);
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function answer(array $data, int $status): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }
}
