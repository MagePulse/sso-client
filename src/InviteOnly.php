<?php

namespace MagePulse\Sso;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

/**
 * Only people the app already has a row for get in. Anyone can register at Accounts, so signing in there is not enough.
 *
 * @template TUser of Model&Authenticatable
 *
 * @extends LocalUsers<TUser>
 */
class InviteOnly extends LocalUsers
{
    public function findOrCreateUser(Identity $identity): Authenticatable
    {
        return $this->followAccounts($this->findBySubject($identity->subject) ?? $this->acceptInvitation($identity), $identity);
    }

    /**
     * The verified email is used once, to tie the invitation to the Accounts ID. After that only the ID counts.
     *
     * @return TUser
     */
    private function acceptInvitation(Identity $identity): Model&Authenticatable
    {
        $invited = $this->findByEmail($identity);
        if ($invited === null || ! $this->sameEmail($invited, $identity) || ! $this->claim($invited, $identity)) {
            throw new SignInRefused('No open invitation for this Accounts user.', 'Your MagePulse Accounts login does not have access to '.config()->string('app.name').'. Ask an administrator to invite you.');
        }

        return $invited->refresh();
    }
}
