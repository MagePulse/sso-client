<?php

namespace MagePulse\Sso;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Each app implements this and binds it in its service provider.
 */
interface ProvisionsUsers
{
    /**
     * Match on $identity->subject, never on the email alone.
     *
     * @throws SignInRefused when this person may not use the app
     */
    public function findOrCreateUser(Identity $identity): Authenticatable;

    /**
     * Whether this user must have signed in with a second factor (super admins).
     */
    public function requiresMfa(Authenticatable $user): bool;

    /**
     * End everything this person is signed in with here. Someone the app doesn't know is not an error.
     */
    public function endSessions(string $subject): void;
}
