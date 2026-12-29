<?php

namespace MagePulse\Sso;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use LogicException;

/**
 * What the shipped resolvers share. The app's users table needs a nullable, unique "sso_subject" column.
 *
 * @template TUser of Model&Authenticatable
 */
abstract class LocalUsers implements ProvisionsUsers
{
    /**
     * @param  class-string<TUser>  $model
     * @param  Closure(TUser): bool  $requiresMfa  who must use a second factor, normally the app's super admins
     */
    public function __construct(
        protected readonly string $model,
        private readonly Closure $requiresMfa,
    ) {}

    public function requiresMfa(Authenticatable $user): bool
    {
        return ! $user instanceof $this->model || ($this->requiresMfa)($user);
    }

    public function endSessions(string $subject): void
    {
        $this->requireDatabaseSessions();

        $user = $this->findBySubject($subject);
        if ($user !== null) {
            $this->endSessionsOf($user);
        }
    }

    /**
     * The local user with exactly this Accounts ID, or null. Never makes or links one.
     *
     * @return TUser|null
     */
    public function knownUser(string $subject): (Model&Authenticatable)|null
    {
        return $this->findBySubject($subject);
    }

    /**
     * Sessions and the "remember me" cookie. An app with API tokens must revoke those itself.
     *
     * @param  TUser  $user
     */
    protected function endSessionsOf(Model&Authenticatable $user): void
    {
        $this->requireDatabaseSessions();

        $connection = config('session.connection');
        DB::connection(is_string($connection) ? $connection : null)->table(config()->string('session.table'))->where('user_id', $user->getKey())->delete();
        $user->forceFill([$user->getRememberTokenName() => null])->save();
    }

    /**
     * @return TUser|null
     */
    protected function findBySubject(string $subject): (Model&Authenticatable)|null
    {
        $user = $this->model::query()->where('sso_subject', $subject)->first();

        // MySQL ignores case and accents, so compare again here.
        return $user !== null && $user->getAttribute('sso_subject') === $subject ? $user : null;
    }

    /**
     * The row the database takes for this address, which may only look like it: check with sameEmail().
     *
     * @return TUser|null
     */
    protected function findByEmail(Identity $identity): (Model&Authenticatable)|null
    {
        return $this->model::query()->where('email', strtolower($identity->email))->first();
    }

    /**
     * MySQL also finds ada@example.test when asked for ada@éxample.test. Only ASCII case is ignored here,
     * because lower-casing other letters can turn one address into another.
     */
    protected function sameEmail(Model $user, Identity $identity): bool
    {
        $email = $user->getAttribute('email');

        return is_string($email) && strtolower($email) === strtolower($identity->email);
    }

    /**
     * Ties a user to an Accounts ID, unless they already have one. One UPDATE, so two sign-ins at once can't both win.
     */
    protected function claim(Model $user, Identity $identity): bool
    {
        return $this->model::query()->whereKey($user->getKey())->whereNull('sso_subject')->update(['sso_subject' => $identity->subject]) === 1;
    }

    /**
     * Accounts owns the name and address, but another local user may still hold the address: then the old one stays.
     *
     * @param  TUser  $user
     * @return TUser
     */
    protected function followAccounts(Model&Authenticatable $user, Identity $identity): Model&Authenticatable
    {
        $email = strtolower($identity->email);
        $taken = $this->model::query()->where('email', $email)->whereKeyNot($user->getKey())->exists();

        $user->forceFill([
            'name' => $identity->name,
            ...($taken ? [] : ['email' => $email]),
            'email_verified_at' => $user->getAttribute('email_verified_at') ?? now(),
        ])->save();

        return $user;
    }

    private function requireDatabaseSessions(): void
    {
        if (config('session.driver') !== 'database') {
            throw new LogicException('SESSION_DRIVER must be "database", or signing out of Accounts cannot end sessions here.');
        }
    }
}
