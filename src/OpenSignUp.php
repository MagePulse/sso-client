<?php

namespace MagePulse\Sso;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\UniqueConstraintViolationException;

/**
 * Anyone with a verified email address at Accounts gets in: as themselves, as the local user with that address, or as a new user.
 *
 * @template TUser of Model&Authenticatable
 *
 * @extends LocalUsers<TUser>
 */
class OpenSignUp extends LocalUsers
{
    /**
     * Both hooks run in the same database transaction as the change, so one that throws undoes it.
     *
     * @param  class-string<TUser>  $model
     * @param  Closure(TUser): bool  $requiresMfa  who must use a second factor, normally the app's super admins
     * @param  (Closure(TUser): mixed)|null  $created  after a new user is inserted, e.g. to make their team
     * @param  (Closure(TUser): mixed)|null  $linked  after an existing user is tied to an Accounts ID, with their old sessions
     *                                                already ended. A null email_verified_at means this app never checked who registered it.
     */
    public function __construct(
        string $model,
        Closure $requiresMfa,
        private readonly ?Closure $created = null,
        private readonly ?Closure $linked = null,
    ) {
        parent::__construct($model, $requiresMfa);
    }

    public function findOrCreateUser(Identity $identity): Authenticatable
    {
        return (new $this->model)->getConnection()->transaction(function () use ($identity): Model&Authenticatable {
            $user = $this->findBySubject($identity->subject);
            if ($user === null) {
                $existing = $this->findByEmail($identity);
                if ($existing === null) {
                    return $this->create($identity);
                }
                $user = $this->link($existing, $identity);
            }

            return $this->followAccounts($user, $identity);
        });
    }

    /**
     * Someone else may have registered this address here without owning it, so nobody stays signed in.
     *
     * @param  TUser  $user
     * @return TUser
     */
    private function link(Model&Authenticatable $user, Identity $identity): Model&Authenticatable
    {
        if (! $this->sameEmail($user, $identity) || ! $this->claim($user, $identity)) {
            throw $this->addressInUse();
        }

        $user->refresh();
        $this->endSessionsOf($user);
        if ($this->linked !== null) {
            ($this->linked)($user);
        }

        return $user;
    }

    /**
     * @return TUser
     */
    private function create(Identity $identity): Model&Authenticatable
    {
        $user = new $this->model;
        $user->forceFill([
            'name' => $identity->name,
            'email' => strtolower($identity->email),
            'sso_subject' => $identity->subject,
            'email_verified_at' => now(),
        ]);

        try {
            $user->save();
        } catch (UniqueConstraintViolationException $e) {
            // Two sign-ins at once, or an address the unique index can't tell from another one.
            throw $this->addressInUse($e);
        }

        // Fills in the columns the database has defaults for.
        $user->refresh();
        if ($this->created !== null) {
            ($this->created)($user);
        }

        return $user;
    }

    private function addressInUse(?UniqueConstraintViolationException $previous = null): SignInRefused
    {
        return new SignInRefused(
            'Another local user holds this email address or Accounts ID.',
            'Your email address is already in use on '.config()->string('app.name').', or is too close to one that is. Please try again, and contact support if this keeps happening.',
            409,
            $previous,
        );
    }
}
