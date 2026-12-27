<?php

namespace MagePulse\Sso\Tests\Fixtures;

use Illuminate\Foundation\Auth\User as Authenticatable;

/**
 * Nothing is fillable, like "sso_subject" in a real app.
 *
 * @property int $id
 * @property string $name
 * @property string $email
 * @property string|null $sso_subject
 * @property string|null $remember_token
 * @property mixed $email_verified_at
 * @property bool $is_admin
 */
class User extends Authenticatable
{
    protected $guarded = ['*'];

    protected $casts = ['email_verified_at' => 'datetime', 'is_admin' => 'boolean'];
}
