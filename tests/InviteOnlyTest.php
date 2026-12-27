<?php

namespace MagePulse\Sso\Tests;

use MagePulse\Sso\InviteOnly;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\DataProvider;

class InviteOnlyTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->app->bind(ProvisionsUsers::class, fn () => new InviteOnly(User::class, requiresMfa: fn (User $user) => $user->is_admin));
    }

    public function test_someone_who_was_not_invited_is_refused(): void
    {
        $this->signIn()->assertForbidden()->assertSee('does not have access');

        $this->assertGuest();
        $this->assertSame(0, User::count());
    }

    public function test_an_invitation_works_for_one_accounts_user_only(): void
    {
        $user = $this->user();
        $this->signIn(['sub' => 'subject-1', 'email' => 'Ada@Example.test']);
        $this->assertAuthenticatedAs($user);
        $this->post('/logout');

        $this->signIn(['sub' => 'subject-2'])->assertForbidden();

        $this->assertGuest();
        $this->assertSame(['subject-1', 'ada@example.test'], [$user->refresh()->sso_subject, $user->email]);
    }

    public function test_an_unverified_email_cannot_take_an_invitation(): void
    {
        $user = $this->user();

        $this->signIn(['email_verified' => false])->assertForbidden();

        $this->assertGuest();
        $this->assertNull($user->refresh()->sso_subject);
    }

    #[DataProvider('lookalikes')]
    public function test_a_lookalike_address_cannot_take_an_invitation(string $invited, string $visitor): void
    {
        $this->compareLikeMysql('email');
        $user = $this->user(['email' => $invited, 'is_admin' => true]);

        $this->signIn(['email' => $visitor, 'amr' => ['mfa']])->assertForbidden();

        $this->assertGuest();
        $this->assertSame([$invited, null], [$user->refresh()->email, $user->sso_subject]);
    }
}
