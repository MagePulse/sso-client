<?php

namespace MagePulse\Sso\Tests;

use Closure;
use Illuminate\Support\Facades\DB;
use MagePulse\Sso\Identity;
use MagePulse\Sso\OpenSignUp;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\SignInRefused;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;

class OpenSignUpTest extends TestCase
{
    private const SUBJECT = '01JZZZZZZZZZZZZZZZZZZZZZZZ';

    /** @var list<string> which hooks ran, and for whom */
    private array $hooks = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->open();
    }

    private function open(?Closure $created = null, ?Closure $linked = null): void
    {
        $this->app->bind(ProvisionsUsers::class, fn () => new OpenSignUp(
            User::class,
            requiresMfa: fn (User $user) => $user->is_admin,
            created: $created ?? function (User $user) {
                $this->hooks[] = "created {$user->id}";
            },
            linked: $linked ?? function (User $user) {
                $this->hooks[] = "linked {$user->id}";
            },
        ));
    }

    public function test_a_new_person_gets_a_user_and_the_created_hook_runs_once(): void
    {
        $this->signIn(['email' => 'Ada@Example.test'])->assertRedirect('/dashboard');

        $user = User::sole();
        $this->assertAuthenticatedAs($user);
        $this->assertSame([self::SUBJECT, 'ada@example.test', 'Ada Lovelace'], [$user->sso_subject, $user->email, $user->name]);
        $this->assertNotNull($user->email_verified_at);

        $this->post('/logout');
        $this->signIn()->assertRedirect('/dashboard');

        $this->assertSame(["created {$user->id}"], $this->hooks);
        $this->assertSame(1, User::count());
    }

    public function test_a_created_hook_that_fails_leaves_no_user(): void
    {
        $this->open(created: fn () => throw new RuntimeException('no team'));

        $this->signIn()->assertServerError();

        $this->assertGuest();
        $this->assertSame(0, User::count());
    }

    /**
     * The local account may have been registered by someone who doesn't own the address.
     */
    public function test_an_existing_user_is_linked_and_everyone_signed_in_as_them_is_signed_out(): void
    {
        $user = $this->user(['remember_token' => 'old-token']);
        $other = $this->user(['email' => 'grace@example.test', 'remember_token' => 'other-token']);
        $this->addSession('old', $user);
        $this->addSession('other', $other);
        $seen = null;
        $this->open(linked: function (User $user) use (&$seen) {
            $seen = [$user->sso_subject, $user->remember_token, $user->email_verified_at, DB::table('sessions')->where('id', 'old')->exists()];
        });

        $this->signIn()->assertRedirect('/dashboard');

        $this->assertAuthenticatedAs($user);
        // The hook can still tell that nobody had checked the address here.
        $this->assertSame([self::SUBJECT, null, null, false], $seen);
        $this->assertNotNull($user->refresh()->email_verified_at);
        $this->assertSame('Ada Lovelace', $user->name);
        $this->assertTrue(DB::table('sessions')->where('id', 'other')->exists());
        $this->assertSame('other-token', $other->refresh()->remember_token);
        $this->assertSame(2, User::count());
    }

    public function test_the_linked_hook_runs_only_when_linking(): void
    {
        $user = $this->user();
        $this->signIn();
        $this->post('/logout');
        $this->signIn();

        $this->assertSame(["linked {$user->id}"], $this->hooks);
    }

    public function test_a_linked_hook_that_fails_leaves_the_user_as_they_were(): void
    {
        $user = $this->user(['remember_token' => 'old-token']);
        $this->addSession('old', $user);
        $this->open(linked: fn () => throw new RuntimeException('failed'));

        $this->signIn()->assertServerError();

        $this->assertGuest();
        $this->assertSame([null, 'old-token'], [$user->refresh()->sso_subject, $user->remember_token]);
        $this->assertTrue(DB::table('sessions')->where('id', 'old')->exists());
    }

    public function test_an_unverified_email_neither_links_nor_creates(): void
    {
        $this->signIn(['email_verified' => false])->assertForbidden();
        $this->assertSame(0, User::count());

        $user = $this->user();
        $this->signIn(['email_verified' => false])->assertForbidden();
        $this->assertNull($user->refresh()->sso_subject);
        $this->assertGuest();
    }

    public function test_a_user_tied_to_another_accounts_id_is_not_taken_over(): void
    {
        $user = $this->user(['sso_subject' => 'subject-1']);

        $this->signIn(['sub' => 'subject-2'])->assertConflict()->assertSee('contact support');

        $this->assertGuest();
        $this->assertSame('subject-1', $user->refresh()->sso_subject);
        $this->assertSame([], $this->hooks);
    }

    #[DataProvider('lookalikes')]
    public function test_a_lookalike_address_does_not_take_over_a_user(string $local, string $visitor): void
    {
        $this->compareLikeMysql('email');
        $user = $this->user(['email' => $local]);

        $response = $this->signIn(['email' => $visitor]);

        $this->assertSame([$local, null], [$user->refresh()->email, $user->sso_subject]);
        $this->assertNotContains("linked {$user->id}", $this->hooks);
        // Either refused, or, where the database can tell the addresses apart, a separate user.
        if (User::count() === 1) {
            $response->assertConflict()->assertSee('too close');
            $this->assertGuest();
        } else {
            $this->assertAuthenticatedAs(User::where('sso_subject', self::SUBJECT)->sole());
        }
    }

    /**
     * Both looked before either wrote, so the unique index decides.
     */
    public function test_losing_a_race_is_refused_not_an_error(): void
    {
        $racing = new class(User::class, fn (User $user) => false) extends OpenSignUp
        {
            protected function findByEmail(Identity $identity): ?User
            {
                return null;
            }
        };
        $this->user();

        $this->expectException(SignInRefused::class);
        $this->expectExceptionMessage('Another local user holds');
        $racing->findOrCreateUser(new Identity('subject-2', 'ada@example.test', 'Ada'));
    }

    public function test_details_follow_accounts_but_an_address_another_user_holds_is_not_taken(): void
    {
        $user = $this->user(['sso_subject' => self::SUBJECT]);
        $other = $this->user(['email' => 'grace@example.test']);

        $this->signIn(['email' => 'New@Example.test', 'name' => 'Ada King'])->assertRedirect('/dashboard');
        $this->assertSame(['new@example.test', 'Ada King'], [$user->refresh()->email, $user->name]);
        $this->post('/logout');

        $this->signIn(['email' => 'grace@example.test'])->assertRedirect('/dashboard');
        $this->assertAuthenticatedAs($user);
        $this->assertSame('new@example.test', $user->refresh()->email);
        $this->assertNull($other->refresh()->sso_subject);
        $this->assertSame([], $this->hooks);
    }

    /**
     * mb_strtolower would turn this into Kate's address.
     */
    public function test_an_address_is_stored_without_turning_it_into_another_one(): void
    {
        $this->signIn(['email' => "\u{212A}ATE@example.test"])->assertRedirect('/dashboard');

        $this->assertSame("\u{212A}ate@example.test", User::sole()->email);

        // The same when they come back.
        $this->post('/logout');
        $this->signIn(['email' => "\u{212A}ATE@new.example.test"])->assertRedirect('/dashboard');
        $this->assertSame("\u{212A}ate@new.example.test", User::sole()->email);
    }

    public function test_a_linked_admin_still_needs_a_second_factor(): void
    {
        $this->user(['is_admin' => true]);

        $this->assertStringContainsString('prompt=login', (string) $this->signIn()->assertRedirect()->headers->get('Location'));
        $this->assertGuest();
    }

    public function test_linking_needs_sessions_it_can_end(): void
    {
        $user = $this->user();
        config(['session.driver' => 'file']);

        $this->signIn()->assertServerError();

        $this->assertGuest();
        $this->assertNull($user->refresh()->sso_subject);
    }
}
