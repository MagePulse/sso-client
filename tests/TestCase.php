<?php

namespace MagePulse\Sso\Tests;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use MagePulse\Sso\SsoServiceProvider;
use MagePulse\Sso\Testing\FakeIdentityProvider;
use MagePulse\Sso\Tests\Fixtures\User;
use Orchestra\Testbench\TestCase as Testbench;
use Pdo\Sqlite;
use Symfony\Component\HttpFoundation\Response;

abstract class TestCase extends Testbench
{
    use RefreshDatabase;

    protected FakeIdentityProvider $accounts;

    protected function setUp(): void
    {
        parent::setUp();
        $this->accounts = FakeIdentityProvider::start();
    }

    protected function getPackageProviders($app): array
    {
        return [SsoServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('app.url', 'http://localhost');
        $app['config']->set('auth.providers.users.model', User::class);
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadMigrationsFrom(__DIR__.'/migrations');
    }

    protected function defineRoutes($router): void
    {
        Route::middleware(['web', 'auth'])->get('/invitations/{token}', fn (string $token) => $token);
    }

    /**
     * FakeIdentityProvider::signIn() for a test case that isn't an app's.
     *
     * @param  array<string, mixed>  $claims
     * @return TestResponse<Response>
     */
    protected function signIn(array $claims = []): TestResponse
    {
        return $this->get($this->accounts->approve($this->get('/login'), $claims));
    }

    /**
     * @param  array<string, mixed>  $attributes
     */
    protected function user(array $attributes = []): User
    {
        $user = (new User)->forceFill(['name' => 'Old Name', 'email' => 'ada@example.test', ...$attributes]);
        $user->save();

        return $user->refresh();
    }

    protected function addSession(string $id, ?User $user): void
    {
        DB::table('sessions')->insert(['id' => $id, 'user_id' => $user?->id, 'payload' => '', 'last_activity' => time()]);
    }

    /**
     * MySQL's default collation ignores case, accents and invisible characters. SQLite's doesn't, so copy that here.
     */
    protected function compareLikeMysql(string $column): void
    {
        if (DB::getDriverName() !== 'sqlite') {
            return;
        }
        $pdo = DB::connection()->getPdo();
        $this->assertInstanceOf(Sqlite::class, $pdo);
        $plain = fn (string $value): string => Str::ascii(Str::lower(str_replace("\u{200b}", '', $value)));
        $pdo->createCollation('like_mysql', fn (string $a, string $b): int => $plain($a) <=> $plain($b));
        Schema::table('users', fn (Blueprint $table) => $table->string($column)->nullable()->collation('like_mysql')->change());
    }

    /**
     * Addresses that MySQL, or lower-casing with mb_strtolower, takes for another person's.
     *
     * @return array<string, array{string, string}> the local user's address, then the visitor's
     */
    public static function lookalikes(): array
    {
        return [
            'accent' => ['ada@example.test', 'ada@éxample.test'],
            'invisible character' => ['ada@example.test', "ada@example.test\u{200b}"],
            'Kelvin sign' => ['kate@example.test', "\u{212A}ate@example.test"],
        ];
    }
}
