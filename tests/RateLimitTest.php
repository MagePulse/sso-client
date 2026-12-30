<?php

namespace MagePulse\Sso\Tests;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use MagePulse\Sso\OpenSignUp;
use MagePulse\Sso\ProvisionsUsers;
use MagePulse\Sso\ReportsUsage;
use MagePulse\Sso\Tests\Fixtures\User;
use PHPUnit\Framework\Attributes\TestWith;
use Symfony\Component\HttpFoundation\Response;

class RateLimitTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app->bind(ProvisionsUsers::class, fn () => new OpenSignUp(User::class, requiresMfa: fn (User $user) => false));
        $app->bind(ReportsUsage::class, fn () => new class implements ReportsUsage
        {
            public function usageFor(Authenticatable $user): array
            {
                return [];
            }
        });
    }

    /**
     * @return TestResponse<Response>
     */
    private function send(string $method, string $path, string $ip = '203.0.113.1'): TestResponse
    {
        return $this->withServerVariables(['REMOTE_ADDR' => $ip])->call($method, $path);
    }

    #[TestWith(['GET', '/login', 60])]
    #[TestWith(['GET', '/auth/callback', 30])]
    #[TestWith(['POST', '/logout', 20])]
    #[TestWith(['POST', '/auth/backchannel-logout', 60])]
    #[TestWith(['GET', '/auth/usage', 300])]
    public function test_each_address_gets_the_default_limit(string $method, string $path, int $limit): void
    {
        for ($i = 0; $i < $limit; $i++) {
            $this->assertNotSame(429, $this->send($method, $path)->getStatusCode(), "Request {$i}");
        }

        $this->send($method, $path)->assertTooManyRequests();
        $this->assertNotSame(429, $this->send($method, $path, '203.0.113.2')->getStatusCode());
        $this->travel(61)->seconds();
        $this->assertNotSame(429, $this->send($method, $path)->getStatusCode());
    }

    public function test_every_route_has_its_own_limit(): void
    {
        $limits = [];
        foreach (Route::getRoutes()->getRoutes() as $route) {
            if (str_starts_with($route->getActionName(), 'MagePulse\Sso\\')) {
                $throttles = array_values(array_filter($route->gatherMiddleware(), fn (mixed $name) => is_string($name) && str_starts_with($name, 'throttle:sso-')));
                $this->assertCount(1, $throttles, $route->uri());
                $limits[] = $throttles[0];
            }
        }

        $this->assertCount(5, $limits);
        $this->assertSame($limits, array_unique($limits));
    }

    public function test_using_up_one_limit_leaves_the_others(): void
    {
        config(['magepulse-sso.rate_limits.login' => 1]);
        $this->send('GET', '/login');
        $this->send('GET', '/login')->assertTooManyRequests();

        foreach ([['GET', '/auth/callback'], ['POST', '/logout'], ['POST', '/auth/backchannel-logout'], ['GET', '/auth/usage']] as [$method, $path]) {
            $this->assertNotSame(429, $this->send($method, $path)->getStatusCode(), $path);
        }
    }

    /**
     * People in one office share an address, so one of them can't use up everyone's limit once signed in.
     */
    public function test_a_signed_in_person_is_limited_wherever_they_are_and_others_are_not(): void
    {
        config(['magepulse-sso.rate_limits.login' => 1]);
        $ada = $this->user();
        $grace = $this->user(['email' => 'grace@example.test']);

        $this->actingAs($ada)->send('GET', '/login')->assertRedirect('/dashboard');
        $this->actingAs($ada)->send('GET', '/login', '203.0.113.2')->assertTooManyRequests();
        $this->actingAs($grace)->send('GET', '/login')->assertRedirect('/dashboard');
    }

    #[TestWith([2])]
    #[TestWith(['2'])]
    public function test_an_app_can_change_one_limit_and_keep_the_rest(int|string $limit): void
    {
        config(['magepulse-sso.rate_limits' => ['callback' => $limit]]);

        $this->assertSame('2', $this->send('GET', '/auth/callback')->headers->get('X-RateLimit-Limit'));
        $this->assertSame('60', $this->send('GET', '/login')->headers->get('X-RateLimit-Limit'));
        $this->send('GET', '/auth/callback');
        $this->send('GET', '/auth/callback')->assertTooManyRequests();
    }

    #[TestWith([0])]
    #[TestWith([-1])]
    #[TestWith([null])]
    #[TestWith(['lots'])]
    public function test_an_unusable_limit_falls_back_to_the_default(mixed $limit): void
    {
        config(['magepulse-sso.rate_limits.login' => $limit]);

        $this->assertSame('60', $this->send('GET', '/login')->headers->get('X-RateLimit-Limit'));
    }
}
