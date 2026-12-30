# MagePulse SSO client

Signs people in to a Laravel app with MagePulse Accounts (OpenID Connect, authorisation code flow with PKCE). It is made
for MagePulse's own apps and needs a client registered on Accounts. PHP 8.4 or later, Laravel 13.

## Setting it up

1. `composer require magepulse/sso-client:^1.0`
2. Give the `users` table an `sso_subject` column and let `password` be empty:

    ```php
    $table->string('sso_subject')->nullable()->unique();
    $table->string('password')->nullable()->change();
    ```

3. Choose who gets in by binding a resolver in a service provider (see below).
4. Set `ACCOUNTS_CLIENT_ID`, `ACCOUNTS_CLIENT_SECRET`, `SESSION_DRIVER=database` and an exact `APP_URL`. `CACHE_STORE`
   must keep data between requests, because it remembers which sign-out tokens have been used. With `array`, `null` or
   `session`, sign-out from Accounts fails with a 500. A `failover` cache isn't checked, so don't let it fall back to `array`.
   `SESSION_ENCRYPT=true` is recommended: the session holds the person's ID token, which has their name and email.
5. On Accounts, register `{APP_URL}/auth/callback` as the redirect URI, `{APP_URL}` as the post-logout URI and
   `{APP_URL}/auth/backchannel-logout` as the back-channel logout URI.
6. Remove the app's own sign-in, registration, password, two-factor and passkey routes. Any that stay are a way round Accounts.

After installing the package or changing these settings, run `php artisan config:clear` (or deploy again). Until then an app with
a cached config keeps working, but sign-in says it is "not set up yet".

The package adds the routes `login`, `sso.callback`, `logout` and `sso.backchannel-logout`, so the app must not define
routes with those names. Laravel's `auth` middleware already sends guests to `login`.

## Rate limits

Every route the package adds has its own limit. Over it, the answer is 429 until the minute is up.

| Route                                      | Requests a minute | Setting              |
| ------------------------------------------ | ----------------- | -------------------- |
| `login`                                    | 60                | `login`              |
| `sso.callback`                             | 30                | `callback`           |
| `logout`                                   | 20                | `logout`             |
| `sso.backchannel-logout`                   | 60                | `backchannel-logout` |
| `sso.usage` (see the dashboard figures)    | 300               | `usage`              |

The limit is for each user when someone is signed in, and otherwise for each IP address. People signing in from one office share
an address, so raise `login` and `callback` if many of them do so at once. In the app's `config/magepulse-sso.php`, set only
the ones to change:

```php
return [
    'rate_limits' => ['login' => 120, 'callback' => 60],
];
```

Behind a proxy such as Cloudflare, the app must see each visitor's own address (nginx's `real_ip` settings, or Laravel's
`TrustProxies`). Otherwise all visitors share one limit.

## Who gets in

The app binds `MagePulse\Sso\ProvisionsUsers`. Two implementations are included, and an app can write its own.

```php
$this->app->bind(ProvisionsUsers::class, fn () => new OpenSignUp(
    User::class,
    requiresMfa: fn (User $user) => $user->hasRole('super-admin'),
    created: fn (User $user) => app(CreatePersonalTeam::class)->handle($user),
    linked: fn (User $user) => Log::info("User {$user->id} now signs in with Accounts."),
));
```

`InviteOnly` takes the same first two arguments and has no hooks.

| Who signs in                                            | `InviteOnly`        | `OpenSignUp`                                                             |
| ------------------------------------------------------- | ------------------- | ------------------------------------------------------------------------ |
| Their Accounts ID is known here                         | Signed in           | Signed in                                                                |
| A local user has the same email and no Accounts ID      | Linked to that user | Linked to that user; old sessions and "remember me" ended; `linked` hook |
| A local user has the same email and another Accounts ID | Refused             | Refused                                                                  |
| A local user has an email that only looks the same      | Refused             | Refused, or a separate new user if the database can tell the two apart   |
| Nobody matches                                          | Refused             | New user; `created` hook                                                 |
| Email not verified at Accounts                          | Refused             | Refused                                                                  |

Both guarantee that:

- **The Accounts ID (`sso_subject`) decides who someone is.** The email is used once, to link them, and never again.
- **Emails are compared exactly, ignoring only the case of A to Z.** MySQL's usual collation also treats `ada@éxample.test`
  and `ada@example.test` as equal, and `mb_strtolower` turns the Kelvin sign into a plain k. Neither can take over a user here.
- **Name and email follow Accounts** at each sign-in. If another local user already holds the new address, the old one
  stays and the two users are never merged.
- **People for whom `requiresMfa` returns true need a second factor or a passkey at Accounts.** There is no default, so each app has to
  decide. Someone who used neither is sent back once for a fresh sign-in, then refused. Accounts' `auth_time` must prove that
  the sign-in was fresh.

`OpenSignUp` makes each change and runs its hook in one database transaction. If the hook throws, the change is undone.

### Before using `OpenSignUp` on an app with existing users

Someone may have registered another person's address in the app before the real owner arrived. Linking signs everyone out
of that account, but it doesn't undo what they set up in it: team members they added, API tokens, webhooks. In the `linked`
hook, `$user->email_verified_at` is still null if the app never checked the address. Use that to decide what to clear.

Apps that use `OpenSignUp` on MySQL should give `users.email` the `utf8mb4_bin` collation. The usual one can't tell some
different addresses apart, so the second of two lookalike addresses is refused with a message to contact support. Lower-case
the existing addresses first, because `utf8mb4_bin` (like PostgreSQL and SQLite) won't find them otherwise. Don't use an ASCII
column: MySQL then answers a sign-in with an accented address with an error, and the person sees a 500.

## Returning to the page someone asked for

A guest who opens a page behind `auth`, such as a team invitation, returns to it after signing in, including after a
refused attempt or a second-factor retry. From a public page, call `redirect()->setIntendedUrl($url)` before sending them
to `login`. The address is kept in the session and is never read from the query string, so a link can't redirect people to
another site. With nothing asked for, they go to `magepulse-sso.home` (`/dashboard`).

Apps should also turn on Laravel's `TrustHosts` middleware (`$middleware->trustHosts()` in `bootstrap/app.php`). Laravel builds
the return address from the request's `Host` header, so a server that accepts any host name could be made to send someone to
another site after they sign in.

**A new person who opens the verification email in another browser** signs in and verifies there, and stays on Accounts,
because that browser doesn't know which app they came from. In the first browser, reloading Accounts' "verify your email"
page takes them on to the app and the page they asked for, while both sessions last. Otherwise they open the app, or the
invitation link, again. Invitation links must therefore work more than once until they are accepted.

## Signing out

Signing out of the app also ends the Accounts session, by sending the browser to `{issuer}/oauth/logout`. Set
`ACCOUNTS_END_SESSION_ENDPOINT` only if Accounts' discovery document gives a different `end_session_endpoint`.

When someone signs out of Accounts, it posts a signed logout token to `/auth/backchannel-logout`. The app then deletes
that person's rows in `sessions` and clears their "remember me" token. It doesn't revoke API tokens: an app that has them
should extend the resolver's `endSessions()`. Each logout token works once. The answers are 200 (also for someone the app doesn't know),
400 for a bad token, 429 over the rate limit, 500 if `SESSION_DRIVER` or `CACHE_STORE` can't do the job, and 503 when the signing keys
can't be fetched. Accounts tries again after anything but a 2xx.

## Figures on the Accounts dashboard

An app can show a person up to 3 numbers on their Accounts dashboard, such as "Domains monitored: 12". This is optional. Bind a class
in a service provider's `register()` method (not `boot()`, which is too late):

```php
$this->app->bind(ReportsUsage::class, DomainUsage::class);

final class DomainUsage implements ReportsUsage
{
    public function usageFor(Authenticatable $user): array
    {
        return ['Domains monitored' => 12, 'Open problems' => 3];
    }
}
```

Count only what the person can see now, in the teams they belong to now. Labels are plain text of up to 40 characters and values are whole
numbers from 0. Never put a name, domain or address in a label. Accounts gives up after 2 seconds.

This adds `GET /auth/usage` (`sso.usage`). If routes are cached, cache them again. Then register `{APP_URL}/auth/usage` on Accounts as the usage
address. Accounts sends a signed token for one person in the `Authorization` header. The answers are 200 with
`{"figures": [{"label": "Domains monitored", "value": 12}]}` (an empty list for someone the app doesn't know), 401 for a bad token, 429 over
the rate limit, and 503 when the signing keys can't be fetched. The resolver must extend `InviteOnly` or `OpenSignUp`.

## Threat model

What the package defends against, and how:

| Threat                                                         | Defence                                                                                                            |
| -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| A forged or altered token                                      | RS256 only, whatever the token or key set says; keys only from the configured issuer over https                    |
| A token meant for another app, another sign-in or another time | `iss`, `aud`, `exp`, `iat` and `nonce` are all required and checked, with 30 seconds allowed for clock differences |
| A stolen authorisation code                                    | PKCE (S256) and the client secret                                                                                  |
| Someone tricked into finishing another person's sign-in        | A random `state`, tied to the browser's session and used once                                                      |
| Session fixation                                               | A new session ID at sign-in                                                                                        |
| Taking over a local user with an unverified or lookalike email | The table and guarantees above                                                                                     |
| A replayed logout token                                        | Each token's ID is remembered until it expires                                                                     |
| One kind of token used as another                              | Logout and usage tokens each need their own `typ` and claim; sign-in needs the `nonce` it sent                     |
| Someone reading another person's figures                       | The person comes only from the signed token, which names one app and lasts 60 seconds                              |
| Made-up key IDs used to flood Accounts with requests           | Unknown key IDs cause at most one refetch in 5 minutes; 60 sign-out requests a minute per address                  |
| An old Accounts session passed off as a fresh sign-in          | After `prompt=login`, `auth_time` must be later than the request                                                   |
| Flooding the sign-in routes                                    | A rate limit on every route, for each user or IP address                                                           |
| Redirects to another site                                      | The return address and the redirect URI never come from the request                                                |
| Secrets in logs                                                | Refusals log a reason, never a token, code or secret                                                               |

What it relies on, and can't defend against:

- **Accounts itself.** Whoever controls Accounts, its signing key or its DNS and certificate controls sign-in to every app.
- **Accounts verifying emails.** Linking trusts `email_verified`.
- **The app's own secrets.** `ACCOUNTS_CLIENT_SECRET` and `APP_KEY` must stay in `.env`.
- **The app having no other way to sign in** (step 6).

Found a weakness? See [SECURITY.md](SECURITY.md).

## Tests

In an app, `FakeIdentityProvider::start()` replaces Accounts for one test, then `signIn($this, [...claims])` runs the full
flow. Its signing keys are made when the test runs.

For the package itself, run `composer install`, then `composer check` (Pint, PHPStan at its highest level, PHPUnit). To
test against MySQL, set `DB_CONNECTION=mysql` and the other `DB_*` variables.

## Not built yet

Webhooks, deletion endpoints, and the `local` and `both` modes.

## Licence

[MIT](LICENSE)
