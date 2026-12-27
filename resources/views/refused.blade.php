<!DOCTYPE html>
<html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="robots" content="noindex">
        <title>Sign-in problem - {{ config('app.name') }}</title>
        <style>
            body { font-family: system-ui, sans-serif; line-height: 1.5; max-width: 32rem; margin: 20vh auto 0; padding: 0 1.5rem; color: #1b1b18; background: #fdfdfc; }
            a { color: inherit; }
            @media (prefers-color-scheme: dark) { body { color: #ededec; background: #0a0a0a; } }
        </style>
    </head>
    <body>
        <main>
            <h1>We couldn't sign you in</h1>
            <p>{{ $reason }}</p>
            <p><a href="{{ route('login', ['prompt' => 'login']) }}">Sign in again</a></p>
        </main>
    </body>
</html>
