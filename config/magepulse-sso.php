<?php

return [

    // Only "sso" is supported so far. Any other value stops the app from starting.
    'mode' => env('AUTH_MODE', 'sso'),

    // The exact issuer in the ID token. The authorize, token and JWKS URLs are built from it.
    'issuer' => env('ACCOUNTS_ISSUER', 'https://accounts.magepulse.com'),

    // From `accounts:client` on Accounts. The secret lives in .env only.
    'client_id' => env('ACCOUNTS_CLIENT_ID'),
    'client_secret' => env('ACCOUNTS_CLIENT_SECRET'),

    // Only to override {issuer}/oauth/logout, which is used while this is empty.
    'end_session_endpoint' => env('ACCOUNTS_END_SESSION_ENDPOINT'),

    // Where to go after sign-in when no page was asked for.
    'home' => '/dashboard',

    // Requests a minute, for each user when signed in and otherwise for each IP address. The defaults are 60 for "login",
    // 30 for "callback", 20 for "logout", 60 for "backchannel-logout" and 300 for "usage". Set only the ones to change: ['login' => 120].
    'rate_limits' => [],

];
