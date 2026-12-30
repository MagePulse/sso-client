<?php

use Illuminate\Support\Facades\Route;
use MagePulse\Sso\Http\BackChannelLogoutController;
use MagePulse\Sso\Http\SignInController;

// "login" and "logout" are the names Laravel's guest redirect and the app's menus already use.
Route::middleware('web')->group(function () {
    Route::get('login', [SignInController::class, 'redirect'])->middleware('throttle:sso-login')->name('login');
    Route::get(SignInController::CALLBACK_PATH, [SignInController::class, 'callback'])->middleware('throttle:sso-callback')->name('sso.callback');
    Route::post('logout', [SignInController::class, 'logout'])->middleware('throttle:sso-logout')->name('logout');
});

// Outside "web", so it has no session, cookies or CSRF check: Accounts proves itself with a signed token.
Route::post(BackChannelLogoutController::PATH, BackChannelLogoutController::class)->middleware('throttle:sso-backchannel-logout')->name('sso.backchannel-logout');
