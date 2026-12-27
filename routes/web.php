<?php

use Illuminate\Support\Facades\Route;
use MagePulse\Sso\Http\BackChannelLogoutController;
use MagePulse\Sso\Http\SignInController;

// "login" and "logout" are the names Laravel's guest redirect and the app's menus already use.
Route::middleware('web')->group(function () {
    Route::get('login', [SignInController::class, 'redirect'])->name('login');
    Route::get(SignInController::CALLBACK_PATH, [SignInController::class, 'callback'])->name('sso.callback');
    Route::post('logout', [SignInController::class, 'logout'])->name('logout');
});

// Outside "web", so it has no session, cookies or CSRF check: Accounts proves itself with a signed token.
Route::post(BackChannelLogoutController::PATH, BackChannelLogoutController::class)->middleware('throttle:60,1')->name('sso.backchannel-logout');
