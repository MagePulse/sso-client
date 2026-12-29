<?php

use Illuminate\Support\Facades\Route;
use MagePulse\Sso\Http\UsageController;

// Outside "web", like back-channel logout. Every request comes from Accounts' one address, so the limit is for all people
// together. It needs its own name, or usage requests would use up the limit for sign-out messages.
Route::get(UsageController::PATH, UsageController::class)->middleware('throttle:300,1,sso-usage')->name('sso.usage');
