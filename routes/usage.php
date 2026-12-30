<?php

use Illuminate\Support\Facades\Route;
use MagePulse\Sso\Http\UsageController;

// Outside "web", like back-channel logout. Every request comes from Accounts' one address, so the limit is for all people together.
Route::get(UsageController::PATH, UsageController::class)->middleware('throttle:sso-usage')->name('sso.usage');
