<?php

namespace MagePulse\Sso;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * An app that shows figures on the Accounts dashboard implements this and binds it in a service provider's register().
 * Without it, the app has no usage endpoint.
 */
interface ReportsUsage
{
    /**
     * Up to 3 whole numbers with short plain labels, e.g. ['Domains monitored' => 12]. Count only what this person can see
     * now, and never put a name or address in a label. Accounts waits 2 seconds, so keep it quick.
     *
     * @return array<string, int>
     */
    public function usageFor(Authenticatable $user): array;
}
