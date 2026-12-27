<?php

namespace MagePulse\Sso;

/**
 * Who signed in, from a validated ID token whose email address is verified.
 */
final readonly class Identity
{
    /**
     * @param  string  $subject  stable ID at Accounts: the only safe key for a local user
     * @param  list<string>  $amr  how they signed in; empty when Accounts doesn't say
     */
    public function __construct(
        public string $subject,
        public string $email,
        public string $name,
        public array $amr = [],
        public ?int $authTime = null,
    ) {}

    /**
     * Accounts adds "mfa" for password plus code, and for passkeys (RFC 8176).
     */
    public function usedMfa(): bool
    {
        return in_array('mfa', $this->amr, true);
    }
}
