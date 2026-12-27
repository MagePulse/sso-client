<?php

namespace MagePulse\Sso;

use RuntimeException;
use Throwable;

/**
 * Sign-in stopped. $publicMessage is shown to the person; the exception message is for the log.
 */
class SignInRefused extends RuntimeException
{
    public function __construct(
        string $reason,
        public readonly string $publicMessage = 'We could not sign you in. Please try again.',
        public readonly int $status = 403,
        ?Throwable $previous = null,
    ) {
        parent::__construct($reason, 0, $previous);
    }
}
