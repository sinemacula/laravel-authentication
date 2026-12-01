<?php

declare(strict_types = 1);

namespace SineMacula\Laravel\Authentication\Proofs\Enums;

/**
 * What a proof was made for, part of its binding.
 *
 * The integration with the further-factor package maps purposes by case, since
 * the values here use this package's spelling (`enrollment`).
 *
 * @api
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 */
enum Purpose: string
{
    // A sign-in, the first factor or a further factor it waits for
    case SIGN_IN = 'sign_in';

    // A reauthentication on an active session
    case REAUTHENTICATE = 'reauthenticate';

    // A step-up on an active session
    case STEP_UP = 'step_up';

    // A further factor's enrolment confirmed, on a pending or active session
    case ENROLLMENT = 'enrollment';
}
