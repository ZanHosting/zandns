<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_enum;

/** Whether a domain takes mail, by its MX records. */
enum MailAcceptance: int
{
    /** It names at least one mail server. */
    case ACCEPTS = 1;

    /** It names none, or only the null MX (RFC 7505) that says it takes no mail. */
    case REFUSES = 2;

    /** Its MX records could not be read just now. */
    case UNKNOWN = 3;
}
