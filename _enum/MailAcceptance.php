<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_enum;

/** Indicates whether a domain accepts mail according to its MX records. */
enum MailAcceptance: int
{
    /** Lists at least one mail server. */
    case ACCEPTS = 1;

    /** Has no MX records, or only the null MX record (RFC 7505) indicating it does not accept mail. */
    case REFUSES = 2;

    /** MX records could not be queried at this time. */
    case UNKNOWN = 3;
}
