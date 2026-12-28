<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_enum;

/** Indicates whether a domain accepts mail according to its MX records, or its address when it has none. */
enum MailAcceptance: int
{
    /** Lists at least one mail server, or has no MX record and an address (RFC 5321 section 5.1). */
    case ACCEPTS = 1;

    /** Has only the null MX record (RFC 7505), or neither an MX record nor an address. */
    case REFUSES = 2;

    /** Its records could not be queried at this time. */
    case UNKNOWN = 3;
}
