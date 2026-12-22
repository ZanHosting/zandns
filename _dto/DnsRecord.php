<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/** One record of a DNS answer, as read off the wire. */
final readonly class DnsRecord
{
    public function __construct(
        /** Its type, as the wire writes it (RFC 1035): 1 for A, 5 for CNAME, 12 for PTR, 16 for TXT, 28 for AAAA. */ public int $type,
        /** The name it is for, lowercased, without the final dot. */ public string $owner,
        /** Its data, as sent. */ public string $data,
        /** For a CNAME or a PTR, the name it points to, lowercased, without the final dot; null for any other type. */ public ?string $target,
    ) {}
}
