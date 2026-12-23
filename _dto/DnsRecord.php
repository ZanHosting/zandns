<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/** Single DNS resource record decoded from the wire format. */
final readonly class DnsRecord
{
    public function __construct(
        /** Wire record type (RFC 1035): 1 = A, 5 = CNAME, 12 = PTR, 16 = TXT, 28 = AAAA. */ public int $type,
        /** Owner name, lowercased with no trailing dot. */ public string $owner,
        /** Raw record data bytes. */ public string $data,
        /** Lowercased target name (no trailing dot) for CNAME/PTR records; null for other types. */ public ?string $target,
    ) {}
}
