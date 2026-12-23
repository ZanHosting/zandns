<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/** Resolved IP address string and its address family (4 or 6). */
final readonly class DnsAddress
{
    public function __construct(
        public string $address,
        public int $family,
    ) {}
}
