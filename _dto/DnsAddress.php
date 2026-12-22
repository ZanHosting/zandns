<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/** One address a hostname resolves to, as text, and its family (4 or 6). */
final readonly class DnsAddress
{
    public function __construct(
        public string $address,
        public int $family,
    ) {}
}
