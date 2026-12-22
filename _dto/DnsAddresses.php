<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * What a hostname resolves to: its A and AAAA addresses and how long the
 * answer may be kept, or why there is none.
 */
final readonly class DnsAddresses
{
    /** @param list<DnsAddress> $addresses */
    private function __construct(
        public array $addresses,
        public int $ttl,
        public ?string $failure,
    ) {}

    /** @param list<DnsAddress> $addresses */
    public static function found(array $addresses, int $ttl): self
    {
        return new self(addresses: $addresses, ttl: $ttl, failure: null);
    }

    public static function failed(string $failure): self
    {
        return new self(addresses: [], ttl: 0, failure: $failure);
    }
}
