<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * Resolved A and AAAA addresses for a hostname along with their cache TTL, or
 * the reason resolution failed.
 */
final readonly class DnsAddresses
{
    /** @param list<DnsAddress> $addresses */
    private function __construct(
        public array $addresses,
        public int $ttl,
        public ?string $failure,
    ) {}

    /**
     * @param list<DnsAddress> $addresses
     *
     * @internal
     */
    public static function found(array $addresses, int $ttl): self
    {
        return new self(addresses: $addresses, ttl: $ttl, failure: null);
    }

    /** @internal */
    public static function failed(string $failure): self
    {
        return new self(addresses: [], ttl: 0, failure: $failure);
    }
}
