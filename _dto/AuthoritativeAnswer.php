<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * Authoritative nameserver response for a hostname queried directly without
 * caching: its CNAME target, its A records, or the reason the query failed.
 */
final readonly class AuthoritativeAnswer
{
    /** @param list<string> $ipv4 Dotted addresses. */
    private function __construct(
        public ?string $cname,
        public array $ipv4,
        public ?string $failure,
    ) {}

    /**
     * @param list<string> $ipv4
     *
     * @internal
     */
    public static function answered(?string $cname, array $ipv4): self
    {
        return new self(cname: $cname, ipv4: $ipv4, failure: null);
    }

    /** @internal */
    public static function failed(string $failure): self
    {
        return new self(cname: null, ipv4: [], failure: $failure);
    }

    /** Returns true if a nameserver responded; failures do not imply the name has no records. */
    public function nameserverAnswered(): bool
    {
        return $this->failure === null;
    }

    /** Returns true if the server returned either a CNAME or at least one A record. */
    public function hasRecords(): bool
    {
        return $this->cname !== null || $this->ipv4 !== [];
    }
}
