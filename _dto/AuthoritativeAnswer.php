<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * What a hostname's own authoritative nameserver says of it, asked
 * directly so no cache stands between: the name its CNAME points to, or
 * the A addresses it has of its own, or why it could not be asked (in
 * time).
 */
final readonly class AuthoritativeAnswer
{
    /** @param list<string> $ipv4 Dotted addresses. */
    private function __construct(
        public ?string $cname,
        public array $ipv4,
        public ?string $failure,
    ) {}

    /** @param list<string> $ipv4 */
    public static function answered(?string $cname, array $ipv4): self
    {
        return new self(cname: $cname, ipv4: $ipv4, failure: null);
    }

    public static function failed(string $failure): self
    {
        return new self(cname: null, ipv4: [], failure: $failure);
    }

    /** Whether a nameserver answered at all; a failed answer says nothing of the name. */
    public function nameserverAnswered(): bool
    {
        return $this->failure === null;
    }

    /** Whether the server knows the name at all: a CNAME or an address. */
    public function hasRecords(): bool
    {
        return $this->cname !== null || $this->ipv4 !== [];
    }
}
