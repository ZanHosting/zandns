<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * TXT records returned directly by a name's authoritative nameserver without
 * caching, or the reason the query failed.
 */
final readonly class AuthoritativeTexts
{
    /** @param list<string> $texts Each record's strings, joined. */
    private function __construct(
        public array $texts,
        public ?string $failure,
    ) {}

    /**
     * @param list<string> $texts
     *
     * @internal
     */
    public static function answered(array $texts): self
    {
        return new self(texts: $texts, failure: null);
    }

    /** @internal */
    public static function failed(string $failure): self
    {
        return new self(texts: [], failure: $failure);
    }

    /** Returns true if a nameserver responded; failures do not imply the name has no TXT records. */
    public function nameserverAnswered(): bool
    {
        return $this->failure === null;
    }
}
