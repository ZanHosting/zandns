<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

/**
 * The TXT records a name's own authoritative nameserver holds for it,
 * asked directly so no cache stands between, or why it could not be
 * asked (in time).
 */
final readonly class AuthoritativeTexts
{
    /** @param list<string> $texts Each record's strings, joined. */
    private function __construct(
        public array $texts,
        public ?string $failure,
    ) {}

    /** @param list<string> $texts */
    public static function answered(array $texts): self
    {
        return new self(texts: $texts, failure: null);
    }

    public static function failed(string $failure): self
    {
        return new self(texts: [], failure: $failure);
    }

    /** Whether a nameserver answered at all; a failed answer says nothing of the name. */
    public function nameserverAnswered(): bool
    {
        return $this->failure === null;
    }
}
