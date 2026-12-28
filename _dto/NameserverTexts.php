<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

use function in_array;

/**
 * TXT records retrieved directly from each authoritative nameserver for a
 * zone, tracking unresponsive nameservers separately (or why none could be queried).
 */
final readonly class NameserverTexts
{
    /**
     * @param array<string, list<string>> $textsByNameserver Map of responding nameserver name to its joined TXT record strings.
     * @param list<string> $unanswered Nameservers that timed out or could not be reached.
     */
    private function __construct(
        public array $textsByNameserver,
        public array $unanswered,
        public ?string $failure,
    ) {}

    /**
     * @param array<string, list<string>> $textsByNameserver
     * @param list<string> $unanswered
     *
     * @internal
     */
    public static function answered(
        array $textsByNameserver,
        array $unanswered,
    ): self {
        return new self(
            textsByNameserver: $textsByNameserver,
            unanswered: $unanswered,
            failure: null,
        );
    }

    /** @internal */
    public static function failed(string $failure): self
    {
        return new self(textsByNameserver: [], unanswered: [], failure: $failure);
    }

    /** Returns true if every nameserver responded and all of them contain `$text`. */
    public function heldByEvery(string $text): bool
    {
        if (
            $this->failure !== null
            || $this->unanswered !== []
            || $this->textsByNameserver === []
        ) {
            return false;
        }
        foreach ($this->textsByNameserver as $texts) {
            if (!in_array(needle: $text, haystack: $texts, strict: true)) {
                return false;
            }
        }
        return true;
    }

    /** Returns true if at least one nameserver responded and none of them contain `$text`. */
    public function heldByNone(string $text): bool
    {
        if ($this->textsByNameserver === []) {
            return false;
        }
        foreach ($this->textsByNameserver as $texts) {
            if (in_array(needle: $text, haystack: $texts, strict: true)) {
                return false;
            }
        }
        return true;
    }
}
