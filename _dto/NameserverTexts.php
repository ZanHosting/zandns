<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns\_dto;

use function in_array;

/**
 * The TXT records each of a name's zone's nameservers holds at the name,
 * each asked directly, the ones that did not answer named apart, or why
 * none could be asked.
 */
final readonly class NameserverTexts
{
    /**
     * @param array<string, list<string>> $textsByNameserver Each nameserver that answered, by its name: the texts it holds, each record's strings joined.
     * @param list<string> $unanswered The nameservers that did not answer in time, or could not be reached.
     */
    private function __construct(
        public array $textsByNameserver,
        public array $unanswered,
        public ?string $failure,
    ) {}

    /**
     * @param array<string, list<string>> $textsByNameserver
     * @param list<string> $unanswered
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

    public static function failed(string $failure): self
    {
        return new self(textsByNameserver: [], unanswered: [], failure: $failure);
    }

    /** Whether every nameserver answered and each holds `$text`. */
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

    /** Whether at least one nameserver answered and none of those that did holds `$text`. */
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
