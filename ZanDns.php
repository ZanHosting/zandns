<?php

declare(strict_types=1);

namespace ZanHosting\ZanDns;

use ZanHosting\ZanCache\_interface\ZanCache;
use ZanHosting\ZanCache\ZanCacheDetector;
use ZanHosting\ZanDns\_dto\AuthoritativeAnswer;
use ZanHosting\ZanDns\_dto\AuthoritativeTexts;
use ZanHosting\ZanDns\_dto\DnsAddress;
use ZanHosting\ZanDns\_dto\DnsAddresses;
use ZanHosting\ZanDns\_dto\DnsRecord;
use ZanHosting\ZanDns\_dto\NameserverTexts;
use ZanHosting\ZanDns\_enum\MailAcceptance;
use function array_slice;
use function bin2hex;
use function chr;
use function count;
use function dns_get_record;
use function explode;
use function fclose;
use function file;
use function filter_var;
use function fread;
use function fwrite;
use function hash;
use function implode;
use function inet_ntop;
use function is_array;
use function is_int;
use function is_string;
use function max;
use function microtime;
use function min;
use function ord;
use function pack;
use function preg_match;
use function random_int;
use function rtrim;
use function str_contains;
use function str_split;
use function stream_set_timeout;
use function stream_socket_client;
use function strlen;
use function strrev;
use function strtolower;
use function substr;
use function unpack;
use const DNS_A;
use const DNS_AAAA;
use const DNS_MX;
use const DNS_NS;
use const FILE_IGNORE_NEW_LINES;
use const FILTER_VALIDATE_IP;

/**
 * One way to ask DNS: a hostname's addresses, an address's reverse
 * names, what its own authoritative
 * nameservers say of it (its CNAME or addresses, or its TXT records),
 * and whether a domain takes mail. Answers about mail are cached per domain (for their records'
 * time to live, within bounds, and a failed lookup briefly), in the
 * cache given, else the one ZanCacheDetector finds. A lookup that fails
 * comes back as data, so dns_get_record() is called with its warning
 * silenced: a resolver that answers SERVFAIL ("A temporary server error
 * occurred") or times out is an expected outcome, and a name anyone can
 * hand us (a mail domain, a calendar's hostname) must not raise a PHP
 * warning that the application logs as an error.
 */
final class ZanDns
{
    private const string MAIL_CACHE_PREFIX = 'zandns:mail:v1:';

    /** The longest a mail answer is kept, whatever its records say. */
    private const int LONGEST_MAIL_SECONDS = 86_400;

    /** The shortest a mail answer is kept. */
    private const int SHORTEST_MAIL_SECONDS = 300;

    /** How long a lookup that failed is remembered. */
    private const int FAILED_MAIL_SECONDS = 60;

    /** The longest an address answer may be kept. */
    private const int LONGEST_ADDRESS_SECONDS = 300;

    /** DNS record types and the Internet class, as the wire writes them (RFC 1035). */
    private const int TYPE_A = 1;

    private const int TYPE_CNAME = 5;

    private const int TYPE_PTR = 12;

    private const int TYPE_TXT = 16;

    private const int TYPE_AAAA = 28;

    private const int CLASS_INTERNET = 1;

    /** The most one nameserver is given to answer, when the time asked for allows it. */
    private const float ASK_SECONDS = 2.0;

    /** The most labels walked up looking for a hostname's zone. */
    private const int MOST_ZONE_STEPS = 8;

    /**
     * The EDNS record a question carries (RFC 6891): the root's name, type
     * OPT (41), the UDP payload this side takes in its class, and no flags.
     * 1232 bytes is the size DNS Flag Day 2020 settled on, which crosses
     * the Internet without fragmenting.
     */
    private const string EDNS_RECORD = "\x00\x00\x29\x04\xD0\x00\x00\x00\x00\x00\x00";

    /** How much of a UDP answer is read: more than EDNS_RECORD offers, so a server that sends more is still read whole. */
    private const int UDP_READ_BYTES = 4096;

    /** readAnswer()'s word for an answer cut short (its TC bit), to be asked again over TCP. */
    private const int TRUNCATED = 1;

    /** readAnswer()'s word for a question refused as malformed (FORMERR), as a server without EDNS refuses one with it. */
    private const int REFUSED_EDNS = 2;

    /** The most compression pointers followed in one name, so a looping answer ends. */
    private const int MOST_NAME_JUMPS = 16;

    /** The header flag that asks a resolver to find the answer itself (RD, RFC 1035 4.1.1). */
    private const int RECURSION_DESIRED = 0x0100;

    /** Where the node names its resolvers, read once per worker. */
    private const string RESOLVER_FILE = '/etc/resolv.conf';

    /** The most resolvers resolv.conf names that are asked, as the system resolver asks (glibc's MAXNS). */
    private const int MOST_RESOLVERS = 3;

    /**
     * The node's resolvers' addresses in the order they are asked: as
     * resolv.conf names them, read once per worker, and one that did not
     * answer moved last for the worker's next questions; null until read.
     *
     * @var list<string>|null
     */
    private static ?array $resolverAddresses = null;

    public function __construct(private ?ZanCache $cache = null) {}

    /**
     * What `$hostname`'s own authoritative nameservers say of it, asked
     * directly (no recursion, no cache), so a record just added is seen
     * at once: the name its CNAME points to, or the addresses it has of
     * its own, from one question for its A records (a nameserver answers
     * a name's CNAME in their place). The zone's nameservers are found
     * through the node's own resolver; the first that answers is
     * believed. Everything stops at `$answerBy` (Unix seconds, as
     * microtime(true) gives them): a nameserver is given only the time
     * left, and none is asked once it has come. Nothing in an answer is
     * trusted beyond reading it: a malformed one counts as no answer.
     */
    public function authoritative(
        string $hostname,
        float $answerBy,
    ): AuthoritativeAnswer {
        $name = rtrim(string: strtolower(string: $hostname), characters: '.');
        $records = self::askAuthoritative(
            name: $name,
            type: self::TYPE_A,
            answerBy: $answerBy,
        );
        if (is_string(value: $records)) {
            return AuthoritativeAnswer::failed(failure: $records);
        }
        $cname = null;
        $ipv4 = [];
        foreach ($records as $record) {
            if (
                $record->type === self::TYPE_CNAME
                && $record->owner
                    === $name
            ) {
                $cname = $record->target;
            } elseif (
                $record->type === self::TYPE_A
                && strlen(
                    string: $record->data,
                ) === 4
            ) {
                $ipv4[] = (string)inet_ntop(ip: $record->data);
            }
        }
        return AuthoritativeAnswer::answered(cname: $cname, ipv4: $ipv4);
    }

    /**
     * The TXT records `$name`'s own authoritative nameservers hold for it,
     * asked as authoritative() asks, so a record just added is seen at
     * once. Each record's strings are joined into one text, as SPF and
     * domain verification records are read.
     */
    public function authoritativeTexts(
        string $name,
        float $answerBy,
    ): AuthoritativeTexts {
        $owner = rtrim(string: strtolower(string: $name), characters: '.');
        $records = self::askAuthoritative(
            name: $owner,
            type: self::TYPE_TXT,
            answerBy: $answerBy,
        );
        if (is_string(value: $records)) {
            return AuthoritativeTexts::failed(failure: $records);
        }
        $texts = [];
        foreach ($records as $record) {
            $text = $record->type === self::TYPE_TXT
                ? self::joinedStrings(
                    data: $record->data,
                )
                : null;
            if ($text !== null) {
                $texts[] = $text;
            }
        }
        return AuthoritativeTexts::answered(texts: $texts);
    }

    /**
     * The TXT records each of `$name`'s zone's nameservers holds at `$name`
     * itself, every one asked directly in turn, as a resolver (an
     * issuer's, say) may ask any of them. A record a nameserver adds after
     * a CNAME at the name (a wildcard's, say) is another name's and does
     * not count. A nameserver that does not answer in its time, has no
     * address, or is not reached before `$answerBy` is named among those
     * that did not answer, never taken for one without the record.
     */
    public function authoritativeTextsOfEach(
        string $name,
        float $answerBy,
    ): NameserverTexts {
        $owner = rtrim(string: strtolower(string: $name), characters: '.');
        $nameservers = self::zoneNameservers(
            name: $owner,
            answerBy: $answerBy,
        );
        if ($nameservers === []) {
            return NameserverTexts::failed(
                failure: microtime(as_float: true) >= $answerBy
                    ? 'Its nameservers were not found in time.'
                    : 'No nameserver was found for its zone.',
            );
        }
        $textsByNameserver = [];
        $unanswered = [];
        foreach ($nameservers as $nameserver) {
            $secondsLeft = $answerBy - microtime(as_float: true);
            $serverAddress = $secondsLeft > 0
                ? self::firstIpv4(
                    hostname: $nameserver,
                )
                : null;
            $records = $serverAddress === null
                ? null
                : self::ask(
                    serverAddress: $serverAddress,
                    name: $owner,
                    type: self::TYPE_TXT,
                    seconds: min(
                        self::ASK_SECONDS,
                        $answerBy - microtime(as_float: true),
                    ),
                );
            if ($records === null) {
                $unanswered[] = $nameserver;
                continue;
            }
            $texts = [];
            foreach ($records as $record) {
                $text =
                    $record->type === self::TYPE_TXT
                    && $record->owner === $owner
                        ? self::joinedStrings(
                            data: $record->data,
                        )
                        : null;
                if ($text !== null) {
                    $texts[] = $text;
                }
            }
            $textsByNameserver[$nameserver] = $texts;
        }
        return NameserverTexts::answered(
            textsByNameserver: $textsByNameserver,
            unanswered: $unanswered,
        );
    }

    /**
     * The answer records the first of `$name`'s zone's nameservers that
     * answers gives for a question of `$type`, or why none answered.
     *
     * @return list<DnsRecord>|string
     */
    private static function askAuthoritative(
        string $name,
        int $type,
        float $answerBy,
    ): array|string {
        $nameservers = self::zoneNameservers(name: $name, answerBy: $answerBy);
        if ($nameservers === []) {
            return microtime(as_float: true) >= $answerBy
                ? 'Its nameservers were not found in time.'
                : 'No nameserver was found for its zone.';
        }
        foreach ($nameservers as $nameserver) {
            if (microtime(as_float: true) >= $answerBy) {
                break;
            }
            $serverAddress = self::firstIpv4(hostname: $nameserver);
            $secondsLeft = $answerBy - microtime(as_float: true);
            if ($serverAddress === null || $secondsLeft <= 0) {
                continue;
            }
            $records = self::ask(
                serverAddress: $serverAddress,
                name: $name,
                type: $type,
                seconds: min(self::ASK_SECONDS, $secondsLeft),
            );
            if ($records !== null) {
                return $records;
            }
        }
        return 'Its nameservers did not answer in time.';
    }

    /** A TXT record's character-strings, joined; null when they run off the record. */
    private static function joinedStrings(string $data): ?string
    {
        $text = '';
        $length = strlen(string: $data);
        for ($offset = 0; $offset < $length;) {
            $stringLength = ord(character: $data[$offset]);
            $string = substr(
                string: $data,
                offset: $offset + 1,
                length: $stringLength,
            );
            if (strlen(string: $string) !== $stringLength) {
                return null;
            }
            $text .= $string;
            $offset += $stringLength + 1;
        }
        return $text;
    }

    /**
     * The nameservers of the zone holding `$name`: the NS records of the
     * nearest name above it (or itself) that has any, looked for until
     * `$answerBy`.
     *
     * @return list<string>
     */
    private static function zoneNameservers(
        string $name,
        float $answerBy,
    ): array {
        $labels = explode(separator: '.', string: $name);
        $steps = min(count(value: $labels) - 1, self::MOST_ZONE_STEPS);
        for ($step = 0; $step < $steps && microtime(as_float: true) < $answerBy; $step++) {
            $zone = implode(
                separator: '.',
                array: array_slice(
                    array: $labels,
                    offset: $step,
                ),
            );
            $records = @dns_get_record(hostname: $zone, type: DNS_NS);
            $nameservers = [];
            foreach (is_array(value: $records) ? $records : [] as $record) {
                $owner = $record['host'] ?? null;
                $target = $record['target'] ?? null;
                $isZones =
                    ($record['type'] ?? null) === 'NS'
                    && is_string(
                        value: $owner,
                    )
                    && strtolower(
                        string: rtrim(string: $owner, characters: '.'),
                    ) === $zone;
                if ($isZones && is_string(value: $target) && $target !== '') {
                    $nameservers[] = rtrim(string: $target, characters: '.');
                }
            }
            if ($nameservers !== []) {
                return $nameservers;
            }
        }
        return [];
    }

    private static function firstIpv4(string $hostname): ?string
    {
        $records = @dns_get_record(hostname: $hostname, type: DNS_A);
        foreach (is_array(value: $records) ? $records : [] as $record) {
            $address = $record['ip'] ?? null;
            if (is_string(value: $address)) {
                return $address;
            }
        }
        return null;
    }

    /**
     * Ask one nameserver for the records of `$type` it holds for `$name`,
     * without recursion, within `$seconds`: the answer section's records, a
     * CNAME's target read. The question offers EDNS (RFC 6891) with a
     * buffer of EDNS_BUFFER_BYTES, so an answer of many records still
     * comes over UDP; one still cut short there (its TC bit set) is asked
     * again over TCP, never read as what fitted. A nameserver that refuses
     * EDNS (FORMERR) is asked again without it. Null when it could not be
     * asked, did not answer in time, or its answer could not be read; an
     * answer naming nothing (no such name) has no records. Where
     * `$recursionDesired`, the server is a resolver asked to find the
     * answer itself.
     *
     * @return list<DnsRecord>|null
     */
    private static function ask(
        string $serverAddress,
        string $name,
        int $type,
        float $seconds,
        bool $recursionDesired = false,
    ): ?array {
        $question = self::encodedName(name: $name);
        if ($question === null || $seconds <= 0) {
            return null;
        }
        $answerBy = microtime(as_float: true) + $seconds;
        $id = random_int(min: 0, max: 0xFFFF);
        $asked = $question . pack('nn', $type, self::CLASS_INTERNET);
        $flags = $recursionDesired ? self::RECURSION_DESIRED : 0;
        // Header: the id, the flags (a plain query, recursion asked for only of a resolver), one question, and the EDNS record as the one additional.
        $withEdns =
            pack('nnnnnn', $id, $flags, 1, 0, 0, 1)
            . $asked
            . self::EDNS_RECORD;
        $read = self::readAnswer(
            packet: self::exchange(
                serverAddress: $serverAddress,
                query: $withEdns,
                overTcp: false,
                answerBy: $answerBy,
            ),
            id: $id,
            name: $name,
            type: $type,
        );
        if ($read === self::REFUSED_EDNS) {
            $read = self::readAnswer(
                packet: self::exchange(
                    serverAddress: $serverAddress,
                    query: pack('nnnnnn', $id, $flags, 1, 0, 0, 0) . $asked,
                    overTcp: false,
                    answerBy: $answerBy,
                ),
                id: $id,
                name: $name,
                type: $type,
            );
        }
        if ($read === self::TRUNCATED) {
            $read = self::readAnswer(
                packet: self::exchange(
                    serverAddress: $serverAddress,
                    query: $withEdns,
                    overTcp: true,
                    answerBy: $answerBy,
                ),
                id: $id,
                name: $name,
                type: $type,
            );
        }
        return is_array(value: $read) ? $read : null;
    }

    /**
     * Send one query to a nameserver on port 53 and take its answer, over
     * UDP or, where `$overTcp`, TCP (each message after its two-byte
     * length, RFC 1035 4.2.2), by `$answerBy`: the answer as sent, or null
     * when none came in time.
     */
    private static function exchange(
        string $serverAddress,
        string $query,
        bool $overTcp,
        float $answerBy,
    ): ?string {
        $seconds = $answerBy - microtime(as_float: true);
        if ($seconds <= 0) {
            return null;
        }
        $socket = @stream_socket_client(
            address: ($overTcp ? 'tcp' : 'udp')
                . '://'
                . (
                    str_contains(haystack: $serverAddress, needle: ':')
                        ? "[{$serverAddress}]"
                        : $serverAddress
                )
                . ':53',
            error_code: $errorCode,
            error_message: $errorMessage,
            timeout: $seconds,
        );
        if ($socket === false) {
            return null;
        }
        $wholeSeconds = (int)$seconds;
        stream_set_timeout(
            stream: $socket,
            seconds: $wholeSeconds,
            microseconds: (int)(($seconds - $wholeSeconds) * 1_000_000),
        );
        if (!$overTcp) {
            $sent = fwrite(stream: $socket, data: $query);
            $packet = $sent === false
                ? false
                : fread(
                    stream: $socket,
                    length: self::UDP_READ_BYTES,
                );
            fclose(stream: $socket);
            return is_string(value: $packet) ? $packet : null;
        }
        $sent = fwrite(
            stream: $socket,
            data: pack('n', strlen(string: $query)) . $query,
        );
        $prefix = $sent === false
            ? ''
            : self::readExactly(
                socket: $socket,
                length: 2,
                answerBy: $answerBy,
            );
        $length = strlen(string: $prefix) === 2
            ? unpack('nlength', $prefix)['length'] ?? 0
            : 0;
        $packet = $length === 0
            ? ''
            : self::readExactly(
                socket: $socket,
                length: $length,
                answerBy: $answerBy,
            );
        fclose(stream: $socket);
        return $length > 0 && strlen(string: $packet) === $length
            ? $packet
            : null;
    }

    /**
     * Up to `$length` bytes from a TCP stream, read until they have all
     * come, the stream ends or `$answerBy` passes.
     *
     * @param resource $socket
     */
    private static function readExactly(
        mixed $socket,
        int $length,
        float $answerBy,
    ): string {
        $read = '';
        while (microtime(as_float: true) < $answerBy) {
            $wanted = $length - strlen(string: $read);
            if ($wanted < 1) {
                break;
            }
            $chunk = fread(stream: $socket, length: $wanted);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $read .= $chunk;
        }
        return $read;
    }

    /**
     * What a nameserver's answer to query `$id` says: its answer section's
     * records; TRUNCATED when its TC bit says it was cut short, so it is
     * asked again over TCP; REFUSED_EDNS when it refused the question as
     * malformed (FORMERR), as a server without EDNS does; null when there
     * is none or it cannot be read. No such name (NXDOMAIN) has no records.
     *
     * @return list<DnsRecord>|self::TRUNCATED|self::REFUSED_EDNS|null
     */
    private static function readAnswer(
        ?string $packet,
        int $id,
        string $name,
        int $type,
    ): array|int|null {
        if ($packet === null || strlen(string: $packet) < 12) {
            return null;
        }
        $header = unpack('nid/nflags/nquestions/nanswers', $packet);
        if ($header === false || $header['id'] !== $id) {
            return null;
        }
        if (($header['flags'] & 0x0200) !== 0) {
            return self::TRUNCATED;
        }
        $responseCode = $header['flags'] & 0x0F;
        if ($responseCode === 1) {
            return self::REFUSED_EDNS;
        }
        // NXDOMAIN: the server knows the zone and there is no such name.
        if ($responseCode === 3) {
            return [];
        }
        if ($responseCode !== 0) {
            return null;
        }
        if ($header['questions'] !== 1) {
            return null;
        }
        $offset = 12;
        $read = self::readName(packet: $packet, offset: $offset);
        $question = $read === null
            ? false
            : unpack(
                'ntype/nclass',
                substr(string: $packet, offset: $read[1], length: 4),
            );
        if (
            $read === null
            || $question === false
            || $read[0] !== strtolower(string: $name)
            || $question['type'] !== $type
            || $question['class'] !== self::CLASS_INTERNET
        ) {
            return null;
        }
        $offset = $read[1] + 4;
        $records = [];
        for ($answer = 0; $answer < $header['answers']; $answer++) {
            $read = self::readName(packet: $packet, offset: $offset);
            $fields = $read === null
                ? false
                : unpack(
                    'ntype/nclass/Nttl/nlength',
                    substr(string: $packet, offset: $read[1], length: 10),
                );
            if (
                $read === null
                || $fields === false
                || $fields['class'] !== self::CLASS_INTERNET
            ) {
                return null;
            }
            $dataOffset = $read[1] + 10;
            $data = substr(
                string: $packet,
                offset: $dataOffset,
                length: $fields['length'],
            );
            if (strlen(string: $data) !== $fields['length']) {
                return null;
            }
            $namesTarget =
                $fields['type'] === self::TYPE_CNAME
                || $fields['type'] === self::TYPE_PTR;
            $target = $namesTarget
                ? self::readName(
                    packet: $packet,
                    offset: $dataOffset,
                )[0] ?? null
                : null;
            $records[] = new DnsRecord(
                type: $fields['type'],
                owner: $read[0],
                data: $data,
                target: $target,
            );
            $offset = $dataOffset + $fields['length'];
        }
        return $records;
    }

    /** `$name` as the wire writes it: each label after its length, then a zero. Null for a name no query can carry. */
    private static function encodedName(string $name): ?string
    {
        $encoded = '';
        foreach (explode(separator: '.', string: $name) as $label) {
            $length = strlen(string: $label);
            if ($length === 0 || $length > 63) {
                return null;
            }
            $encoded .= chr(codepoint: $length) . $label;
        }
        return $encoded . "\0";
    }

    /**
     * The name at `$offset` of a DNS packet, lowercased and without its
     * final dot, following compression pointers, and the offset just
     * after it where it starts. Null for one that runs off the packet or
     * loops.
     *
     * @return array{0: string, 1: int}|null
     */
    private static function readName(string $packet, int $offset): ?array
    {
        $labels = [];
        $after = null;
        $size = strlen(string: $packet);
        for ($jumps = 0; $jumps <= self::MOST_NAME_JUMPS;) {
            if ($offset >= $size) {
                return null;
            }
            $length = ord(character: $packet[$offset]);
            if ($length === 0) {
                return [
                    strtolower(
                        string: implode(
                            separator: '.',
                            array: $labels,
                        ),
                    ),
                    $after ?? $offset + 1,
                ];
            }
            if (($length & 0xC0) === 0xC0) {
                if ($offset + 1 >= $size) {
                    return null;
                }
                $after ??= $offset + 2;
                $offset =
                    (($length & 0x3F) << 8)
                    | ord(
                        character: $packet[$offset + 1],
                    );
                $jumps++;
                continue;
            }
            if (($length & 0xC0) !== 0) {
                return null;
            }
            $label = substr(
                string: $packet,
                offset: $offset + 1,
                length: $length,
            );
            if (strlen(string: $label) !== $length) {
                return null;
            }
            $labels[] = $label;
            $offset += $length + 1;
        }
        return null;
    }

    /** A hostname's A and AAAA addresses, uncached: the caller keeps what it needs. */
    public function addresses(string $hostname): DnsAddresses
    {
        $records = @dns_get_record(
            hostname: $hostname,
            type: DNS_A | DNS_AAAA,
        );
        if ($records === false) {
            return DnsAddresses::failed(failure: 'DNS lookup failed.');
        }
        $addresses = [];
        $ttl = self::LONGEST_ADDRESS_SECONDS;
        foreach ($records as $record) {
            $type = $record['type'] ?? null;
            $address = match ($type) {
                'A' => $record['ip'] ?? null,
                'AAAA' => $record['ipv6'] ?? null,
                default => null,
            };
            if (!is_string(value: $address)) {
                continue;
            }
            $addresses[] = new DnsAddress(
                address: $address,
                family: $type === 'A' ? 4 : 6,
            );
            $recordTtl = $record['ttl'] ?? null;
            if (is_int(value: $recordTtl) && $recordTtl >= 0) {
                $ttl = min($ttl, $recordTtl);
            }
        }
        if ($addresses === []) {
            return DnsAddresses::failed(
                failure: 'DNS lookup returned no A or AAAA records.',
            );
        }
        return DnsAddresses::found(addresses: $addresses, ttl: $ttl);
    }

    /**
     * The names an address's reverse zone gives it (its PTR records),
     * lowercased and without their final dot, uncached: the caller keeps
     * what it needs. The node's resolvers are asked over a socket, the
     * next when one does not answer (askResolver()), and given
     * until `$answerBy` (Unix seconds, as microtime(true) gives them), so a
     * reverse zone whose nameservers never answer costs that long and no
     * longer, where the system resolver's own retries take many seconds.
     * A reverse name proves nothing alone, since whoever holds the
     * address's zone writes it; a forward lookup of the name
     * (resolvedAddressBytes()) that gives the address back is what ties
     * the two. Null when no answer came in time, the resolver failed, or
     * `$address` is not 4 or 16 bytes; an address without names has none.
     *
     * @return list<string>|null
     */
    public function pointerNames(string $address, float $answerBy): ?array
    {
        $length = strlen(string: $address);
        if ($length === 4) {
            $labels = [];
            for ($index = 3; $index >= 0; $index--) {
                $labels[] = (string)ord(character: $address[$index]);
            }
            $zone = implode(separator: '.', array: $labels) . '.in-addr.arpa';
        } elseif ($length === 16) {
            $nibbles = strrev(string: bin2hex(string: $address));
            $zone = implode(separator: '.', array: str_split(string: $nibbles)) . '.ip6.arpa';
        } else {
            return null;
        }
        $records = self::askResolver(
            name: $zone,
            type: self::TYPE_PTR,
            answerBy: $answerBy,
        );
        if ($records === null) {
            return null;
        }
        $names = [];
        foreach ($records as $record) {
            if (
                $record->type === self::TYPE_PTR
                && $record->target !== null
                && $record->target !== ''
            ) {
                $names[] = $record->target;
            }
        }
        return $names;
    }

    /**
     * A hostname's addresses of one family as their bytes, asked of the
     * node's resolver as pointerNames() asks: its A records for
     * `$addressBytes` 4, its AAAA records for 16, answered by `$answerBy`.
     * Only the family the caller compares with is asked, so the question
     * that matters has the whole time and an answer for the other family
     * is never taken for "the name has no such address". A CNAME on the
     * way is followed by the resolver, so every address its answer holds
     * counts. Null when the question was not answered in time, or for
     * another length.
     *
     * @return list<string>|null
     */
    public function resolvedAddressBytes(
        string $hostname,
        int $addressBytes,
        float $answerBy,
    ): ?array {
        $type = match ($addressBytes) {
            4 => self::TYPE_A,
            16 => self::TYPE_AAAA,
            default => null,
        };
        if ($type === null) {
            return null;
        }
        $records = self::askResolver(
            name: rtrim(string: strtolower(string: $hostname), characters: '.'),
            type: $type,
            answerBy: $answerBy,
        );
        if ($records === null) {
            return null;
        }
        $addresses = [];
        foreach ($records as $record) {
            if (
                $record->type === $type
                && strlen(string: $record->data) === $addressBytes
            ) {
                $addresses[] = $record->data;
            }
        }
        return $addresses;
    }

    /**
     * The answer records the node's resolvers give for `$name` and
     * `$type`, asked with recursion by `$answerBy`; null when it is not
     * known, no resolver answered in time, or each failed. The resolvers
     * are asked one after another, as the system resolver falls over to
     * the next, each given an even share of the time left, so one that is
     * down costs its share and the next still answers within `$answerBy`.
     * One that did not answer is asked last from then on in this worker.
     *
     * @return list<DnsRecord>|null
     */
    private static function askResolver(
        string $name,
        int $type,
        float $answerBy,
    ): ?array {
        $resolvers = self::resolverAddresses();
        $left = count(value: $resolvers);
        foreach ($resolvers as $resolver) {
            $records = self::ask(
                serverAddress: $resolver,
                name: $name,
                type: $type,
                seconds: ($answerBy - microtime(as_float: true)) / $left,
                recursionDesired: true,
            );
            if ($records !== null) {
                return $records;
            }
            $left--;
            self::askLast(resolver: $resolver);
        }
        return null;
    }

    /** `$resolver` moved last in the order this worker asks its resolvers in. */
    private static function askLast(string $resolver): void
    {
        $order = [];
        foreach (self::$resolverAddresses ?? [] as $address) {
            if ($address !== $resolver) {
                $order[] = $address;
            }
        }
        $order[] = $resolver;
        self::$resolverAddresses = $order;
    }

    /**
     * The resolvers resolv.conf names, at most MOST_RESOLVERS, in the
     * order this worker asks them; read once per worker, empty when it
     * names none.
     *
     * @return list<string>
     */
    private static function resolverAddresses(): array
    {
        if (self::$resolverAddresses === null) {
            self::$resolverAddresses = [];
            $lines = @file(
                filename: self::RESOLVER_FILE,
                flags: FILE_IGNORE_NEW_LINES,
            );
            foreach ($lines === false ? [] : $lines as $line) {
                if (
                    count(value: self::$resolverAddresses)
                        < self::MOST_RESOLVERS
                    && preg_match(
                        pattern: '/^\s*nameserver\s+(\S+)/',
                        subject: $line,
                        matches: $match,
                    ) === 1
                    && filter_var(
                        value: $match[1],
                        filter: FILTER_VALIDATE_IP,
                    ) !== false
                ) {
                    self::$resolverAddresses[] = $match[1];
                }
            }
        }
        return self::$resolverAddresses;
    }

    /**
     * Whether a domain takes mail: it names a mail server in its MX
     * records. A domain with none, or with only the null MX, refuses.
     */
    public function mail(string $domain): MailAcceptance
    {
        $name = rtrim(string: strtolower(string: $domain), characters: '.');
        $cacheKey = self::MAIL_CACHE_PREFIX . hash(algo: 'sha256', data: $name);
        $this->cache ??= ZanCacheDetector::detect();
        $cached = $this->cache->get(key: $cacheKey);
        if (is_int(value: $cached)) {
            $cachedAcceptance = MailAcceptance::tryFrom(value: $cached);
            if ($cachedAcceptance !== null) {
                return $cachedAcceptance;
            }
        }
        $records = $name === ''
            ? false
            : @dns_get_record(
                hostname: $name,
                type: DNS_MX,
            );
        $acceptance = MailAcceptance::UNKNOWN;
        $ttl = self::FAILED_MAIL_SECONDS;
        if ($records !== false) {
            $acceptance = MailAcceptance::REFUSES;
            $ttl = self::LONGEST_MAIL_SECONDS;
            foreach ($records as $record) {
                $target = $record['target'] ?? null;
                if (
                    is_string(value: $target)
                    && rtrim(string: $target, characters: '.') !== ''
                ) {
                    $acceptance = MailAcceptance::ACCEPTS;
                }
                $recordTtl = $record['ttl'] ?? null;
                if (is_int(value: $recordTtl)) {
                    $ttl = min(
                        $ttl,
                        max(self::SHORTEST_MAIL_SECONDS, $recordTtl),
                    );
                }
            }
        }
        $this->cache->set(key: $cacheKey, value: $acceptance->value, ttl: $ttl);
        return $acceptance;
    }
}
