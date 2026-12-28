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
use const FILE_IGNORE_NEW_LINES;
use const FILTER_VALIDATE_IP;

/**
 * DNS lookup helpers: resolves host addresses, reverse PTR names, direct
 * authoritative answers (CNAME, A, and TXT), and domain mail acceptance (MX,
 * or the address of a domain without one).
 * Mail acceptance results are cached per domain (bounded by record TTL, five
 * minutes for a domain with no record at all, briefer for failures) in the
 * provided cache or ZanCacheDetector's default. Every lookup has a deadline. Failed lookups are returned as data:
 * SERVFAIL and timeouts are expected outcomes for arbitrary external domains.
 */
final class ZanDns
{
    private const string MAIL_CACHE_PREFIX = 'zandns:mail:v2:';

    /** Maximum TTL for cached mail acceptance results, regardless of record TTL. */
    private const int LONGEST_MAIL_SECONDS = 86_400;

    /** Minimum TTL for cached mail acceptance results. */
    private const int SHORTEST_MAIL_SECONDS = 300;

    /** Cache TTL for failed mail lookups. */
    private const int FAILED_MAIL_SECONDS = 60;

    /**
     * Time mail() has for its questions, all resolvers together: MX, and for a
     * domain without one also A, then AAAA. A question that runs out leaves
     * the answer unknown.
     */
    private const float MAIL_ANSWER_SECONDS = 1.0;

    /** Maximum TTL for cached address lookups. */
    private const int LONGEST_ADDRESS_SECONDS = 300;

    /** DNS wire record types and Internet class (RFC 1035). */
    private const int TYPE_A = 1;

    private const int TYPE_NS = 2;

    private const int TYPE_CNAME = 5;

    private const int TYPE_PTR = 12;

    private const int TYPE_MX = 15;

    private const int TYPE_TXT = 16;

    private const int TYPE_AAAA = 28;

    private const int CLASS_INTERNET = 1;

    /** Maximum time given to a single nameserver query when the deadline allows. */
    private const float ASK_SECONDS = 2.0;

    /** Maximum parent labels checked when locating a hostname's zone. */
    private const int MOST_ZONE_STEPS = 8;

    /**
     * EDNS0 OPT record (RFC 6891): root name, type OPT (41), 1232-byte UDP
     * payload size (per DNS Flag Day 2020 to avoid IP fragmentation), and no flags.
     */
    private const string EDNS_RECORD = "\x00\x00\x29\x04\xD0\x00\x00\x00\x00\x00\x00";

    /** UDP receive buffer size—larger than EDNS_RECORD advertises so oversized responses are still read whole. */
    private const int UDP_READ_BYTES = 4096;

    /** Returned by readAnswer() when the TC bit is set, signaling a retry over TCP. */
    private const int TRUNCATED = 1;

    /** Returned by readAnswer() on FORMERR, as servers without EDNS reject OPT records. */
    private const int REFUSED_EDNS = 2;

    /** Maximum compression pointers followed per name to prevent infinite loops. */
    private const int MOST_NAME_JUMPS = 16;

    /** Maximum bytes of a name in wire format, its final zero included (RFC 1035 section 2.3.4). */
    private const int MOST_NAME_BYTES = 255;

    /** DNS header flag requesting recursive resolution (RD, RFC 1035 §4.1.1). */
    private const int RECURSION_DESIRED = 0x0100;

    /** System resolver configuration file, read once per worker. */
    private const string RESOLVER_FILE = '/etc/resolv.conf';

    /** Maximum number of nameservers read from resolv.conf (matching glibc's MAXNS). */
    private const int MOST_RESOLVERS = 3;

    /**
     * System resolver addresses in query order, loaded once per worker from
     * resolv.conf. Unresponsive resolvers are moved to the end for subsequent
     * queries in the same worker; null until loaded.
     *
     * @var list<string>|null
     */
    private static ?array $resolverAddresses = null;

    public function __construct(private ?ZanCache $cache = null) {}

    /**
     * Queries `$hostname`'s authoritative nameservers directly (no recursion,
     * no cache) so newly added records are visible immediately. Sends a single
     * A query (which returns a CNAME if one exists at that name) to zone
     * nameservers found via the system resolver, stopping at the first valid
     * response or at `$answerBy` (Unix seconds from microtime(true)).
     * Malformed responses are treated as no answer.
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
     * Queries `$name`'s authoritative nameservers directly for TXT records,
     * using the same uncached lookup as authoritative(). Joins each record's
     * character strings into a single string (as used for SPF and verification).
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
     * Queries every authoritative nameserver in `$name`'s zone directly for
     * TXT records at `$name` itself (since external resolvers may query any
     * of them). Ignores records attached after a CNAME target (such as
     * wildcards). Nameservers that time out, lack an address, or cannot be
     * reached before `$answerBy` are recorded as unanswered rather than
     * assumed empty.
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
                    answerBy: $answerBy,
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
     * Returns answer records from the first responding authoritative nameserver
     * for `$name` and `$type`, or an error message if none responded.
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
            $serverAddress = self::firstIpv4(hostname: $nameserver, answerBy: $answerBy);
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

    /** Joins a TXT record's length-prefixed character strings, or returns null if truncated. */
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
     * Finds the authoritative nameservers for `$name`'s zone by walking up
     * labels for NS records until `$answerBy`.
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
            $records = self::askResolver(
                name: $zone,
                type: self::TYPE_NS,
                // One name that does not answer leaves the rest of the time to the others.
                answerBy: min($answerBy, microtime(as_float: true) + self::ASK_SECONDS),
            );
            $nameservers = [];
            foreach ($records ?? [] as $record) {
                if (
                    $record->type === self::TYPE_NS
                    && $record->owner === $zone
                    && $record->target !== null
                    && $record->target !== ''
                ) {
                    $nameservers[] = $record->target;
                }
            }
            if ($nameservers !== []) {
                return $nameservers;
            }
        }
        return [];
    }

    private static function firstIpv4(string $hostname, float $answerBy): ?string
    {
        $records = self::askResolver(
            name: rtrim(string: strtolower(string: $hostname), characters: '.'),
            type: self::TYPE_A,
            answerBy: min($answerBy, microtime(as_float: true) + self::ASK_SECONDS),
        );
        foreach ($records ?? [] as $record) {
            if ($record->type === self::TYPE_A && strlen(string: $record->data) === 4) {
                return (string)inet_ntop(ip: $record->data);
            }
        }
        return null;
    }

    /**
     * Queries one nameserver for `$type` records at `$name` within `$seconds`,
     * sending EDNS0 (RFC 6891) so larger responses fit over UDP. Retries
     * without EDNS on FORMERR, and retries over TCP if truncated (TC bit set).
     * Returns null on network failure, timeout, or malformed response;
     * NXDOMAIN returns an empty array. Set `$recursionDesired` when querying
     * a recursive resolver.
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
        // Header: transaction ID, flags (RD set only for recursive resolvers), 1 question, 1 additional (EDNS OPT).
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
     * Sends one DNS query to port 53 over UDP or TCP (2-byte length prefix,
     * RFC 1035 §4.2.2) before `$answerBy`, returning the raw response or null
     * on timeout/failure.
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
     * Reads up to `$length` bytes from a TCP socket until satisfied, EOF is
     * reached, or `$answerBy` passes.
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
     * Parses a nameserver response to query `$id`: returns the answer records,
     * `TRUNCATED` if the TC bit is set, `REFUSED_EDNS` on FORMERR, an empty
     * array on NXDOMAIN, or null if malformed.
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
        // NXDOMAIN: the server knows the zone, and this name does not exist.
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
            // An MX record's target follows its two-byte preference.
            $targetOffset = match ($fields['type']) {
                self::TYPE_NS, self::TYPE_CNAME, self::TYPE_PTR => $dataOffset,
                self::TYPE_MX => $dataOffset + 2,
                default => null,
            };
            $target = $targetOffset === null
                ? null
                : self::readName(
                    packet: $packet,
                    offset: $targetOffset,
                )[0] ?? null;
            $records[] = new DnsRecord(
                type: $fields['type'],
                owner: $read[0],
                data: $data,
                target: $target,
                ttl: $fields['ttl'],
            );
            $offset = $dataOffset + $fields['length'];
        }
        return $records;
    }

    /** Encodes `$name` in DNS wire format (length-prefixed labels ending in 0x00), or returns null if invalid. */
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
        $encoded .= "\0";
        return strlen(string: $encoded) > self::MOST_NAME_BYTES ? null : $encoded;
    }

    /**
     * Decodes the DNS name at `$offset` (lowercased, no trailing dot),
     * following compression pointers, and returns `[name, nextOffset]`.
     * Returns null if out of bounds or if pointers loop.
     *
     * @return array{0: string, 1: int}|null
     */
    private static function readName(string $packet, int $offset): ?array
    {
        $labels = [];
        $after = null;
        $size = strlen(string: $packet);
        // The name's bytes written out in full, its final zero included.
        $bytes = 1;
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
            $bytes += $length + 1;
            if (strlen(string: $label) !== $length || $bytes > self::MOST_NAME_BYTES) {
                return null;
            }
            $labels[] = $label;
            $offset += $length + 1;
        }
        return null;
    }

    /**
     * Resolves A and AAAA records for `$hostname` before `$answerBy` (Unix
     * seconds from microtime(true)), without caching. Each question takes at
     * most half of the time then left, so a domain that drops one of them
     * leaves the other its answer, and the connection the caller makes next
     * always keeps time of its own. A question
     * that runs out is left out when the other was answered.
     */
    public function addresses(string $hostname, float $answerBy): DnsAddresses
    {
        $name = rtrim(string: strtolower(string: $hostname), characters: '.');
        $addresses = [];
        $ttl = self::LONGEST_ADDRESS_SECONDS;
        $unanswered = false;
        foreach ([4 => self::TYPE_A, 6 => self::TYPE_AAAA] as $family => $type) {
            $now = microtime(as_float: true);
            $records = self::askResolver(
                name: $name,
                type: $type,
                answerBy: $now + (($answerBy - $now) / 2),
            );
            if ($records === null) {
                $unanswered = true;
                continue;
            }
            foreach ($records as $record) {
                if (
                    $record->type !== $type
                    || strlen(string: $record->data) !== ($family === 4 ? 4 : 16)
                ) {
                    continue;
                }
                $addresses[] = new DnsAddress(
                    address: (string)inet_ntop(ip: $record->data),
                    family: $family,
                );
                $ttl = min($ttl, $record->ttl);
            }
        }
        if ($addresses === []) {
            return DnsAddresses::failed(
                failure: $unanswered
                    ? 'DNS lookup failed.'
                    : 'DNS lookup returned no A or AAAA records.',
            );
        }
        return DnsAddresses::found(addresses: $addresses, ttl: $ttl);
    }

    /**
     * Looks up reverse DNS PTR records (lowercased, no trailing dot) for a
     * packed 4- or 16-byte IP address without caching. Queries system
     * resolvers directly with a hard `$answerBy` deadline (avoiding long
     * libc retry timeouts). Confirm reverse names with a forward lookup via
     * packedAddresses() before trusting them. Returns null on timeout,
     * error, or invalid address length.
     *
     * @return list<string>|null
     */
    public function pointerNames(string $packedAddress, float $answerBy): ?array
    {
        $length = strlen(string: $packedAddress);
        if ($length === 4) {
            $labels = [];
            for ($index = 3; $index >= 0; $index--) {
                $labels[] = (string)ord(character: $packedAddress[$index]);
            }
            $zone = implode(separator: '.', array: $labels) . '.in-addr.arpa';
        } elseif ($length === 16) {
            $nibbles = strrev(string: bin2hex(string: $packedAddress));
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
     * Looks up raw packed IP addresses for one family (`$addressLength` = 4 for
     * A, 16 for AAAA) via system resolvers before `$answerBy`. Querying only
     * the needed family avoids wasting deadline time or confusing the other
     * family's records. Returns null on timeout or invalid length.
     *
     * @return list<string>|null
     */
    public function packedAddresses(
        string $hostname,
        int $addressLength,
        float $answerBy,
    ): ?array {
        $type = match ($addressLength) {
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
                && strlen(string: $record->data) === $addressLength
            ) {
                $addresses[] = $record->data;
            }
        }
        return $addresses;
    }

    /**
     * Queries the system's recursive resolvers in order before `$answerBy`,
     * dividing remaining time evenly across remaining resolvers so one down
     * resolver does not starve the rest. Unresponsive resolvers are moved to
     * the back for the rest of this worker's lifetime. A name that cannot be
     * asked, and a resolver there is no time left for, moves nothing.
     *
     * @return list<DnsRecord>|null
     */
    private static function askResolver(
        string $name,
        int $type,
        float $answerBy,
    ): ?array {
        if (self::encodedName(name: $name) === null) {
            return null;
        }
        $resolvers = self::resolverAddresses();
        $left = count(value: $resolvers);
        foreach ($resolvers as $resolver) {
            $seconds = ($answerBy - microtime(as_float: true)) / $left;
            if ($seconds <= 0) {
                break;
            }
            $records = self::ask(
                serverAddress: $resolver,
                name: $name,
                type: $type,
                seconds: $seconds,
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

    /** Moves `$resolver` to the end of this worker's resolver query order. */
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
     * Returns up to MOST_RESOLVERS nameservers parsed from resolv.conf in
     * query order (loaded once per worker).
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
     * Checks whether `$domain` accepts mail. A domain with MX records is judged
     * by them alone, and only a null MX (RFC 7505) returns REFUSES. A domain
     * without any takes mail at its own address (RFC 5321 section 5.1), so it
     * returns REFUSES only when it has no A and no AAAA record either.
     */
    public function mailAcceptance(string $domain): MailAcceptance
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
        $answerBy = microtime(as_float: true) + self::MAIL_ANSWER_SECONDS;
        $records = self::recordsOfType(name: $name, type: self::TYPE_MX, answerBy: $answerBy);
        // RFC 5321 section 5.1: without any MX record, the name's own address
        // takes the mail. One address is enough, so AAAA is asked only when
        // there is no A.
        if ($records === []) {
            $records = self::recordsOfType(name: $name, type: self::TYPE_A, answerBy: $answerBy);
        }
        if ($records === []) {
            $records = self::recordsOfType(name: $name, type: self::TYPE_AAAA, answerBy: $answerBy);
        }
        $acceptance = MailAcceptance::UNKNOWN;
        $ttl = self::FAILED_MAIL_SECONDS;
        if ($records !== null) {
            $acceptance = MailAcceptance::REFUSES;
            // With no record at all, the domain's DNS may only just be going
            // up, so that refusal is asked again soon.
            $ttl = $records === [] ? self::SHORTEST_MAIL_SECONDS : self::LONGEST_MAIL_SECONDS;
            foreach ($records as $record) {
                // An address takes mail; so does an MX that names a server, which the null MX does not.
                if (
                    $record->type !== self::TYPE_MX
                    || (
                        $record->target !== null
                        && $record->target !== ''
                    )
                ) {
                    $acceptance = MailAcceptance::ACCEPTS;
                }
                $ttl = min(
                    $ttl,
                    max(self::SHORTEST_MAIL_SECONDS, $record->ttl),
                );
            }
        }
        $this->cache->set(key: $cacheKey, value: $acceptance->value, ttl: $ttl);
        return $acceptance;
    }

    /**
     * The answer's records of `$type`, from the system resolvers before
     * `$answerBy`; null when none answered. Whatever their owner: a CNAME in
     * front is answered with the target's records.
     *
     * @return list<DnsRecord>|null
     */
    private static function recordsOfType(
        string $name,
        int $type,
        float $answerBy,
    ): ?array {
        $records = self::askResolver(name: $name, type: $type, answerBy: $answerBy);
        if ($records === null) {
            return null;
        }
        $ofType = [];
        foreach ($records as $record) {
            if ($record->type === $type) {
                $ofType[] = $record;
            }
        }
        return $ofType;
    }
}
