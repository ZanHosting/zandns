# zandns

`zandns` is a PHP library for direct DNS lookups, including recursive `A` and `AAAA` resolution, cached `MX` mail-acceptance checks, uncached authoritative queries (`A`, `CNAME`, and `TXT`, including querying every nameserver in a zone), and deadline-bounded reverse (`PTR`) and forward (`A` and `AAAA`) lookups sent directly to the nameservers in `/etc/resolv.conf`. Use it when PHP's built-in DNS functions don't give you enough control over authoritative verification, timeouts, or structured failure reporting.

## Installation

```sh
composer require zanhosting/zandns
```

Requires PHP 8.5 or newer with the extensions `filter` and `hash`.

## Usage

### Resolve A and AAAA records

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanDns\ZanDns;

$dns = new ZanDns();
$result = $dns->addresses(hostname: 'example.com');

if ($result->failure !== null) {
    error_log($result->failure);
    return;
}

foreach ($result->addresses as $entry) {
    // $entry->address (string), $entry->family (4 or 6)
}
```

### Check whether a domain accepts mail

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanDns\_enum\MailAcceptance;
use ZanHosting\ZanDns\ZanDns;

$dns = new ZanDns(cache: $cache); // optional; falls back to ZanCacheDetector::detect()
$status = $dns->mail(domain: 'example.com');

if ($status === MailAcceptance::ACCEPTS) {
    // Domain publishes at least one non-null MX record.
}
```

### Query authoritative nameservers directly

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanDns\ZanDns;

$dns = new ZanDns();
$deadline = microtime(as_float: true) + 5.0;

$answer = $dns->authoritative(hostname: 'www.example.com', answerBy: $deadline);
if ($answer->nameserverAnswered()) {
    $cname = $answer->cname;
    $ipv4 = $answer->ipv4;
}

$allNs = $dns->authoritativeTextsOfEach(name: '_verify.example.com', answerBy: $deadline);
$verified = $allNs->heldByEvery('expected-token');
```

### Deadline-bounded PTR and forward lookups

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanDns\ZanDns;

$dns = new ZanDns();
$deadline = microtime(as_float: true) + 2.0;

$packedIp = inet_pton('203.0.113.10');
$ptrs = $packedIp !== false ? $dns->pointerNames(address: $packedIp, answerBy: $deadline) : null;
$forward = $ptrs !== null && $ptrs !== []
    ? $dns->resolvedAddressBytes(hostname: $ptrs[0], addressBytes: 4, answerBy: $deadline)
    : null;
```

## Main components

- `ZanDns`: Entry point for recursive address resolution (`addresses()`), mail-acceptance checks (`mail()`), authoritative queries (`authoritative()` and `authoritativeTextsOfEach()`), and deadline-bounded wire lookups (`pointerNames()` and `resolvedAddressBytes()`).
- `_enum\MailAcceptance`: Enum representing whether a domain accepts mail.

## Notes

- Wire queries advertise EDNS0 with a 1232-byte UDP payload, retry without EDNS on `FORMERR`, and fall back to TCP when the `TC` (truncated) bit is set.
- `pointerNames()` and `resolvedAddressBytes()` read up to 3 `nameserver` entries from `/etc/resolv.conf` once per process and move unresponsive resolvers to the end of the worker's list.
- `dns_get_record()` warnings are suppressed so `SERVFAIL` responses and timeouts return structured failures instead of emitting PHP warnings.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
