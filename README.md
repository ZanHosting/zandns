# zandns

`zandns` is a PHP library for DNS lookups that all have a deadline, including recursive `A` and `AAAA` resolution, cached mail-acceptance checks, uncached authoritative queries (`A`, `CNAME`, and `TXT`, including querying every nameserver in a zone), and reverse (`PTR`) and forward (`A` and `AAAA`) lookups. Questions go directly to the nameservers in `/etc/resolv.conf`; no search domain is added. Use it when PHP's built-in DNS functions don't give you enough control over authoritative verification, timeouts, or structured failure reporting.

## Installation

```sh
composer require zanhosting/zandns
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `filter` and `hash`.

## Usage

### Resolve A and AAAA records

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanDns\ZanDns;

$dns = new ZanDns();
$result = $dns->addresses(hostname: 'example.com', answerBy: microtime(as_float: true) + 3.0);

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
$status = $dns->mailAcceptance(domain: 'example.com');

if ($status === MailAcceptance::ACCEPTS) {
    // A non-null MX record, or no MX record and an address.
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
$ptrs = $packedIp !== false ? $dns->pointerNames(packedAddress: $packedIp, answerBy: $deadline) : null;
$forward = $ptrs !== null && $ptrs !== []
    ? $dns->packedAddresses(hostname: $ptrs[0], addressLength: 4, answerBy: $deadline)
    : null;
```

## Main components

- `ZanDns`: Entry point for recursive address resolution (`addresses()`), mail-acceptance checks (`mailAcceptance()`), authoritative queries (`authoritative()` and `authoritativeTextsOfEach()`), and deadline-bounded wire lookups (`pointerNames()` and `packedAddresses()`).
- `_enum\MailAcceptance`: Enum representing whether a domain accepts mail.

## Notes

- Wire queries advertise EDNS0 with a 1232-byte UDP payload, retry without EDNS on `FORMERR`, and fall back to TCP when the `TC` (truncated) bit is set.
- `mailAcceptance()` asks for `MX` and, only for a domain without one, for `A` and then `AAAA` (RFC 5321 section 5.1), with one second for all of it; a question that runs out is `UNKNOWN`. A null `MX` (RFC 7505), or neither `MX` nor address, is `REFUSES`.
- `addresses()` gives `A` up to half of the time until its deadline and `AAAA` up to half of what is then left.
- Lookups read up to 3 `nameserver` entries from `/etc/resolv.conf` once per process and move unresponsive resolvers to the end of the worker's list.
- `SERVFAIL` responses and timeouts return structured failures, not PHP warnings.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
