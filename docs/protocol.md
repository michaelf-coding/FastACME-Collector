# FastACME reporting protocol

This document defines the UDP protocol between a FastACME reporter and FastACME Collector. Version 1 carries certificate snapshots to the collector. Version 2 adds a reply that carries signed management commands to hosts that have enabled management. A collector accepts both versions on the same port.

`ReportCipher.cs` implements the shared cryptography and must stay identical in both repositories. [`protocol-vectors.json`](protocol-vectors.json) contains one complete exchange for each version. The collector's tests recompute every value in it.

The protocol has **not been independently audited**.

## Conventions

- Integers are big-endian. `||` is concatenation.
- base64url is RFC 4648 section 5 without padding. Decoders reject non-canonical encodings.
- A P-256 point is the 65-byte uncompressed form `0x04 || X || Y`. Receivers reject a point that is not on the curve.
- SPKI is the 91-byte DER `SubjectPublicKeyInfo` of a P-256 key.
- An ECDSA signature is 64 bytes, `r || s`, over SHA-256.
- HKDF is HKDF-SHA256. HPKE is RFC 9180 with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM in `mode_psk`.
- JSON is UTF-8 with camelCase property names. Timestamps are ISO 8601 with an explicit zone.
- `v` is the protocol version, `1` or `2`, as an ASCII digit inside labels such as `FastACME/v2/report`.

## Keys

| Key | Holder | Purpose |
| --- | --- | --- |
| Collector reporting key | Collector, `identity.json` | Static P-256 key. Recipient of every request. |
| Shared secret | Collector and one reporter | 32 bytes, SHA-256 of the pairing token. Pre-shared key of HPKE and source of the fragment keys. |
| Reporter signing key | Reporter | P-256 key. The collector binds it to the client ID at the first accepted request. |
| Management key | Collector command line | P-256 key that signs commands. Stored encrypted with a passphrase. The listener cannot use it. |

The pairing key is `fac1.<SPKI of the collector reporting key>.<client ID, 16 bytes>.<token, 32 bytes>`, each part in base64url. It is valid for 15 minutes and pairs one reporter.

The management key string is `fam1.<SPKI of the management key>` in base64url. Its fingerprint is the SHA-256 of the SPKI bytes in uppercase hexadecimal. A host pins this key when its administrator enables management.

## Request

A request is one encrypted envelope, split into datagrams.

### Datagram

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | Marker: `FAC1` or `FAC2` |
| 4 | 16 | Client ID |
| 20 | 16 | Transfer ID, random per request |
| 36 | 4 | Envelope length in bytes |
| 40 | 2 | Fragment index, from 0 |
| 42 | 1 to 1,100 | Envelope bytes at offset `index * 1100` |
| end - 32 | 32 | HMAC-SHA256 over all preceding bytes |

The first 40 bytes are the header. They are identical in every datagram of a request. Every fragment except the last carries exactly 1,100 bytes.

The HMAC key is `HKDF(ikm = shared secret, salt = empty, info = "FastACME/v<v>/fragment", 32 bytes)`.

The collector checks the HMAC before it allocates reassembly state. It keeps at most 2 transfers in progress per client and 64 in total. A fragment that would start a third transfer for a client is dropped and does not replace a transfer in progress. The collector discards a transfer that is incomplete after 5 seconds.

Per client, the collector remembers the last 32 transfer IDs that completed or expired and drops later fragments with those IDs. It decrypts at most 6 complete envelopes per client per minute, refilled continuously, and silently drops the rest. These limits admit the reporter's retry schedule: a version 1 report makes at most 4 attempts, 2.5 seconds apart, and a version 2 exchange makes at most 2 attempts, 5 seconds apart. Each attempt uses a new transfer ID.

### Envelope

```
envelope  = enc || ciphertext || tag
enc       = ephemeral P-256 point of the reporter (65 bytes)
info      = "FastACME/v<v>/report" || header
psk       = shared secret
psk_id    = client ID (16 raw bytes)
aad       = header
```

The reporter runs HPKE `SetupPSKS` with a fresh ephemeral key and seals one message with sequence number 0. An ephemeral key is never reused.

### Cleartext

```
cleartext = SPKI of the reporter signing key (91) || signature (64) || body
signature = ECDSA over the body bytes
```

### Version 1 body

```json
{
  "clientId": "lI_mA_YdwDa1xZbcCf484w",
  "reportedAt": "2027-01-15T12:00:00+00:00",
  "nonce": "lI_mA_YdwDa1xZbcCf484w",
  "fastAcmeVersion": "2.6.1",
  "certificates": [
    { "website": "example.org", "expiresAt": "2027-03-16T12:00:00+00:00",
      "certificateType": "ECDSA P-256", "challengeType": "http-01" }
  ]
}
```

The collector parses a version 1 body strictly. An unknown or duplicate property rejects the report. `nonce` is 16 random bytes in base64url.

### Version 1 acknowledgement

The collector answers an accepted version 1 report with one 18-byte datagram: `ok` sealed with AES-128-GCM and the header as associated data. The 16-byte key and 12-byte nonce are the first 28 bytes of the HPKE secret export with context `FastACME/v1/ack`.

## Version 2

A reporter sends version 2 only after its administrator has pinned a management key. With management off, its datagrams are identical to version 1.

A reporter that receives no reply to 3 consecutive version 2 requests sends version 1 reports again and retries version 2 once a day. Version 1 carries no commands.

### Version 2 body

```json
{
  "protocol": 2,
  "kind": "report",
  "clientId": "lI_mA_YdwDa1xZbcCf484w",
  "reportedAt": "2027-01-15T12:01:00+00:00",
  "nonce": "lI_mA_YdwDa1xZbcCf484w",
  "fastAcmeVersion": "2.6.0",
  "replyKey": "BCrk0pD8Lxvm...",
  "lastSequence": 6,
  "capabilities": ["renew"],
  "commandResults": [ { "sequence": 6, "status": "applied" } ],
  "challengeProfiles": ["http"],
  "pendingRequests": [ { "renewalId": "renewal-1", "csr": "-----BEGIN CERTIFICATE REQUEST-----..." } ],
  "certificates": [
    { "website": "example.org", "expiresAt": "2027-03-16T12:00:00+00:00",
      "certificateType": "ECDSA P-256", "challengeType": "http-01",
      "renewalId": "renewal-1", "challengeProfile": "http" }
  ]
}
```

| Property | Required | Meaning |
| --- | --- | --- |
| `protocol` | Yes | `2`. |
| `kind` | Yes | `report` replaces the client's snapshot. `poll` asks for commands and leaves the snapshot unchanged. |
| `clientId`, `reportedAt`, `nonce`, `fastAcmeVersion` | Yes | As in version 1. |
| `replyKey` | Yes | Fresh P-256 point per request, base64url. The reply is encrypted to it. |
| `lastSequence` | No, default 0 | Highest command sequence the host has consumed. |
| `capabilities` | No | Capabilities enabled on the host: `renew`, `challenge-profile`, `certificate`. |
| `commandResults` | No | Results the collector has not yet acknowledged. |
| `challengeProfiles` | No | Names of the challenge profiles defined on the host. Names only. |
| `pendingRequests` | No | Signing requests the host created and for which it holds the private key. |
| `certificates` | With `report` only | As in version 1, plus `renewalId` and `challengeProfile` per row. |

Extension rule: the collector ignores properties it does not know in a version 2 body. A reporter ignores properties it does not know in a reply body. Command payloads are the exception and are parsed strictly.

A command result has `sequence`, `status` (`applied`, `failed` or `rejected`), an optional `reason` code of at most 40 characters and an optional `message` of at most 200 characters. A result never contains a secret. The host keeps a result in `commandResults` until it receives a reply to a request that carried it.

A `poll` is rejected until the client has sent one `report`. The first request of a new pairing is therefore always a report.

### Reply

The collector answers every accepted version 2 request, and only an accepted one, with a reply. A request that fails any acceptance rule receives no reply.

```
reply envelope = point || ciphertext || tag
point          = fresh ephemeral P-256 point of the collector (65 bytes)
reply header   = request header with the length field set to the reply envelope length
dh             = ECDH(collector ephemeral key, replyKey), the 32-byte X coordinate
salt           = HPKE secret export of the request context, context "FastACME/v2/reply", 32 bytes
material       = HKDF(ikm = dh, salt = salt,
                      info = "FastACME/v2/reply" || reply header || point || replyKey, 28 bytes)
key, nonce     = material[0..16], material[16..28]
ciphertext     = AES-128-GCM(key, nonce, plaintext = reply body, aad = reply header)
```

The reply key depends on the request context, which needs the shared secret and the collector reporting key, and on two ephemeral keys. Recorded replies stay confidential if the long-lived keys are disclosed later.

Requests do not have this property. A request envelope is encrypted to the collector's static reporting key with the reporter's ephemeral key and the client's shared secret. Whoever later obtains both the collector's reporting private key and a client's shared secret can decrypt recorded requests of that client. Protect both, and revoke and re-pair clients after a suspected disclosure of the collector state.

Reply datagrams use the request datagram layout with the reply header. The HMAC key is `HKDF(ikm = shared secret, salt = empty, info = "FastACME/v2/reply-fragment", 32 bytes)`. A reply fragment is therefore never valid as a request fragment.

A reply envelope is at most 65,536 bytes. The reporter waits 5 seconds for all fragments and treats an incomplete reply as no reply.

### Reply body

```json
{ "status": "ok", "commands": [ { "payload": "<base64url>", "signature": "<base64url>" } ] }
```

`status` is `ok`. `commands` holds the open commands of that client in ascending sequence order. Commands that do not fit the size limit follow in a later reply.

### Command

The payload is UTF-8 JSON. The host verifies the signature over the payload bytes exactly as received and does not re-serialize them.

```json
{"v":1,"clientId":"lI_mA_YdwDa1xZbcCf484w","sequence":7,"issuedAt":"2027-01-15T12:00:00+00:00","expiresAt":"2027-01-17T12:00:00+00:00","action":"renew","renewalId":"renewal-1","force":true}
```

```
signature = ECDSA(management key, "FastACME/v2/command" || 0x00 || payload)
```

| Property | Present | Meaning |
| --- | --- | --- |
| `v` | Always | `1`, the payload format. |
| `clientId` | Always | The only client that may run the command. |
| `sequence` | Always | Per client, strictly increasing, from 1 to 9,007,199,254,740,991. Gaps are allowed. |
| `issuedAt`, `expiresAt` | Always | UTC. The default lifetime is 48 hours and the maximum is 30 days. |
| `action` | Always | `renew`, `setChallengeProfile`, `requestCsr` or `installCertificate`. |
| `renewalId` | Always | A `renewalId` from the host's own report. |
| `force` | `renew`, optional | `true` renews even when the certificate is not due. |
| `profile` | `setChallengeProfile` | A name from the host's `challengeProfiles`. |
| `certificateChain` | `installCertificate` | PEM, leaf first, each certificate signed by the next, at most 5 certificates and 16,384 characters. |

| Action | Capability | Effect on the host |
| --- | --- | --- |
| `renew` | `renew` | Runs the existing renewal path for one renewal. |
| `setChallengeProfile` | `challenge-profile` | Applies a locally defined profile to the renewal. |
| `requestCsr` | `certificate` | Creates a key that stays on the host and reports a signing request for the names of the renewal. |
| `installCertificate` | `certificate` | Installs the chain if the leaf matches the pending key and the names of the renewal, and chains to a root the host trusts. |

A command never carries a path, a script, a credential or a private key.

### Host rules

A host checks each command in this order and stops at the first failure:

1. Management is enabled and the signature verifies against the pinned management key.
2. `v` is `1`, the payload has no unknown property, and `clientId` equals the host's client ID.
3. `sequence` is greater than `lastSequence`.
4. The command times are within bounds: `issuedAt` is at most 5 minutes after the host clock, `expiresAt` is later than `issuedAt`, and the lifetime `expiresAt - issuedAt` is at most 30 days.
5. The command has not expired. The host allows a clock difference of 5 minutes.
6. The capability of the action is enabled locally.

A command that fails rule 1, 2 or 3 is discarded without a result and without a change to `lastSequence`. A command that fails rule 4 or 5 sets `lastSequence` and produces a `rejected` result with reason `expired`. A command that fails rule 6 does the same with reason `capability`. A command that passes sets `lastSequence` before the action starts, so it runs at most once, and then produces `applied` or `failed`.

The host enforces its own limits regardless of the commands it receives. The updated policy allows at most one renewal attempt every 10 minutes and six in 24 hours per renewal ID, including at most one forced renewal in 24 hours. A command over these limits is rejected with reason `rate-limited`. An attempt that never started, for example because the renewal was busy, does not count. The host serializes scheduled and requested renewals.

These limits depend on the installed reporter. FastACME 2.6.0 enforces the daily forced renewal limit only. Updating Collector alone does not change a host's policy.

### Delivery

The collector resends an open command in every reply until one of these happens:

| Event | Collector status |
| --- | --- |
| A request reports a result for the sequence | `applied`, `failed` or `rejected` |
| The operator withdraws the command | `cancelled` |
| `expiresAt` passes | `expired` |
| `lastSequence` reaches the sequence without a result | `lost` |

A host result replaces `cancelled`, `expired` and `lost`, because a command may have been delivered before the collector closed it.

## Acceptance rules at the collector

The collector accepts a request only if all of these hold. It records nothing and sends nothing otherwise. For a request that passed rule 1, it writes the reason to its log.

1. Every fragment has a valid HMAC for a known client ID, and the envelope decrypts.
2. The signature verifies, and the signing key equals the key bound to the client ID, if one is bound.
3. The body is valid for its version, and `clientId` equals the client ID in the header.
4. `reportedAt` is within 5 minutes of the collector clock.
5. `reportedAt` is later than that of the last accepted request of either version.
6. `nonce` is not among the last 64 accepted nonces.
7. For a pending client, the pairing key has not expired.

## Limits

| Item | Limit |
| --- | --- |
| Request body | 1 MiB, 4,096 certificate rows |
| Reply envelope | 65,536 bytes |
| Open commands per client | 16 |
| `commandResults` per request | 64 |
| `pendingRequests` per request | 16, each at most 8,192 characters |
| `challengeProfiles` | 64 names of at most 64 characters |
| `capabilities` | 16 names of at most 40 characters |
| `renewalId` | 128 characters |
| Command lifetime | 30 days |

### Text fields

Every text field in a request body, such as `website`, `certificateType`, `challengeType`, `fastAcmeVersion`, `renewalId`, `challengeProfile`, a capability, a result `reason` or `message`, and the text fields of a command, must be non-blank, within its length limit and contain no character in the Unicode categories Cc (control), Cf (format), Zl (line separator), Zp (paragraph separator), Co (private use) or Cn (unassigned), and no U+FFFD. U+200C and U+200D are allowed. A string that is not well-formed UTF-16 fails this rule.

`website` must also be either a DNS name of ASCII labels, each of 1 to 63 letters, digits, hyphens or underscores and not starting the name with a hyphen, with an optional leading `*.`, or an IPv4 or IPv6 address in canonical text form. It is at most 253 characters long. A request with any field that fails these rules is refused as a whole.

## Test vectors

[`protocol-vectors.json`](protocol-vectors.json) holds fixed keys in PKCS#8 form and every derived value in hexadecimal: fragment keys, envelopes, datagrams, the version 1 acknowledgement, the version 2 reply and one signed command. ECDSA signatures are randomized, so the file fixes the signatures and tests verify them. `textAccept`, `textReject`, `websiteAccept` and `websiteReject` list values for the text rules, and `commandTimes` lists command times with the expected outcome of host rules 4 and 5.

`dotnet run --project tests/FastACME.Collector.Tests -- --vectors` prints a new file with fresh keys.
