# FastACME Collector

**Version 1.1.1** · [Apache 2.0](LICENSE)

FastACME Collector gathers certificate status from [FastACME](https://github.com/michaelf-coding/FastACME) hosts and shows every certificate in one dashboard. Each host runs a FastACME reporter that sends signed, encrypted snapshots over UDP. The collector never connects to managed hosts and never probes their websites.

FastACME 2.6 hosts can opt in to signed renewal requests. Management is off by default. The administrator pins a management key on each participating host. Collector and FastACME ship independently.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img alt="Certificate dashboard listing eleven certificates from six hosts, sorted by expiry. One certificate has expired, two expire within a month and the rest are valid." src="docs/dashboard.png">
</picture>

## Features

- **Certificate dashboard.** One HTTPS page lists every reported certificate with its expiry, receipt time, key type, challenge type and FastACME version. It sorts by expiry, marks expired certificates and those expiring within one month, follows the system light or dark theme and refreshes every 60 seconds.
- **Reporter-initiated protocol.** Hosts pair with a single-use key and send authenticated UDP reports. The collector never opens a connection to a host.
- **Host management.** A signed renewal request travels only in a reply to a request from the host. Each host controls which actions it accepts.
- **Read-only REST API.** An optional, separate HTTPS listener serves the same data to readers that present a trusted client certificate.
- **Dashboard access control.** Loopback-only access by default, or HTTP Basic authentication for every request.
- **TLS certificate management.** Renew the self-signed certificate, stage a replacement or install a certificate from a certificate authority. Running processes load the change within one second.

## Requirements

- Windows or Linux x64. The collector is a self-contained console program.
- One UDP port reachable from reporter networks, preferably through a VPN or private tunnel.
- [FastACME](https://github.com/michaelf-coding/FastACME) with collector reporting on each managed host.
- The .NET 10 SDK to build from source.

## Start a collector

Run the published executable under a dedicated account. These examples use Linux shell syntax. In PowerShell use `.\FastACME.Collector.exe` in place of `./FastACME.Collector`. Keep the same account and data directory for all commands.

```sh
./FastACME.Collector init
./FastACME.Collector status
./FastACME.Collector serve
```

`init` saves a randomly allocated UDP port. To choose one, use `init --port 51877` on first setup. `--name HOST` adds a DNS name or IP address to the dashboard certificate. `serve` listens for reports on all IPv4 interfaces by default. Restrict inbound UDP to reporter networks or a private tunnel. Use `--listen IP` to bind a specific interface and `--port N` for a temporary override.

The dashboard opens at [https://127.0.0.1:9443/](https://127.0.0.1:9443/). Verify the self-signed certificate against the SHA-256 fingerprint from `status`.

```text
$ ./FastACME.Collector status
UDP port: 51877
Dashboard auth mode: local
Dashboard certificate SHA256: 5282BEF20FC7CDCE5FC01CF41BF5144653649566C8DD221B9D49580A2CEF32A5
Dashboard certificate expires: 2028-12-16 (728 days)
Dashboard certificate names: localhost, collector.example.net, 127.0.0.1, ::1, 10.8.0.5
Dashboard certificate issuer: self-signed
Management key SHA256: 67F07FB9B6EF1FB31F1C508F2DCD57ED33E2DD1BFA68BCD875601B006264B439
HRlVS71o1uyK7SKntK4I_Q  paired, 1 certificates, last updated 2026-12-18T06:19:21.6983513+00:00
sE3yhqqGwYevoCTRt0TN6Q  paired, 3 certificates, last updated 2026-12-18T07:10:21.6983513+00:00, managed (renew)
1qMgFgw1n-YjS9a52_auKw  paired, 1 certificates, last updated 2026-12-16T03:16:21.6983513+00:00
```

See [deployment](docs/deployment.md) for Windows startup, Linux services, firewall guidance and backups.

## Pair a reporter

1. In another collector terminal, run `./FastACME.Collector key`. Transfer the complete pairing key securely to one reporter. The first valid report must arrive within 15 minutes.
2. On the managed host, run `wacs --collector setup` as administrator or root. Enter the collector's reachable IP, UDP port and key at the prompts. Follow the [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md) to enable scheduled reporting.
3. Run `./FastACME.Collector status` to check the client ID and receipt time. To remove a pending or paired client, its snapshot and its command queue, run `./FastACME.Collector revoke CLIENT_ID`.

Every accepted report replaces that client's complete snapshot. An empty report clears its rows. Reports are limited to 4,096 certificates and 1 MiB of JSON. Synchronize both clocks within five minutes. Keep keys out of shell arguments, transcripts and logs.

## Read the dashboard

Rows are sorted by expiry date, earliest first. The expiry badge is red for an expired certificate, amber for one that expires within one month and green otherwise. **Last updated** is the time since the collector received the host's latest report. An offline reporter leaves its last snapshot visible, so check this column before acting on an expiry date. In the example above, `legacy-portal.example.org` has expired and its host has not reported for more than two days.

On narrow screens each certificate is shown as a card.

<img alt="Dashboard on a phone-sized screen, showing each certificate as a card" src="docs/dashboard-mobile.png" width="320">

## Manage hosts

Create the management key once, then enable management on each host with the key string and fingerprint it prints. The host administrator chooses which capabilities to allow.

```sh
./FastACME.Collector manage-key
./FastACME.Collector show CLIENT_ID
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID
./FastACME.Collector command list
```

`show` lists a host's renewals, capabilities and command history.

```text
$ ./FastACME.Collector show sE3yhqqGwYevoCTRt0TN6Q
Client: sE3yhqqGwYevoCTRt0TN6Q
FastACME version: 2.6.1
Last report: 2026-12-18T07:10:21.6983513+00:00
Last contact: 2026-12-18T07:10:21.6983513+00:00
Capabilities: renew
Challenge profiles: none
Last consumed sequence: 1
Certificates:
  www.example.com  expires 2027-02-27T04:12:00.0000000+00:00  http-01  renewal www-example-com
  shop.example.com  expires 2027-03-17T09:47:00.0000000+00:00  http-01  renewal shop-example-com
  static.example.com  expires 2027-02-20T18:05:00.0000000+00:00  dns-01  renewal static-example-com
Commands:
  #1  renew  shop-example-com  applied
  #2  renew  static-example-com  forced  queued, expires 2026-12-20T07:19:21.0000000+00:00
```

FastACME 2.6 supports `renew` only. The profile, signing request and certificate installation commands below require a reporter that explicitly advertises the corresponding capability.

| Command | Capability | Effect on the host |
| --- | --- | --- |
| `command renew CLIENT_ID RENEWAL_ID [--force]` | `renew` | Renews when due, or now with `--force`. Hosts limit renewal attempts per renewal ID. |
| `command set-profile CLIENT_ID RENEWAL_ID PROFILE` | `challenge-profile` | Selects a challenge profile that the host defines. |
| `command request-csr CLIENT_ID RENEWAL_ID` | `certificate` | Asks the host to create a key and a signing request. Read it with `csr`. |
| `command install-certificate CLIENT_ID RENEWAL_ID --cert FILE` | `certificate` | Installs a CA-signed chain for the pending request. The private key never leaves the host. |
| `command cancel CLIENT_ID SEQUENCE` | | Cancels an open command. |

A host accepts only the capabilities its administrator enabled and that its FastACME version supports. The [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md#let-the-collector-renew-certificates) lists them. A command waits until the host's next request and expires after 48 hours unless `--ttl HOURS` sets another value. See [host management](docs/management.md) for the security model, command states and recovery.

## Dashboard access and TLS certificate

Loopback access has no password by default. Requests from other addresses receive `404`. On shared hosts or behind a reverse proxy, set a password and switch to password mode. The username is `collector`.

```sh
./FastACME.Collector dashboard-key
./FastACME.Collector dashboard-auth password
```

The dashboard and the read API share one TLS identity. `renew-cert` replaces the self-signed certificate, `--stage` and `--activate` replace it without a gap for API readers, and `new-csr` with `import-cert` installs a certificate from a certificate authority. See [access mode and TLS certificate](docs/certificates.md).

## Command reference

Every command accepts `--data PATH` to select the data directory. Run `./FastACME.Collector --help` for the full syntax.

| Command | Purpose |
| --- | --- |
| `init` | Create keys, the TLS certificate and the UDP port setting. |
| `status` | Show the port, TLS certificate, management key presence and clients. |
| `serve` | Receive reports and serve the dashboard. |
| `api --readers PATH` | Serve the [read-only API](docs/api.md). |
| `key` | Print a single-use pairing key, valid for 15 minutes. |
| `revoke CLIENT_ID` | Remove a client, its snapshot and its command queue. |
| `dashboard-key` | Set or rotate the dashboard password. |
| `dashboard-auth local\|password` | Select the dashboard access mode. |
| `server-cert [--staged]` | Print the public TLS certificate chain. |
| `renew-cert` | Create a new self-signed TLS certificate, optionally staged. |
| `new-csr --name HOST` | Create a TLS key and print a signing request. |
| `import-cert` | Install a CA-issued TLS certificate after validation. |
| `manage-key` | Create the management key, or show it after the passphrase is entered. |
| `show CLIENT_ID` | Show a client's renewals, management state and commands. |
| `csr CLIENT_ID RENEWAL_ID` | Print the signing request a host created. |
| `command ACTION ...` | Queue, list or cancel management commands. `--export FILE` writes an unsigned command instead. |
| `sign-command --key FILE` | Sign an exported command on a machine that holds the management key file. |
| `import-signature --in FILE --signature FILE` | Queue an exported command with its signature. |
| `--version` | Print the collector version. |

## Security model

The reporting port accepts authenticated UDP fragments. The first accepted report binds the client ID to its signing key. The collector checks signatures, timestamps and nonces, then saves the snapshot before returning an encrypted, authenticated reply. Invalid, incomplete, stale and replayed reports receive no application reply. UDP loss can also cause silence. `serve` logs the reason for each rejected report that came from a paired reporter.

The application protocol uses P-256, HPKE with HKDF-SHA256 and AES-GCM, and ECDSA signatures. It has **not been independently audited**. Protect the pairing key as a secret. Whoever uses it first can claim that client ID. An authorized reporter can misstate its own inventory. Network observers can see endpoints, timing, client IDs and packet sizes. Use a VPN and firewall rules to limit exposure and denial-of-service risk.

Management commands are signed with a key that is stored encrypted and used only by the command line. The key can also stay on a separate machine, as described in [host management](docs/management.md#sign-commands-on-another-machine). The `serve` process relays stored commands and cannot create or alter them. Commands never carry paths, scripts, credentials or private keys. Whoever holds the management key file and its passphrase can run the enabled actions on every managed host.

The optional read API runs separately and requires a trusted reader certificate. Neither HTTPS listener accepts reports. Reachable TCP ports can be detected even when TLS authentication fails.

## Documentation

| Document | Contents |
| --- | --- |
| [Deployment](docs/deployment.md) | Windows and Linux installation, firewall guidance, state and recovery |
| [Access mode and TLS certificate](docs/certificates.md) | Dashboard password, certificate renewal, staging and import |
| [Host management](docs/management.md) | Management key, commands, certificates from another CA |
| [Read-only API](docs/api.md) | Reader certificates and queries |
| [Protocol](docs/protocol.md) | Wire format of protocol versions 1 and 2, with [test vectors](docs/protocol-vectors.json) |

## Build and test

With the .NET 10 SDK, run the following from the repository root.

```sh
dotnet build src/FastACME.Collector -c Release
dotnet run --project tests/FastACME.Collector.Tests -c Release
```

The tests use temporary state, generated keys and loopback sockets. To publish a self-contained build, see [deployment](docs/deployment.md).

## License

FastACME Collector is licensed under the [Apache License 2.0](LICENSE).
