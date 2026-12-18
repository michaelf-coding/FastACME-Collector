<div align="center">

# FastACME Collector

**See which TLS certificates expire next and when each host last reported.**

[Download Collector](https://github.com/michaelf-coding/FastACME-Collector/releases/latest) · [Verify a release](docs/deployment.md#verify-a-release) · [Quick start](#quick-start) · [Read-only API](docs/api.md) · [FastACME client](https://github.com/michaelf-coding/FastACME)

</div>

FastACME Collector is a self-hosted HTTPS dashboard for [FastACME](https://github.com/michaelf-coding/FastACME) on Windows and Linux. Each paired host sends a signed, encrypted certificate inventory over UDP. Collector never opens a connection to a host or probes its websites.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img alt="Certificate dashboard listing eleven certificates from six hosts, sorted by expiry. One certificate has expired, two expire within a month and the rest are valid." src="docs/dashboard.png">
</picture>

**Reporting only** is the default after pairing. You can track expiry dates on the dashboard or query the [read-only API](docs/api.md) with a trusted client certificate. Scheduled renewals stay on each host.

**Remote renewal** is optional. Each host administrator decides whether to accept signed requests for existing renewals. [Enable it per host](#request-a-renewal) when you need to trigger a renewal from the collector.

## Quick start

[Download the self-contained Windows x64 ZIP or Linux x64 tarball](https://github.com/michaelf-coding/FastACME-Collector/releases/latest) and `SHA256SUMS.txt`. [Verify the release](docs/deployment.md#verify-a-release) before extraction. Collector 1.1.1 attests the checksum file only. For releases with per-file attestations, verify both the archive and the checksum file. In either case, check the source tag and compare the archive's SHA-256 digest with its entry.

Extract the files into a new directory. Use a dedicated, unprivileged account and the same data directory for all collector commands. State defaults to the account's local application data directory. To choose another location, add `--data PATH` to each command.

### Start a collector

Run these commands from the extracted directory. In Windows PowerShell, use `.\FastACME.Collector.exe` in place of `./FastACME.Collector` throughout this guide.

```sh
./FastACME.Collector init
./FastACME.Collector status
./FastACME.Collector serve
```

- `init` saves an available UDP reporting port. To choose a fixed port on first setup, use `init --port 51877`.
- `status` shows the configured port and the dashboard certificate's SHA-256 fingerprint. Keep both handy.
- `serve` starts the dashboard and listens for reports on all IPv4 interfaces. Restrict inbound UDP to your reporter networks or use `serve --listen IP` to bind to a private interface.

Open [https://127.0.0.1:9443/](https://127.0.0.1:9443/) on the collector machine. Verify the self-signed certificate against the fingerprint from `status`. Leave `serve` running. See [deployment](docs/deployment.md) for unattended startup, firewall rules, upgrades and backups.

### Pair a reporter

Use [FastACME 2.6 or later](https://github.com/michaelf-coding/FastACME/releases/latest) on each reporting host. Keep both clocks within five minutes of each other. For `wacs` commands, use `.\wacs.exe` in elevated PowerShell or `sudo ./wacs` on Linux from the client directory.

1. **On the collector**, open a second terminal and run `./FastACME.Collector key`. Transfer the complete key privately to one host. Its first valid report must arrive within 15 minutes.
2. **On the host**, run `wacs --collector setup`. Enter the collector's reachable IP address, UDP reporting port and key. **Setup sends a report immediately.** Choose the reporter service for daily updates or run `wacs --collector run` in the foreground.
3. **Check the pairing.** Match the client ID in `wacs --collector status` with the paired entry in `./FastACME.Collector status`. Confirm the receipt time and certificate count.

The [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md) covers an isolated first test, service requirements and report contents. To remove a client, its snapshot and its command queue, run `./FastACME.Collector revoke CLIENT_ID`.

## Read the dashboard

Rows appear in expiry order. Red marks expired certificates, amber marks certificates expiring within a month and green marks the rest. The page refreshes every 60 seconds and switches to cards on narrow screens.

**Last updated** measures the time since the host's latest accepted report. An offline host leaves its previous snapshot visible. Check the live service separately to confirm which certificate it serves.

Each new report replaces that host's entire snapshot, so an empty report clears its rows. A snapshot can contain up to 4,096 rows and 1 MiB of JSON.

<img alt="Dashboard on a phone-sized screen, showing each certificate as a card" src="docs/dashboard-mobile.png" width="320">

## Request a renewal

FastACME 2.6 supports one management action, `renew`. Skip these steps for reporting only.

1. **On the collector**, run `./FastACME.Collector manage-key` to create the signing key or display its public key. Follow the [management guide](docs/management.md#create-the-management-key) to restart any running systemd units after creating it.
2. **On the paired host**, run `wacs --collector manage` with administrative privileges. Paste the public key, compare the fingerprint with the collector's output over a trusted channel and allow renewals. Run `wacs --collector once` to report that choice immediately.
3. **On the collector**, replace `CLIENT_ID` with the paired ID from `status`. Use `show` to confirm the host advertises `renew` and choose a reported `RENEWAL_ID`.

```sh
./FastACME.Collector show CLIENT_ID
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID
./FastACME.Collector command list
```

The signing command prompts for the management passphrase. The signed request travels in the reply to the host's next managed request and expires after 48 hours by default. Use `show CLIENT_ID` again to check the result.

By default, the host renews only when due. Adding `--force` can repeat installation steps and count toward the certificate authority's rate limits. FastACME limits forced attempts to one per renewal ID in 24 hours. Run `wacs --collector manage --off` on the host to return to reporting only.

See [host management](docs/management.md) for cancellation, recovery and commands that require other reporter capabilities. FastACME 2.6 cannot change challenge profiles or install an externally signed certificate through Collector.

## Dashboard access and TLS

By default, anyone with loopback access can view the dashboard without a password. On shared hosts or behind a reverse proxy, enable password mode. The username is `collector`. Save the password printed by `dashboard-key` when you create or rotate it.

```sh
./FastACME.Collector dashboard-key
./FastACME.Collector dashboard-auth password
```

The dashboard and optional read API share one TLS identity. You can [renew, stage or import a certificate](docs/certificates.md). The API runs separately and requires a trusted reader certificate. Neither HTTPS listener accepts reports or queues commands.

## Security model

The first accepted report binds the client ID to the host's signing key. Protect the single-use pairing key and keep it out of shell arguments and logs. Whoever uses it first can claim the client ID. An authorized reporter can misstate its own inventory.

Collector checks signatures, timestamps and nonces before saving a snapshot and replying. The [protocol](docs/protocol.md) uses P-256, HPKE with HKDF-SHA256 and AES-GCM, and ECDSA signatures. It has **not been independently audited**. Network observers can see endpoints, timing, client IDs and packet sizes. Limit access to the reporting port with a firewall or VPN.

The command line signs requests with a passphrase-protected management key. The `serve` process relays stored commands. Anyone with the key file and passphrase can request the enabled actions on every host that trusts that key. Certificate private keys and DNS credentials stay on the hosts.

To report a vulnerability, follow the [security policy](SECURITY.md).

## Documentation

Run `./FastACME.Collector --help` for the full command reference or `./FastACME.Collector --version` to check the installed version. If you are reading this file from a release archive, [open the online documentation](https://github.com/michaelf-coding/FastACME-Collector#documentation) for the linked guides.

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

The [release workflow](.github/workflows/release.yml) builds from a `v<version>` tag that matches the project version. The publishing job uses the `release` environment and waits for any required approvals.

## License

FastACME Collector is licensed under the [Apache License 2.0](LICENSE).
