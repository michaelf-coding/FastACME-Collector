# FastACME Collector

**1.0.0 review build** · `feature/collector-1.0` · [Apache 2.0](LICENSE)

FastACME Collector receives certificate snapshots from [FastACME](https://github.com/michaelf-coding/FastACME) reporters. The collector never connects to managed hosts and never probes their websites. Each reporter initiates the exchange. A host can additionally allow the collector to request renewals and other [management actions](docs/management.md). That option is off by default. Collector and FastACME ship independently. The dashboard reports the client version on each host.

![Certificate dashboard](docs/dashboard.png)

The dashboard shows the website, certificate expiry, time since the collector received the report, certificate type, challenge type and FastACME version. Check **Last updated** before acting on an expiry date. An offline reporter leaves its last snapshot visible.

## Start a collector

Run the published executable under a dedicated account. These examples use Linux shell syntax. In PowerShell use `.\FastACME.Collector.exe` in place of `./FastACME.Collector`. Keep the same account and data directory for all commands.

```sh
./FastACME.Collector init
./FastACME.Collector status
./FastACME.Collector serve
```

`init` saves a randomly allocated UDP port. To choose one, use `init --port 51877` on first setup. `serve` listens for reports on all IPv4 interfaces by default. Restrict inbound UDP to reporter networks or a private tunnel. Use `--listen IP` to bind a specific interface and `--port N` for a temporary override.

The dashboard opens at [https://127.0.0.1:9443/](https://127.0.0.1:9443/). Verify the self-signed certificate against the SHA-256 fingerprint from `status`. Loopback access has no password by default. See [deployment and access controls](docs/deployment.md) for shared hosts, Windows startup and Linux services. See [access mode and TLS certificate](docs/certificates.md) to require a password, renew the certificate or install one from a certificate authority.

## Pair a reporter

1. In another collector terminal, run `./FastACME.Collector key`. Transfer the complete remote key securely to one reporter. The first valid report must arrive within 15 minutes.
2. On the managed host, run `wacs --collector setup` as administrator or root. Enter the collector's reachable IP, UDP port and key at the prompts. Follow the [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/feature/collector-2.5/docs/collector.md) to enable scheduled reporting.
3. Run `./FastACME.Collector status` to check the client ID and receipt time. To remove a pending or paired client and its snapshot, run `./FastACME.Collector revoke CLIENT_ID`.

Every accepted report replaces that client's complete snapshot. An empty report clears its rows. Reports are limited to 4,096 certificates and 1 MiB of JSON. Synchronize both clocks within five minutes. Keep keys out of shell arguments, transcripts and logs.

## Security model

The reporting port accepts authenticated UDP fragments. The first accepted report binds the client ID to its signing key. The collector checks signatures, timestamps and nonces, then saves the snapshot before returning an encrypted, authenticated `ok`. Invalid, incomplete, stale and replayed reports receive no application reply. UDP loss can also cause silence. `serve` logs the reason for each rejected report that came from a paired reporter.

The application protocol uses P-256, HKDF-SHA256 and AES-GCM. It has **not been independently audited**. Protect the pairing key as a secret. Whoever uses it first can claim that client ID. An authorized reporter can misstate its own inventory. Network observers can see endpoints, timing, client IDs and packet sizes. Use a VPN and firewall rules to limit exposure and denial-of-service risk.

Hosts can opt in to [management commands](docs/management.md) for renewal, challenge profiles and certificates from another CA. Commands are signed with a passphrase-protected key that the listener cannot use, and they travel only in replies to requests a host sends. The [protocol document](docs/protocol.md) defines both protocol versions and includes test vectors.

The optional [read-only REST API](docs/api.md) runs separately and requires a trusted reader certificate. Neither HTTPS listener accepts reports. Reachable TCP ports can be detected even when TLS authentication fails.

## Build and test

With the .NET 10 SDK, run the following from the repository root.

```sh
dotnet build src/FastACME.Collector -c Release
dotnet run --project tests/FastACME.Collector.Tests -c Release
```

The tests use temporary state, generated keys and loopback sockets.
