<div align="center">

# FastACME Collector

**See which TLS certificates expire next and when each host last reported.**

[Download Collector](https://github.com/michaelf-coding/FastACME-Collector/releases) · [Verify a release](docs/deployment.md#verify-a-release) · [Quick start](#quick-start) · [Upgrade](#upgrade-an-existing-collector) · [Read-only API](docs/api.md) · [FastACME client](https://github.com/michaelf-coding/FastACME)

</div>

FastACME Collector is a self-hosted HTTPS dashboard for [FastACME](https://github.com/michaelf-coding/FastACME) on Windows and Linux. Each paired host sends a signed, encrypted certificate inventory over UDP. Collector never opens a connection to a host or probes its websites.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dashboard-dark.png">
  <img alt="Eleven certificates in expiry order with client labels and IDs. One has expired and two expire within a month. The dashboard flags the Portal report as over two days old and shows that two hosts can be updated to FastACME 2.9.0." src="docs/dashboard.png">
</picture>

**Reporting only** is the default after pairing. You can track expiry dates on the dashboard or query the [read-only API](docs/api.md) with a trusted client certificate. Scheduled renewals stay on each host.

**Remote actions** are optional. Each host administrator decides whether to accept signed requests to run an existing renewal or to [update FastACME](#updates). [Enable them per host](#request-a-renewal) when you need to start a renewal or an update from the collector.

**Dashboard actions** are optional and off by default. [Turn them on](#dashboard-actions) to pair, label and revoke hosts and to request renewals and updates from the browser.

**[Email alerts](#email-alerts)** are optional too. They report certificates that expire soon, failed renewals and hosts that stop reporting.

## Quick start

If you already run Collector, [back up and migrate your data](#upgrade-an-existing-collector) before starting the new version.

These examples target the release candidate [Collector 1.6.0-rc.1](docs/release-notes/1.6.0-rc.1.md), which is meant for testing. For production, use [Collector 1.5.0](https://github.com/michaelf-coding/FastACME-Collector/tree/v1.5.0#quick-start) and the guide in its release tag. Both are on the [releases page](https://github.com/michaelf-coding/FastACME-Collector/releases).

### Install with a package

Each release includes a Windows installer and a Debian package. Download one of them and `SHA256SUMS.txt` from the same release and [verify both files](docs/deployment.md#verify-a-release) first.

- **Windows.** Run `FastACME-Collector.v1.6.0-rc.1.win-x64-setup.exe`. Setup creates the collector keys, registers the **FastACME Collector** service and starts it. When offered, **Create the administrator account in the browser** is selected by default. Clear it before choosing **Finish** to keep your current access mode and dashboard actions setting. Use the tray icon to open the dashboard, create a pairing key or show the status with the certificate fingerprint. See the [Windows installer](docs/deployment.md#windows-installer) guide.
- **Debian and Ubuntu.** Run `sudo apt install ./fastacme-collector_1.6.0-rc.1_amd64.deb`. The package creates the service account and the collector keys, then enables and starts `fastacme-collector.service`. Run commands with `sudo fastacme-collector`, for example `sudo fastacme-collector setup` to create the administrator account, `sudo fastacme-collector status` and `sudo fastacme-collector key`. See the [Debian package](docs/deployment.md#debian-package) guide.

The service starts with the system. Continue with [pairing a reporter](#pair-a-reporter). In the commands of this guide, replace `./FastACME.Collector` with `sudo fastacme-collector` for the package, or with `FastACME.Collector.exe` in the command prompt from the Windows tray icon.

### Install from an archive

Download the Windows x64 ZIP or Linux x64 tarball and `SHA256SUMS.txt` from the same release. [Verify both files against the release tag](docs/deployment.md#verify-a-release) and check the archive's SHA-256 digest before extracting it into a new directory.

Both archives include .NET and ASP.NET Core 10.0.16. On minimal Linux installations, [check the native libraries](docs/deployment.md#linux-prerequisites) before starting Collector. The Linux archive includes [systemd units](docs/deployment.md#debian-and-ubuntu) for the collector and optional read API in `deploy/` beside the executable.

Use a dedicated, unprivileged account. Collector keeps its data under `FastACME-Collector` in the account's local application data directory. To use a different location, pass the same `--data PATH` to every command that uses the collector's data, or set the `FASTACME_COLLECTOR_DATA` environment variable.

### Start a new collector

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

Use [FastACME 2.9.0](https://github.com/michaelf-coding/FastACME/releases) for renewal results in reports and for updates from the collector. FastACME 2.8.0 added timed transfer IDs, refusal reasons and automatic reporting key updates. Reporting and optional renewal requests are available from 2.6.0. Keep both clocks within five minutes of each other. For `wacs` commands, use `.\wacs.exe` in elevated PowerShell or `sudo ./wacs` on Linux from the client directory.

1. **On the collector**, open a second terminal and run `./FastACME.Collector key`. Transfer the complete key privately to one host. Its first valid report must arrive within 15 minutes.
2. **On the host**, run `wacs --collector setup`. Enter the collector's reachable IP address, UDP reporting port and key. **Setup sends a report immediately.** Choose the reporter service for daily updates or run `wacs --collector run` in the foreground.
3. **Check the pairing.** Match the client ID in `wacs --collector status` with the paired entry in `./FastACME.Collector status`. Confirm the receipt time and certificate count.

The [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md) covers an isolated first test, service requirements and report contents. To remove a client, its snapshot and its command queue, run `./FastACME.Collector revoke CLIENT_ID`.

To name a host on the dashboard, create its key with `key --label "Web server"` or run `label CLIENT_ID "Web server"` later. `label CLIENT_ID --clear` removes the name.

## Upgrade an existing collector

**If you update both products, upgrade Collector first.** FastACME 2.6.0 or later can keep reporting. Host updates require FastACME 2.9.0 or later and permission on the host. Keep existing pairings.

**From 1.4.0 or 1.5.0 with the Windows installer or Debian package**, [back up the data directory](docs/deployment.md#updates), then [install the update](docs/deployment.md#install-an-update) in Settings, from the tray or with `update`. The dashboard will be briefly unavailable. Sign in again and check the host list after the restart. Release candidates are not offered this way. [Install their package](docs/deployment.md#release-candidates) instead.

For older installations and archives, follow the [backup and migration steps](docs/deployment.md#upgrade-to-the-separated-folder-layout). Use the [Windows installer](docs/deployment.md#upgrade-or-remove-the-windows-installation) or [Debian package](docs/deployment.md#upgrade-or-remove-the-package) for a packaged installation. Archive users can keep their current layout or switch to the [Windows service](docs/deployment.md#move-a-manual-installation-to-the-service) or [Debian package](docs/deployment.md#move-a-manual-installation-to-the-package).

Verify client IDs and the dashboard certificate fingerprint. If you [update paired hosts](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md#upgrade-a-paired-host), skip `setup` and confirm the next report under the same ID.

**In password mode**, when you upgrade from 1.3.0 or earlier, the dashboard password becomes the setup password of the user `collector`. See [coming from Collector 1.3.0](docs/sign-in.md#coming-from-collector-130).

**Plan for rollback.** After an in-app upgrade from 1.4.0, [restore the previous package](docs/deployment.md#show-the-result-or-restore-the-previous-version) with `update --rollback`. For a full restore or older versions, use the matching pre-upgrade backup, binaries and settings. Collector 1.3.0 does not know dashboard users, and Collector 1.2.0 rejects client records rewritten by later versions. If you keep Collector after it has accepted a timed report or poll, returning that host to FastACME 2.7.1 or earlier requires [a fresh pairing](docs/deployment.md#roll-back-a-reporting-host).

## Read the dashboard

Rows appear in expiry order. Red marks expired certificates, amber marks certificates that expire soon and green marks the rest. A certificate expires soon when a month is left, or a quarter of its lifetime if the host reports [renewal results](docs/protocol.md#last-renewal) and that is less. The page refreshes every 60 seconds and switches to cards on narrow screens.

**Client** identifies the host by its paired ID and optional label, so you can distinguish hosts reporting the same website. The API returns these values as `clientId` and `clientLabel`.

**Last updated** measures the time since the host's latest accepted report, in minutes, hours, or days and hours. Hosts report daily. A row older than 48 hours is marked amber and a notice above the table counts the hosts that have gone quiet. Change the threshold with `serve --stale-after HOURS`. An offline host leaves its previous snapshot visible. Check the live service separately to confirm which certificate it serves.

[Dashboard actions](#dashboard-actions) control which host operations administrators can perform in the browser.

Each new report replaces that host's entire snapshot, so an empty report clears its rows. A snapshot can contain up to 4,096 rows and 1 MiB of JSON. If any field fails the [text and website checks](docs/protocol.md#text-fields), Collector rejects the whole report.

<img alt="Two mobile dashboard cards. Portal last reported 2 days and 4 hours ago and its row is marked stale. Office reported 27 minutes ago." src="docs/dashboard-mobile.png" width="320">

## Request a renewal

A host accepts renewal requests after its administrator allows them. Queue a request from the Collector command line as described here, or from the browser with [dashboard actions](#dashboard-actions). Skip these steps for reporting only.

1. **Get the management public key.** Run `./FastACME.Collector manage-key` on the collector. Choose a passphrase of at least 12 characters for a new key, or enter the existing passphrase to display the public key and fingerprint. If `status` shows only a public key, retrieve the fingerprint on the [signing machine](#sign-on-a-separate-machine).
2. **On the paired host**, run `wacs --collector manage` with administrative privileges. Paste the `fam1.` public key, compare the fingerprint with the collector's output over a trusted channel and allow renewals. Run `wacs --collector once` to report that choice immediately.
3. **On the collector**, run `./FastACME.Collector show CLIENT_ID` with the paired ID from `status`. Confirm the host advertises `renew` and choose a reported `RENEWAL_ID`.

### Sign on the collector

If the private key is on the collector, enter its passphrase when prompted to queue the request. If the key is offline, skip to [signing on a separate machine](#sign-on-a-separate-machine).

```sh
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID
./FastACME.Collector command list
```

### Sign on a separate machine

Follow the [offline signing guide](docs/management.md#sign-commands-on-another-machine) to copy `management/management.key` and the Collector binary to the signing machine. Run `./FastACME.Collector sign-command --key management.key` there and compare the public key and fingerprint before removing the private key from the collector. Keep `management/management.pub` on the collector. Confirm with `status` that only the public key remains.

1. **On the collector**, export an unsigned request. This queues nothing. Use fresh filenames for the request and signature.

   ```sh
   ./FastACME.Collector command renew CLIENT_ID RENEWAL_ID --export request.json
   ```

2. **Copy `request.json` to the signing machine.** Review the command shown before entering the passphrase. `sign-command` does not accept `--data`.

   ```sh
   ./FastACME.Collector sign-command --key management.key --in request.json --out signature.txt
   ```

3. **Copy `signature.txt` back to the collector.** Import it with the original request. Collector verifies the signature and rechecks the host's latest state before queuing the command. Export and sign again if the request expired or another command used its sequence number.

   ```sh
   ./FastACME.Collector import-signature --in request.json --signature signature.txt
   ```

### Check the result

The host receives the command in the reply to its next managed request. Use `./FastACME.Collector show CLIENT_ID` to check the result. The default lifetime is 48 hours from creation, including time spent signing offline. Use `--ttl HOURS` to choose 1 through 720 hours. Cancelling a command stops further delivery. A host that already received it may still run it.

By default, the host renews only when due. Adding `--force` can repeat installation steps and count toward the certificate authority's rate limits. The host limits attempts per renewal ID. Run `wacs --collector manage --off` on the host to return to reporting only.

See [host management](docs/management.md) for recovery and commands that require other reporter capabilities. FastACME cannot change challenge profiles or install an externally signed certificate through Collector.

## Email alerts

Collector can email you when a certificate is due for renewal or has expired, a renewal fails or succeeds, a host stops reporting, and on other events. Each recipient chooses every alert separately and can receive it immediately or in a daily summary. Alerts are off by default.

```sh
./FastACME.Collector alerts smtp smtp.example.net 587 starttls --from "FastACME Collector <alerts@example.net>" --user alerts@example.net
./FastACME.Collector alerts add ops@example.net
./FastACME.Collector alerts confirm ops@example.net CODE
./FastACME.Collector alerts on
```

Administrators can also manage them in the dashboard under **Settings**, **Email alerts**, and every dashboard user can choose alerts for themselves in **My profile**. See [email alerts](docs/alerts.md) for the list of alerts, recipient choices, delivery and the relay settings.

## Updates

Once a day, Collector checks GitHub for newer releases of Collector and FastACME. The dashboard shows when the collector or one of its hosts runs an older version, and [email alerts](#email-alerts) can include it. The check is on by default and sends no information about your hosts. Run `update-check off` to turn it off. See [update check](docs/deployment.md#update-check).

A collector from the Windows installer or the Debian package installs a new release with one click on the Settings page, or with the `update` command. Every download is verified against the [signed manifest](docs/update-manifest.md) of the release, and the previous version is restored when the new one does not start. See [install an update](docs/deployment.md#install-an-update).

Hosts with FastACME 2.9.0 or later that allow it can be updated from the collector too, one at a time or together. The collector sends a signed request, and each host downloads and verifies the release itself. See [update FastACME on a host](docs/management.md#update-fastacme-on-a-host).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hosts-dark.png">
  <img alt="The Hosts page with an Update hosts button. Two hosts run FastACME 2.8.0 and show that 2.9.0 is available. The Remote actions column shows which hosts allow renewals and updates." src="docs/screenshots/hosts.png">
</picture>

## Dashboard access and TLS

A new installation starts in local mode. Anyone with loopback access can view the dashboard without signing in. On a shared host or behind a reverse proxy, enable password mode. The Windows installer can start setup on its last page. When offered, **Create the administrator account in the browser** is selected by default. Clear it before choosing **Finish** to keep your current access mode and dashboard actions setting. To set up the first administrator later, run the following command.

```sh
./FastACME.Collector setup
```

Collector 1.5.0 and later support `setup`. It enables password mode and [dashboard actions](#dashboard-actions), reuses a pending administrator or creates `collector`, and prints a link for the first sign-in. Once an administrator has completed sign-in, `setup` enables password mode and keeps the current actions setting. To enable sign-in without host controls on a new installation, use `dashboard-key` followed by `dashboard-auth password`. This also works on 1.4.0. See [set up the first administrator](docs/sign-in.md#set-up-the-first-administrator) and [dashboard access mode](docs/certificates.md#dashboard-access-mode).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/sign-in-dark.png">
  <img alt="The sign-in page with fields for the username and password, a Sign in button and a Sign in with a passkey button." src="docs/screenshots/sign-in.png">
</picture>

Administrators can add users, who either administer the dashboard or only view it. Passkeys need a host name that browsers trust. On Linux, an included fail2ban jail blocks addresses that repeatedly fail to sign in. See [sign in to the dashboard](docs/sign-in.md).

The dashboard and optional read API share one TLS identity. You can [renew, stage or import a certificate](docs/certificates.md). Both listeners use HTTP/1.1 and allow up to eight simultaneous connections per client address. The read-only API runs separately, reads the rows published by `serve` and requires a [trusted reader certificate](docs/api.md#authorize-one-reader). Neither HTTPS listener accepts reports.

### Dashboard actions

In password mode, administrators can manage users, email alerts and [Collector updates](docs/deployment.md#install-an-update) even with dashboard actions off. To enable host controls, run this command.

```sh
./FastACME.Collector dashboard-actions on
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/certificates-dark.png">
  <img alt="The certificate table with an Actions column. Each row has a Renew button, and an open row menu offers Renew when due, Force renewal, Host details and Revoke host." src="docs/screenshots/certificates.png">
</picture>

The certificate table gains an Actions column, and the host pages gain the matching buttons. Administrators can create pairing keys, set labels, revoke hosts and cancel requests. Queuing renewals, FastACME updates or rollbacks on hosts also requires the management passphrase each time, and an installed service must be [allowed to read the management key](docs/dashboard-actions.md#let-the-service-read-the-management-key). `dashboard-actions off` disables these host controls. See [dashboard actions](docs/dashboard-actions.md) for each page, the request checks and the log entries.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/settings-dark.png">
  <img alt="The Settings page with cards for reporting, the dashboard, the TLS certificate, remote actions, updates and email alerts." src="docs/screenshots/settings.png">
</picture>

## Security model

The first accepted report binds the client ID to the host's signing key. Protect the single-use pairing key and keep it out of shell arguments and logs. Whoever uses it first can claim the client ID. An authorized reporter can misstate its own inventory.

Collector checks signatures, timestamps and nonces before saving a snapshot and replying. It can send [encrypted refusal reasons](docs/protocol.md#reason-codes). Some requests are dropped without a reply. FastACME 2.8.0 includes the send time in transfer IDs and can adopt a new [reporting key](docs/deployment.md#rotate-the-reporting-key) without pairing again. The [protocol](docs/protocol.md) uses P-256, HPKE with HKDF-SHA256 and AES-GCM, and ECDSA signatures. It has **not been independently audited**. Network observers can see endpoints, timing, client IDs and packet sizes. Limit access to the reporting port with a firewall or VPN.

The command line signs requests with a passphrase-protected management key. The `serve` process relays stored commands. With [dashboard actions](docs/dashboard-actions.md) on, `serve` also signs the renewals and updates that an administrator requests with the passphrase, and an administrator account is enough to pair and revoke hosts. Administrators can also change who receives email alerts. Anyone with the key file and passphrase can request the enabled actions on every host that trusts that key. Certificate private keys and DNS credentials stay on the hosts.

To report a vulnerability, follow the [security policy](SECURITY.md).

## Documentation

Run `./FastACME.Collector --help` for the full command reference or `./FastACME.Collector --version` to check the installed version. If you are reading this file from a release archive, [open the online documentation](https://github.com/michaelf-coding/FastACME-Collector#documentation) for the linked guides.

| Document | Contents |
| --- | --- |
| [Release notes](docs/release-notes/1.6.0-rc.1.md) | Changes in Collector 1.6.0-rc.1 and upgrade instructions |
| [Deployment](docs/deployment.md) | Windows installer, Debian package, manual installation, large reports, logs, update check, folder migration, key rotation, backups and recovery |
| [Sign in to the dashboard](docs/sign-in.md) | Users, passkeys, authenticator apps, recovery, fail2ban and reverse proxies |
| [Access mode and TLS certificate](docs/certificates.md) | Access mode, certificate renewal, staging and import |
| [Dashboard actions](docs/dashboard-actions.md) | Pairing, labels, revocation and renewal requests from the browser |
| [Email alerts](docs/alerts.md) | Mail relay, recipients and the alerts they receive |
| [Host management](docs/management.md) | Management key, offline signing, commands and certificates from another CA |
| [Read-only API](docs/api.md) | Reader certificates and queries |
| [Update manifest](docs/update-manifest.md) | Signed release manifest, release keys and the steps to publish a release |
| [Protocol](docs/protocol.md) | Wire format of protocol versions 1 and 2, with [test vectors](docs/protocol-vectors.json) |

## Build and test

With the .NET 10 SDK (10.0.405 or later), run the following from the repository root.

```sh
dotnet build src/FastACME.Collector -c Release
dotnet run --project tests/FastACME.Collector.Tests -c Release
```

The tests use temporary state, generated keys and loopback sockets. Each section reports its result and the run continues after a failed check. Add `-- --filter TEXT` to run the sections whose name contains `TEXT`, or `-- --fuzz N` to change the number of fuzzing iterations from 2,000. The [global.json](global.json) file selects a .NET 10 SDK. To publish a self-contained build, see [deployment](docs/deployment.md).

Each project has a `packages.lock.json` with the version and hash of every NuGet package. The test and release workflows fail when a restore differs from it. After a package change, run `dotnet restore tests/FastACME.Collector.Tests` and commit the updated lock files.

The scripts in [packaging](packaging) build the [Debian package](packaging/debian/build.sh) from a published `linux-x64` directory and the [Windows installer](packaging/windows/build.ps1) from a published `win-x64` directory. The installer requires [Inno Setup 6](https://jrsoftware.org/isinfo.php) on Windows. The test script beside each build script installs, upgrades and removes the result on a disposable machine. [test_update.py](packaging/test_update.py) checks how an installed collector updates itself, and [test_host_update.py](packaging/test_host_update.py) checks how it updates FastACME on a host.

The [release workflow](.github/workflows/release.yml) builds from a `v<version>` tag that matches the version in [Directory.Build.props](src/Directory.Build.props). It installs and removes both packages before the publishing job, which uses the `release` environment and waits for any required approvals. It leaves a stable release as a draft until its [update manifest](docs/update-manifest.md#publish-a-release) is signed.

## License

FastACME Collector is licensed under the [Apache License 2.0](LICENSE).
