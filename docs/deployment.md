# Deploy FastACME Collector

For a fresh installation, [verify the release](#verify-a-release) and follow the [Windows](#windows) or [Debian and Ubuntu](#debian-and-ubuntu) instructions. For an existing installation, read the [upgrade steps](#upgrade-to-the-separated-folder-layout) before running 1.2.0. Even `status` can move existing files.

## Verify a release

These examples target Collector 1.2.0. If it is not listed on the [releases page](https://github.com/michaelf-coding/FastACME-Collector/releases) yet, use the guide for your installed version. See [earlier releases](#earlier-releases) for the 1.1.1 verification steps.

Download `SHA256SUMS.txt` and one self-contained archive from the same release into an empty directory. Run the following checks there with [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify). Both attestation checks require the source tag `refs/tags/v1.2.0`. **Stop if either attestation or the checksum check fails.**

### Linux x64

```sh
gh attestation verify FastACME-Collector.v1.2.0.linux-x64.tar.gz -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.2.0 &&
  gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.2.0 &&
  sha256sum --check --strict --ignore-missing SHA256SUMS.txt
```

Confirm the Linux tarball reports `OK`. The checksum command skips the Windows ZIP. Extract into a new directory.

```sh
mkdir collector-1.2.0 &&
  tar -xzf FastACME-Collector.v1.2.0.linux-x64.tar.gz -C collector-1.2.0
```

### Windows x64

Run this block in PowerShell to check both attestations and match the full digest and filename against the checksum file.

```powershell
$archive = 'FastACME-Collector.v1.2.0.win-x64.zip'
foreach ($file in @($archive, 'SHA256SUMS.txt')) {
    gh attestation verify $file -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.2.0
    if (-not $? -or $LASTEXITCODE -ne 0) { throw "Attestation failed for $file" }
}
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$checksums = Get-Content -LiteralPath 'SHA256SUMS.txt' -ErrorAction Stop
if ($checksums -cnotcontains "$hash  $archive") { throw "Checksum failed for $archive" }
Write-Output "$archive OK"
```

After the ZIP reports `OK`, extract it into a new directory.

```powershell
Expand-Archive -LiteralPath $archive -DestinationPath .\collector-1.2.0
```

### Earlier releases

[Collector 1.1.1](https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.1.1) attests only `SHA256SUMS.txt`. For that release, verify the checksum file with `gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.1.1`. Then check the archive's SHA-256 digest against the exact filename in that list. Use the matching release's instructions for older versions.

## Linux prerequisites

The self-contained archive includes .NET 10. It still uses system libraries such as ICU and OpenSSL. Check the dependency list for your [Debian](https://learn.microsoft.com/en-us/dotnet/core/install/linux-debian#dependencies) or [Ubuntu](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install) release, especially on a minimal server image.

For a new installation, run `./FastACME.Collector --version` in the extracted directory before configuring a service. If startup reports that it cannot find ICU, install the ICU runtime package for that distribution and retry. Debian 12 uses `libicu72` and Debian 13 uses `libicu76`. For upgrades, follow the [backup and migration steps](#upgrade-to-the-separated-folder-layout) first.

## Build from source

Skip this step for release archives. With the .NET 10 SDK (10.0.405 or later), publish from the repository root into a fresh directory. The Linux x64 build includes both systemd units. For Windows x64, replace `linux-x64` with `win-x64`.

```sh
dotnet publish src/FastACME.Collector -c Release -r linux-x64 --self-contained true -o collector-1.2.0
```

## Windows

Use a dedicated, unprivileged collector account for both `serve` and the optional `api` process. Windows tasks do not use the Linux units' directory restrictions.

For a fresh installation, copy the **contents** of `collector-1.2.0` to `C:\Program Files\FastACME-Collector`. Create `C:\ProgramData\FastACME-Collector` with write access restricted to the collector account and administrators. Run these PowerShell commands as the collector account.

```powershell
$collector = 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe'
$data = 'C:\ProgramData\FastACME-Collector'
& $collector init --data $data
& $collector status --data $data
& $collector serve --data $data
```

For unattended startup, stop the foreground process and create a Windows Task Scheduler task that runs at startup under the same account, even when logged out. Select the executable above and set its arguments to `serve --data C:\ProgramData\FastACME-Collector`. Disable the task's time limit, allow restart on failure and prevent parallel instances. The collector is a console program. Use a service wrapper if your deployment requires a Windows service.

Windows TLS requires the private key of the dashboard certificate in the account's key store. The collector stores it once per certificate, under the name `FastACME-Collector-` followed by the certificate's SHA-256 fingerprint, and reuses it after a restart or crash. When `renew-cert` or `import-cert` replaces a certificate, its key stays for at least a day so that running processes can switch, and a later certificate change deletes it. The entries are recreated from the data directory, so a backup of the data directory is sufficient.

## Debian and Ubuntu

The Linux tarball contains `FastACME.Collector` and a `deploy/` directory with the [collector unit](../deploy/fastacme-collector.service) and the [optional API unit](../deploy/fastacme-collector-api.service). Run the commands from the directory **containing** the extracted `collector-1.2.0/` folder. For a fresh installation, create a dedicated account and install the collector first.

```sh
sudo useradd --system --user-group --home-dir /var/lib/fastacme-collector --no-create-home --shell /usr/sbin/nologin fastacme-collector
sudo install -d -m 0755 /opt/fastacme-collector
sudo cp -R collector-1.2.0/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -d -m 0700 -o fastacme-collector -g fastacme-collector /var/lib/fastacme-collector
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector init --data /var/lib/fastacme-collector
sudo install -m 0644 collector-1.2.0/deploy/fastacme-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fastacme-collector.service
sudo systemctl status fastacme-collector.service
```

The supplied unit keeps the dashboard on loopback. Use an unprivileged UDP reporting port. To inspect the service log, run `journalctl -u fastacme-collector.service`. For administration, replace `status` below with `key` or `revoke CLIENT_ID` as needed.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector status --data /var/lib/fastacme-collector
```

### Large reports

The listener requests a 4 MiB UDP receive buffer so that the fragments of a large report survive a short delay. Linux limits the buffer to `net.core.rmem_max`, which is 208 KiB on many systems, and the collector logs the limit at startup. Hosts with a few dozen certificates send one or two datagrams and are not affected. For hosts that report hundreds of certificates, install the supplied setting:

```sh
sudo install -m 0644 collector-1.2.0/deploy/90-fastacme-collector.conf /etc/sysctl.d/
sudo sysctl --system
```

A report must arrive completely within 5 seconds. The reporter retries a lost report with a new transfer, but there is no retransmission of single fragments, so a lossy path still affects large reports more than small ones.

### Listen on a VPN address

The units start after `network-online.target`, which covers addresses configured by the system network service. A tunnel interface such as WireGuard can appear later. If `--listen` or `--web-listen` names a tunnel address, order the unit after the tunnel with a drop-in, for example with `sudo systemctl edit fastacme-collector.service`:

```ini
[Unit]
Requires=wg-quick@wg0.service
After=wg-quick@wg0.service
```

Use the same drop-in for the API unit when its `--listen` address is on the tunnel.

### Logs

`serve` writes one line per event to standard error, which systemd stores in the journal: accepted reports, refused requests with their reason, requests dropped because of a transfer time outside the window, command delivery and results, TLS certificate reloads and storage warnings. Each client is limited to 20 lines a minute and the process to 120. Read the log with `journalctl -u fastacme-collector.service`. A refused request from a paired host also receives the reason code, so a reporter that supports it shows the reason on the host. See [reason codes](protocol.md#reason-codes).

If you need the API, [authorize a reader](api.md#authorize-one-reader) before enabling its unit. Run that guide's `deploy/` commands from inside the extracted `collector-1.2.0/` directory.

## Dashboard access

Allow inbound UDP only from intended reporter networks. Keep TCP 9443 and the optional [API](api.md) port behind a firewall. Prefer a local tunnel to the dashboard.

Anyone with loopback access can view the default dashboard. A local reverse proxy may make remote users appear local. On shared hosts or behind a proxy, run `dashboard-key` and then `dashboard-auth password`. Password mode requires HTTP Basic authentication on every dashboard request, including loopback. The username is `collector`. The generated password is printed once. Rerunning `dashboard-key` rotates it immediately. `serve --remote-dashboard` forces password mode for one process without changing the stored mode. See [dashboard access mode](certificates.md#dashboard-access-mode).

Both HTTPS listeners accept HTTP/1.1 only and at most 8 concurrent connections from one client address. Idle connections close after 30 seconds, and request headers must arrive within 10 seconds and stay under 8 KiB. The dashboard sends `Strict-Transport-Security`.

For direct access over a VPN, also set `--web-listen` to the private interface IP. A non-loopback address requires password mode. Wildcard web binds are rejected. `--web-port` changes the TCP port. The initial certificate covers `localhost`, `127.0.0.1` and `::1`. Add other names with `renew-cert --name`, or install a certificate from a certificate authority. Both are described in [TLS certificate](certificates.md#self-signed-certificate).

## Upgrade to the separated folder layout

Collector 1.2.0 moves files from the old `state` folder into four folders under the same data directory.

| Folder | Contents |
| --- | --- |
| `state` | Reporting identity, TLS identity, settings and command queues |
| `clients` | Client records, including signing public keys, derived secrets, replay state and the latest reports |
| `management` | Management public key and, for local signing, the encrypted private key |
| `rows` | Certificate rows that `serve` publishes for the read API |

**Before running the new binary**, stop the optional API and the collector. Prevent scheduled tasks or service wrappers from restarting them. Make and verify an encrypted backup of the **whole data directory**. Keep the previous binaries, service definitions and local overrides with that backup. Use the same account and data directory throughout the upgrade. Skip `init` on existing installations.

### Upgrade on Windows

1. Stop the API task if installed, then the collector task. Complete the backup above.
2. Install all files from the verified ZIP in place of the old binaries. Retain your existing task settings.
3. Run `status` as the collector account. For the paths used in the [Windows installation](#windows), run the following command.

```powershell
& 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe' status --data 'C:\ProgramData\FastACME-Collector'
```

Check the paired clients and dashboard certificate fingerprint, then restart the collector. Start the API task only if you used it previously. Restore the previous startup settings.

### Upgrade on Debian and Ubuntu

These commands use the [installation paths above](#debian-and-ubuntu). If the optional API is running, stop it first with `sudo systemctl stop fastacme-collector-api.service`.

```sh
sudo systemctl stop fastacme-collector.service
```

Complete the backup above. Inspect `systemctl cat fastacme-collector.service` and, if installed, `systemctl cat fastacme-collector-api.service`. Save the existing unit files and drop-ins before replacing them. Compare them with the new files in `collector-1.2.0/deploy/`. Preserve local changes such as custom paths, listener addresses and VPN settings as drop-ins.

Install the verified release files and collector unit. If your installation uses custom paths, adjust the examples and corresponding unit settings.

```sh
sudo cp -R collector-1.2.0/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -m 0644 collector-1.2.0/deploy/fastacme-collector.service /etc/systemd/system/
```

**Only if the API is installed**, update its unit too.

```sh
sudo install -m 0644 collector-1.2.0/deploy/fastacme-collector-api.service /etc/systemd/system/
```

Reapply the saved local changes. For a [VPN API listener](api.md), check both `--listen` and `IPAddressAllow=`. Reload the units and run `status` as the collector account to migrate the data.

```sh
sudo systemctl daemon-reload
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector status --data /var/lib/fastacme-collector
```

Check the paired clients and dashboard certificate fingerprint before starting the collector.

```sh
sudo systemctl start fastacme-collector.service
sudo systemctl status fastacme-collector.service
```

Once the collector is running, restart the API with `sudo systemctl start fastacme-collector-api.service` only if it was running before the upgrade. [Query the API](api.md#query-snapshots) to confirm that the expected clients appear.

### Check the migration

`status` moves the client and management files. `serve` can move client records and rebuilds the API rows at startup, but leaves any old management key in `state`. If the log reports a key there, stop the processes, run `status` against the existing data directory and restart the collector before the optional API. The supplied systemd units hide `management` from both processes and `clients` from the API when the folders exist at startup.

For [host management](management.md), `status` reports whether the key is local or signing takes place offline. Use `manage-key` and the passphrase to display the public key and fingerprint for local signing.

## Rotate the reporting key

Each pairing key contains the collector's reporting public key, and hosts keep it. To replace that key, for example on a schedule or when a backup of `state/identity.json` may have been exposed, start a rotation. Both keys are accepted until you retire the previous one.

```sh
./FastACME.Collector rotate-reporting-key
./FastACME.Collector status
```

New pairing keys use the new key. A host whose reporter supports rotation receives the new key in the answer to its next report and switches to it. `status` marks every client that has not used the new key yet with `previous reporting key`. Pair those hosts again with a new `key` and `revoke` their old client IDs, or wait until their reporters have switched. Then retire the previous key:

```sh
./FastACME.Collector rotate-reporting-key --retire
```

`--retire` refuses while a client still depends on the previous key. Add `--force` to retire it anyway. Those clients can no longer report until they are paired again. A running `serve` process picks up both changes within a second.

Rotation keeps each client's shared secret. If the whole data directory may have been exposed, revoke and pair every client again instead.

## State and recovery

To roll back, stop both processes and restore the previous binaries, unit or task settings and matching pre-upgrade data together. Older releases expect a different folder layout. Collector 1.0 can also reject records written by 1.1, even on reporting-only installations. Client records written after 1.2.0 can hold a label, the reporting key a client uses and its transfer time requirement, which 1.2.0 rejects. Reconcile any changes since the backup before reopening access.

Without `--data`, the data directory is `FastACME-Collector` in the account's local application data directory. With `--data PATH`, it is `PATH`. The `state`, `clients`, `management` and `rows` folders inside it are described in [the folder layout](#upgrade-to-the-separated-folder-layout). Keep them on a local disk. Preserve the private Windows ACL or Linux mode `0700`. Each folder must be owned by root or the collector account on Linux, and by the collector account, SYSTEM, Administrators or TrustedInstaller on Windows. The collector refuses to run with a folder that fails these checks and names the folder in the error.

Stop both processes before making a consistent, encrypted backup of the whole data directory. Restore it with the original account permissions. A restored backup can bring back revoked clients and older replay state. Review `status` and repeat any affected revocations before reopening access. Review `command list` as well and cancel restored commands that should not run. Loss of the reporting identity requires fresh pairings. Verify the TLS fingerprint again after recovery. If the restored TLS certificate has expired, run `renew-cert`.
