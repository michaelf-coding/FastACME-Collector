# Deploy FastACME Collector

## Verify a release

Download the archive for your platform and `SHA256SUMS.txt` from the same [GitHub release](https://github.com/michaelf-coding/FastACME-Collector/releases). Run the following commands in a new directory containing just those two files. Use the tag you selected on the release page.

**Collector 1.1.1** has a build provenance attestation for the checksum file. On Linux, verify that list and use it to check the archive.

```sh
gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.1.1 &&
  sha256sum --check --strict --ignore-missing SHA256SUMS.txt
```

Confirm the expected archive reports `OK`. On Windows, run the same `gh attestation verify` command for the checksum file, then use `Get-FileHash -Algorithm SHA256 .\FastACME-Collector.v1.1.1.win-x64.zip` in PowerShell. Compare the full digest with the line for that exact filename.

**For releases with per-file attestations**, also run `gh attestation verify` on the archive itself. Use the same repository and source tag for both checks. Stop if any check fails. Extract into a new directory and keep state outside it.

Use a dedicated, unprivileged account. Install the binaries in an administrator-controlled directory and keep writable state elsewhere. If building locally, publish for the target machine. Replace `linux-x64` with `win-x64` for 64-bit Windows.

```sh
dotnet publish src/FastACME.Collector -c Release -r linux-x64 --self-contained true -o out
```

## Windows

Use the collector account for both `serve` and the optional `api` process. The Linux unit files provide additional directory isolation that does not apply to Windows tasks.

Install the complete output in `C:\Program Files\FastACME-Collector`. Create `C:\ProgramData\FastACME-Collector` with write access restricted to the service account and administrators. Run these PowerShell commands as the account that will run the collector.

```powershell
$collector = 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe'
$data = 'C:\ProgramData\FastACME-Collector'
& $collector init --data $data
& $collector status --data $data
& $collector serve --data $data
```

For unattended startup, stop the foreground process and create a Windows Task Scheduler task that runs at startup under the same account, even when logged out. Select the executable above and set its arguments to `serve --data C:\ProgramData\FastACME-Collector`. Disable the task's time limit, allow restart on failure and prevent parallel instances. The collector is a console program. Use a service wrapper if your deployment requires a Windows service.

## Debian and Ubuntu

The [collector unit](../deploy/fastacme-collector.service) runs under a static account and keeps the dashboard on loopback. For a fresh install, run these commands from the repository root after publishing to `out`.

```sh
sudo useradd --system --user-group --home-dir /var/lib/fastacme-collector --no-create-home --shell /usr/sbin/nologin fastacme-collector
sudo install -d -m 0755 /opt/fastacme-collector
sudo cp -R out/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -d -m 0700 -o fastacme-collector -g fastacme-collector /var/lib/fastacme-collector
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector init --data /var/lib/fastacme-collector
sudo install -m 0644 deploy/fastacme-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fastacme-collector.service
sudo systemctl status fastacme-collector.service
```

Use an unprivileged UDP port. The unit drops Linux capabilities. `serve` writes accepted and rejected requests to standard error, which the journal keeps. Read them with `journalctl -u fastacme-collector.service`. For administration, replace `status` below with `key` or `revoke CLIENT_ID` as needed.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector status --data /var/lib/fastacme-collector
```

## Dashboard access

Allow inbound UDP only from intended reporter networks. Keep TCP 9443 and the optional [API](api.md) port behind a firewall. Prefer a local tunnel to the dashboard.

Anyone with loopback access can view the default dashboard. A local reverse proxy may make remote users appear local. On shared hosts or behind a proxy, run `dashboard-key` and then `dashboard-auth password`. Password mode requires HTTP Basic authentication on every dashboard request, including loopback. The username is `collector`. The generated password is printed once. Rerunning `dashboard-key` rotates it immediately. `serve --remote-dashboard` forces password mode for one process without changing the stored mode. See [dashboard access mode](certificates.md#dashboard-access-mode).

Both HTTPS listeners accept HTTP/1.1 only and at most 8 concurrent connections from one client address. Idle connections close after 30 seconds, and request headers must arrive within 10 seconds and stay under 8 KiB. The dashboard sends `Strict-Transport-Security`.

For direct access over a VPN, also set `--web-listen` to the private interface IP. A non-loopback address requires password mode. Wildcard web binds are rejected. `--web-port` changes the TCP port. The initial certificate covers `localhost`, `127.0.0.1` and `::1`. Add other names with `renew-cert --name`, or install a certificate from a certificate authority. Both are described in [TLS certificate](certificates.md#self-signed-certificate).

## Upgrade to the separated folder layout

From this version the collector keeps four private folders under the data directory. `state` holds the reporting identity, the TLS identity, settings and command queues. `clients` holds each client's derived secret, signing public key, replay state and latest snapshot. `management` holds the passphrase-encrypted management key. `rows` holds the certificate rows that the read API serves, without key material. The units give the `api` process no access to `clients` or `management` and the `serve` process no access to `management`.

On Windows, stop the collector and any API task. Back up the complete data directory, install the new binaries, and run the `status` command above as the collector account before restarting the tasks. Keep the backup with the old binaries for rollback.

On Debian and Ubuntu, stop the installed services and back up the complete data directory before replacing any files. Skip the API commands if you do not use that service. Use the same data directory for every command.

```sh
sudo systemctl stop fastacme-collector-api.service  # only if the API is used
sudo systemctl stop fastacme-collector.service
```

After verifying the backup, save any local unit changes before replacing the files. Reapply necessary settings as systemd drop-ins and check the [read API instructions](api.md) if you use a VPN listener. Install the binaries and unit files, then run `status` as the collector account to migrate the data before starting the services.

```sh
sudo cp -R out/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -m 0644 deploy/fastacme-collector.service /etc/systemd/system/
sudo install -m 0644 deploy/fastacme-collector-api.service /etc/systemd/system/  # only if the API is used
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector status --data /var/lib/fastacme-collector
sudo systemctl daemon-reload
sudo systemctl start fastacme-collector.service
sudo systemctl start fastacme-collector-api.service  # only if the API is used
```

`serve` also moves client files at startup and republishes the rows for every client. It leaves the management key alone and logs a warning while the key is still in the `state` folder. `manage-key` now asks for the passphrase before it shows the key. On Windows, all folders belong to the collector account, so the separation between processes depends on running `serve` and `api` under the same account as before.

## State and recovery

Before upgrading from 1.0, stop both processes and save a complete backup of the 1.0 state. Collector 1.1 reads the earlier format and writes additional fields. A 1.0 reader can reject the new records even on reporting-only installations. To roll back, restore the matching pre-upgrade state and binary together. Changes since the backup require reconciliation before the service is reopened.

Without `--data`, the data directory is `FastACME-Collector` in the account's local application data directory. With `--data PATH`, it is `PATH`. The `state`, `clients`, `management` and `rows` folders inside it are described in [the folder layout](#upgrade-to-the-separated-folder-layout). Keep them on a local disk. Preserve the private Windows ACL or Linux mode `0700`. Each folder must be owned by root or the collector account on Linux, and by the collector account, SYSTEM, Administrators or TrustedInstaller on Windows. The collector refuses to run with a folder that fails these checks and names the folder in the error. With [host management](management.md) the folders also hold the passphrase-encrypted management key and the signed command queues.

Stop both processes before making a consistent, encrypted backup of the whole data directory. Restore it with the original account permissions. A restored backup can bring back revoked clients and older replay state. Review `status` and repeat any affected revocations before reopening access. Review `command list` as well and cancel restored commands that should not run. Loss of the reporting identity requires fresh pairings. Verify the TLS fingerprint again after recovery. If the restored TLS certificate has expired, run `renew-cert`.
