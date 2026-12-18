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

For direct access over a VPN, also set `--web-listen` to the private interface IP. A non-loopback address requires password mode. Wildcard web binds are rejected. `--web-port` changes the TCP port. The initial certificate covers `localhost`, `127.0.0.1` and `::1`. Add other names with `renew-cert --name`, or install a certificate from a certificate authority. Both are described in [TLS certificate](certificates.md#self-signed-certificate).

## State and recovery

Before upgrading from 1.0, stop both processes and save a complete backup of the 1.0 state. Collector 1.1 reads the earlier format and writes additional fields. A 1.0 reader can reject the new records even on reporting-only installations. To roll back, restore the matching pre-upgrade state and binary together. Changes since the backup require reconciliation before the service is reopened.

Without `--data`, state lives under `FastACME-Collector/state` in the account's local application data directory. With `--data PATH`, it lives under `PATH/state`. Keep it on a local disk. Preserve the private Windows ACL or Linux mode `0700`. Files include the reporting private key, TLS identity, derived client secrets, signing public keys, replay state and latest snapshots. With [host management](management.md) they also include the passphrase-encrypted management key and the signed command queues.

Stop both processes before making a consistent, encrypted backup. Restore the whole directory with the original account permissions. A restored backup can bring back revoked clients and older replay state. Review `status` and repeat any affected revocations before reopening access. Review `command list` as well and cancel restored commands that should not run. Loss of the reporting identity requires fresh pairings. Verify the TLS fingerprint again after recovery. If the restored TLS certificate has expired, run `renew-cert`.
