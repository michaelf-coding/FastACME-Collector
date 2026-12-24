# Deploy FastACME Collector

For a fresh installation, [verify the release](#verify-a-release) and use the [Windows installer](#windows-installer) or the [Debian package](#debian-package). Both set up a service that starts with the system. The [Windows](#windows) and [Debian and Ubuntu](#debian-and-ubuntu) sections describe a manual installation from an archive. For an existing installation, read the [upgrade steps](#upgrade-to-the-separated-folder-layout) before running 1.6.0-rc.1. When upgrading from a version before 1.2.0, even `status` can move existing files.

## Verify a release

These examples target the release candidate Collector 1.6.0-rc.1. For production, use 1.5.0. See [earlier releases](#earlier-releases) for other versions.

Download `SHA256SUMS.txt` and one self-contained archive from the same release into an empty directory. Run the following checks there with [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify). Both attestation checks require the source tag `refs/tags/v1.6.0-rc.1`. **Stop if either attestation or the checksum check fails.**

### Linux x64

```sh
gh attestation verify FastACME-Collector.v1.6.0-rc.1.linux-x64.tar.gz -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.6.0-rc.1 &&
  gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.6.0-rc.1 &&
  sha256sum --check --strict --ignore-missing SHA256SUMS.txt
```

Confirm the Linux tarball reports `OK`. The checksum command skips files that are not in the directory. Extract into a new directory.

```sh
mkdir collector-1.6.0-rc.1 &&
  tar -xzf FastACME-Collector.v1.6.0-rc.1.linux-x64.tar.gz -C collector-1.6.0-rc.1
```

### Windows x64

Run this block in PowerShell to check both attestations and match the full digest and filename against the checksum file.

```powershell
$archive = 'FastACME-Collector.v1.6.0-rc.1.win-x64.zip'
foreach ($file in @($archive, 'SHA256SUMS.txt')) {
    gh attestation verify $file -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.6.0-rc.1
    if (-not $? -or $LASTEXITCODE -ne 0) { throw "Attestation failed for $file" }
}
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
$checksums = Get-Content -LiteralPath 'SHA256SUMS.txt' -ErrorAction Stop
if ($checksums -cnotcontains "$hash  $archive") { throw "Checksum failed for $archive" }
Write-Output "$archive OK"
```

After the ZIP reports `OK`, extract it into a new directory.

```powershell
Expand-Archive -LiteralPath $archive -DestinationPath .\collector-1.6.0-rc.1
```

### Installer and package

`SHA256SUMS.txt` also lists the Windows installer and the Debian package, and both have an attestation. Verify them with the commands above. In the PowerShell block, set `$archive` to `FastACME-Collector.v1.6.0-rc.1.win-x64-setup.exe`. In the Linux command, replace the tarball name with `fastacme-collector_1.6.0-rc.1_amd64.deb`.

### Earlier releases

[Collector 1.5.0](https://github.com/michaelf-coding/FastACME-Collector/blob/v1.5.0/docs/deployment.md#verify-a-release) and [Collector 1.4.0](https://github.com/michaelf-coding/FastACME-Collector/blob/v1.4.0/docs/deployment.md#verify-a-release) use their own tag and file names.

[Collector 1.3.0](https://github.com/michaelf-coding/FastACME-Collector/blob/v1.3.0/docs/deployment.md#verify-a-release) has the two archives only.

[Collector 1.2.0](https://github.com/michaelf-coding/FastACME-Collector/blob/v1.2.0/docs/deployment.md#verify-a-release) uses its own tag and archive names. Its Linux package includes both units and predates the optional receive buffer setting.

[Collector 1.1.1](https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.1.1) attests only `SHA256SUMS.txt`. For that release, verify the checksum file with `gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME-Collector --source-ref refs/tags/v1.1.1`. Then check the archive's SHA-256 digest against the exact filename in that list. Use the matching release's instructions for older versions.

## Linux prerequisites

The [Debian package](#debian-package) declares its system libraries and apt installs them. This section applies to the archive.

The self-contained archive includes .NET 10. It still uses system libraries such as ICU and OpenSSL. Check the dependency list for your [Debian](https://learn.microsoft.com/en-us/dotnet/core/install/linux-debian#dependencies) or [Ubuntu](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install) release, especially on a minimal server image.

For a new installation, run `./FastACME.Collector --version` in the extracted directory before configuring a service. If startup reports that it cannot find ICU, install the ICU runtime package for that distribution and retry. Debian 12 uses `libicu72` and Debian 13 uses `libicu76`. For upgrades, follow the [backup and migration steps](#upgrade-to-the-separated-folder-layout) first.

## Build from source

Skip this step for release archives. With the .NET 10 SDK (10.0.405 or later), publish from the repository root into a fresh directory. The Linux x64 build includes both systemd units and the optional [receive buffer setting](#large-reports). For Windows x64, replace `linux-x64` with `win-x64`.

```sh
dotnet publish src/FastACME.Collector -c Release -r linux-x64 --self-contained true -o collector-1.6.0-rc.1
```

## Windows installer

Each release includes `FastACME-Collector.v1.6.0-rc.1.win-x64-setup.exe` for 64-bit Windows 10 or later and Windows Server 2016 or later. [Verify the file](#installer-and-package), run it and approve the administrator prompt. The installer is not code signed, so Windows SmartScreen can ask for confirmation. Select **More info** and **Run anyway** only after the verification has succeeded.

Setup performs these steps.

1. Installs the collector and the tray application in `C:\Program Files\FastACME-Collector` or the [folder you choose](#installation-folder).
2. Creates the collector keys in `C:\ProgramData\FastACME-Collector` with a random UDP reporting port, unless the directory already holds a collector.
3. Registers the **FastACME Collector** service, named `FastACMECollector`. It runs `serve` when Windows starts, under its own unprivileged account `NT SERVICE\FastACMECollector`, and restarts after a failure.
4. Restricts the data directory to that account, SYSTEM and Administrators. The service account has no access to the `management` folder unless you [let the dashboard sign requests](dashboard-actions.md#windows-service).
5. Adds the inbound Windows Firewall rule **FastACME Collector reports**, which allows UDP to the collector on domain and private networks. Clear the task during setup to manage the firewall yourself.
6. Starts the tray icon for every user at sign-in, unless you clear that task.
7. Registers the **FastACME Collector Update** service, named `FastACMECollectorUpdate`. It runs as SYSTEM, starts only on request and [installs updates](#install-an-update). Administrators and the collector service may start it.

When offered, **Create the administrator account in the browser** is selected by default. Clear it before choosing **Finish** to keep your current access mode and dashboard actions setting. The selected option opens a link that works once, where you choose a password and a [second step](sign-in.md#set-up-the-first-administrator). An unattended installation skips this. Choose **Set up sign-in** in the menu of the tray icon afterwards.

### Installation folder

Only administrators may be able to change the program files, because the update service runs from the same folder. Windows protects `C:\Program Files`. If you choose another folder, it must be new or empty. Setup then gives full control to SYSTEM and Administrators and read access to Users.

Setup does not start the service, and the update service refuses to install an update, if another account owns or can change the program folder, a file in it or a folder above it. A folder that is a link is refused too. The setup log or the result of the update names the first folder or file that fails. Folders directly below the root of a local NTFS drive, such as `D:\FastACME-Collector`, pass the check with the default permissions of the drive.

To repair an existing installation, either remove the collector, keep its data and install it again in `C:\Program Files`, or limit the folder that fails. For the program folder, run these commands in an elevated command prompt and then run Setup again.

```bat
icacls "D:\Apps\FastACME-Collector" /setowner *S-1-5-32-544 /t
icacls "D:\Apps\FastACME-Collector" /reset /t
icacls "D:\Apps\FastACME-Collector" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX
```

### Tray icon

The tray and the Start menu open the [configured dashboard origin](sign-in.md#passkeys), including its port. Without one they use the listener address on the service command line. Use the installed command prompt to run `dashboard-origin`. Setup and the installed command publish the public origin and matching data path in `HKLM\Software\FastACME\Collector` so the tray can read them without access to the private data directory.

The icon shows whether the service is running. Windows places a new icon behind the **Show hidden icons** arrow of the taskbar; drag it onto the taskbar to keep it visible. Its menu opens the dashboard and starts, stops or restarts the service. **Set up sign-in** creates the [first administrator](sign-in.md#set-up-the-first-administrator), and **Allow renewals from the browser** lets the service [use the management key](dashboard-actions.md#windows-service). **Create pairing key**, **Show status and certificate fingerprint** and **Check for updates** run that command in a console window, **Open command prompt** opens a prompt for every other command and **View log** opens the service log. Windows asks for administrator approval for each entry except the dashboard.

The dashboard uses a self-signed certificate until you [install another one](certificates.md). Compare the certificate in the browser with the fingerprint from the status before accepting it.

### Run commands from an elevated prompt

Only administrators can read the service data. Use the command prompt from the tray icon or the Start menu, or any elevated prompt. Setup sets the `FASTACME_COLLECTOR_DATA` environment variable for the machine, so commands in a new prompt use the service data without `--data`.

```powershell
& 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe' status
& 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe' key --label "Web server"
```

### Service settings and log

The service writes its log to `C:\ProgramData\FastACME-Collector\logs\collector.log`. At 4 MiB the file replaces `collector.1.log` and a new file begins. The entries match the [Linux journal](#logs).

The command line of the service holds the `serve` options. To change them, for example to bind the reporting listener to one address, set the complete command line and restart the service. Run these commands in the collector command prompt. Setup keeps the command line of an existing service during an upgrade.

Use exactly one absolute local data path. Both `--data D:\Collector` and `--data "D:\Collector Data"` work. Setup stops before replacing files if it cannot identify that directory. If you move the data, update the machine variable `FASTACME_COLLECTOR_DATA` to the same path before requesting an update. Open a new elevated prompt and compare the client IDs and both SHA-256 fingerprints from `status` and `status --data PATH` before and after the upgrade.

```bat
sc config FastACMECollector binPath= "\"C:\Program Files\FastACME-Collector\FastACME.Collector.exe\" serve --data \"C:\ProgramData\FastACME-Collector\" --listen 10.0.0.5 --windows-service"
net stop FastACMECollector
net start FastACMECollector
```

The firewall rule accepts reports from any address on domain and private networks. To limit it to your reporter networks, set the remote addresses in PowerShell. Setup keeps an existing rule during an upgrade.

```powershell
Set-NetFirewallRule -DisplayName 'FastACME Collector reports' -RemoteAddress 10.0.0.0/24
```

For an unattended installation, add `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` to the installer command. `/MERGETASKS="!firewall"` skips the firewall rule, `/MERGETASKS="!tray"` skips the tray icon at sign-in and `/LOG=setup.log` writes a log. `/DIR="D:\FastACME-Collector"` selects another [installation folder](#installation-folder). Exit code 10 means the program files are installed but service configuration, startup, the administrator check or the check of the installation folder failed. Review the setup log. The failure page offers no dashboard or account launch.

### Upgrade or remove the Windows installation

[Install an update](#install-an-update) from the dashboard, the tray icon or the command line. To upgrade with a downloaded installer instead, complete the [backup](#upgrade-to-the-separated-folder-layout), then run the newer installer. It shows the installed version that it detected, stops the service, replaces the program files and starts the service again. The data, the service command line and the firewall rule are kept. If no administrator has completed sign-in, the last page offers to create the account. This option is selected by default.

Remove the collector under **Installed apps** in the Windows settings. Removal deletes both services, the firewall rule and the program files. It keeps `C:\ProgramData\FastACME-Collector` unless you confirm that the data should be deleted too.

### Move a manual installation to the service

**If you use the optional read API, keep the [Windows archive installation](#upgrade-on-windows).** Setup registers only Collector and its updater and replaces the permissions of your manual account. An API task under that account would lose access. Keep both tasks under the same dedicated account and retain the reader directory, listener options and startup triggers. To retire the API before converting, stop and disable its task first. Leave an unused API disabled.

A [manual installation](#windows) runs under an account you chose. Complete the backup and disable its startup task. If the data directory is elsewhere, move it to `C:\ProgramData\FastACME-Collector`. Then give the directory to Administrators from an elevated command prompt and run the installer, which keeps the existing keys and pairings.

```bat
takeown /f "C:\ProgramData\FastACME-Collector" /a /r /d y
```

Setup refuses a data directory that contains files of another account and does not start the service. Every Windows user can create folders in `C:\ProgramData`, so take ownership only of data that comes from your own collector. If you never ran a collector on this computer, delete the directory and run Setup again.

## Windows

These steps install the ZIP archive without the installer. Use a dedicated, unprivileged collector account for both `serve` and the optional `api` process. Windows tasks do not use the Linux units' directory restrictions.

For a fresh installation, copy the **contents** of `collector-1.6.0-rc.1` to `C:\Program Files\FastACME-Collector`. Create `C:\ProgramData\FastACME-Collector` with write access restricted to the collector account and administrators. Run these PowerShell commands as the collector account.

```powershell
$collector = 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe'
$data = 'C:\ProgramData\FastACME-Collector'
& $collector init --data $data
& $collector status --data $data
& $collector serve --data $data
```

For unattended startup, stop the foreground process and create a Windows Task Scheduler task that runs at startup under the same account, even when logged out. Select the executable above and set its arguments to `serve --data C:\ProgramData\FastACME-Collector`. Disable the task's time limit, allow restart on failure and prevent parallel instances. To run the collector as a Windows service instead, use the [Windows installer](#windows-installer).

Windows TLS requires the private key of the dashboard certificate in the account's key store. The collector stores it once per certificate, under the name `FastACME-Collector-` followed by the certificate's SHA-256 fingerprint, and reuses it after a restart or crash. When `renew-cert` or `import-cert` replaces a certificate, Collector keeps the previous key for at least a day so that running processes can switch. A later certificate change attempts to remove unused keys. The entries are recreated from the data directory, so a backup of the data directory is sufficient.

## Debian package

Each release includes `fastacme-collector_1.6.0-rc.1_amd64.deb` for x64 systems with Debian 12 or later or Ubuntu 22.04 or later. [Verify the file](#installer-and-package) and install it with apt, which adds the required system libraries.

```sh
sudo apt install ./fastacme-collector_1.6.0-rc.1_amd64.deb
```

The package performs these steps.

1. Installs the collector in `/opt/fastacme-collector`, the systemd units and the `fastacme-collector` command.
2. Creates the `fastacme-collector` system account and the private data directory `/var/lib/fastacme-collector`.
3. Creates the collector keys with a random UDP reporting port, unless the directory already holds a collector.
4. Enables and starts `fastacme-collector.service`. The [unit](../deploy/fastacme-collector.service) restricts the process and keeps the dashboard on `127.0.0.1:9443`.
5. Enables `fastacme-collector-update.path`, which starts the update service when an administrator [installs an update](#install-an-update), and `fastacme-collector-update-recovery.service`, which undoes an interrupted update when the system starts.

The installation prints the dashboard address and the reporting port. Run `sudo fastacme-collector setup` to [create the first administrator](sign-in.md#set-up-the-first-administrator). The package leaves the firewall unchanged. Allow the UDP port from your reporter networks. With fail2ban, which apt installs as a recommended package, a [jail](sign-in.md#fail2ban) blocks addresses that repeatedly fail to sign in to the dashboard.

### Run commands with fastacme-collector

As root, `fastacme-collector` runs a collector command as the service account with the service data directory.

```sh
sudo fastacme-collector status
sudo fastacme-collector key --label "Web server"
```

A file named on the command line, such as the certificate for `import-cert`, must be readable by the `fastacme-collector` account. Run a command that writes a file, such as `command renew ... --export`, in a directory that the account can write to. Read the log with `journalctl -u fastacme-collector.service`.

### Change the service settings

An upgrade replaces the packaged units, so change `serve` options in a drop-in. `sudo systemctl edit fastacme-collector.service` opens one. Clear `ExecStart=` before the new command line, then restart the service.

```ini
[Service]
ExecStart=
ExecStart=/opt/fastacme-collector/FastACME.Collector serve --data /var/lib/fastacme-collector --listen 10.0.0.5 --web-listen 127.0.0.1 --web-port 9443
```

The notes on [large reports](#large-reports) and [VPN addresses](#listen-on-a-vpn-address) apply to the package. It installs the optional receive buffer setting as `/usr/share/doc/fastacme-collector/examples/90-fastacme-collector.conf`. The read API unit is installed but not enabled. [Authorize a reader](api.md#authorize-one-reader), skip the command that copies the unit and enable `fastacme-collector-api.service`.

### Upgrade or remove the package

[Install an update](#install-an-update) from the dashboard or with `sudo fastacme-collector update`. To upgrade with a downloaded package instead, complete the [backup](#upgrade-to-the-separated-folder-layout), then install the newer package with the same `apt install` command. The package stops both services, replaces the program files and starts the enabled services again. The data and your drop-ins are kept.

`sudo apt remove fastacme-collector` removes the services and the downloaded updates and keeps `/var/lib/fastacme-collector`. `sudo apt purge fastacme-collector` also **deletes the data directory** with the reporting identity and every pairing. The system account and `/etc/fastacme-collector` remain.

### Move a manual installation to the package

The package uses the same account and paths as the [manual installation](#debian-and-ubuntu). Before stopping anything, record `systemctl is-active` and `systemctl is-enabled` for each unit. If the API is active, [query it from an authorized reader](api.md#query-snapshots) and keep the reader certificates and listener settings. Save the unit files and overrides, stop the active units and complete the [backup](#upgrade-to-the-separated-folder-layout).

Install the verified package. It runs `migrate` on existing data and then the read-only `setup --check` before requesting startup. A failure in either step stops configuration with a separate error. Fix the reported problem before retrying configuration. The package starts an enabled API even on the first installation. It leaves a disabled API off.

Move local settings to drop-ins, including any VPN listener and `IPAddressAllow=` rules. Only remove the unit files you previously copied into `/etc/systemd/system`. Recreate the startup links against the packaged units so they still work after reboot. For an enabled collector, run the following.

```sh
sudo rm /etc/systemd/system/fastacme-collector.service /etc/systemd/system/fastacme-collector-api.service
sudo systemctl daemon-reload
sudo systemctl reenable fastacme-collector.service
sudo systemctl restart fastacme-collector.service
```

For a previously enabled API, run `sudo systemctl reenable fastacme-collector-api.service` and `sudo systemctl restart fastacme-collector-api.service`. If the API was running only on demand, use `sudo systemctl start fastacme-collector-api.service` without enabling it. Leave an unused API stopped and disabled. Verify the dashboard, the IDs and fingerprints from `sudo fastacme-collector status` and the authorized reader's result. Repeat after reboot, checking that only the enabled units started automatically.

## Debian and Ubuntu

These steps install the tarball without the package. The Linux tarball contains `FastACME.Collector` and a `deploy/` directory with the [collector unit](../deploy/fastacme-collector.service) and the [optional API unit](../deploy/fastacme-collector-api.service). Run the commands from the directory **containing** the extracted `collector-1.6.0-rc.1/` folder. For a fresh installation, create a dedicated account and install the collector first.

```sh
sudo useradd --system --user-group --home-dir /var/lib/fastacme-collector --no-create-home --shell /usr/sbin/nologin fastacme-collector
sudo install -d -m 0755 /opt/fastacme-collector
sudo cp -R collector-1.6.0-rc.1/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -d -m 0700 -o fastacme-collector -g fastacme-collector /var/lib/fastacme-collector
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector init --data /var/lib/fastacme-collector
sudo install -m 0644 collector-1.6.0-rc.1/deploy/fastacme-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fastacme-collector.service
sudo systemctl status fastacme-collector.service
```

The supplied unit keeps the dashboard on loopback. Use an unprivileged UDP reporting port. To inspect the service log, run `journalctl -u fastacme-collector.service`. For administration, replace `status` below with `key` or `revoke CLIENT_ID` as needed.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector status --data /var/lib/fastacme-collector
```

### Large reports

The listener requests a 4 MiB UDP receive buffer so that the fragments of a large report survive a short delay. Linux limits the buffer to `net.core.rmem_max`, which is 208 KiB on many systems, and the collector logs the limit at startup. Hosts with a few dozen certificates send one or two datagrams and are not affected. For hosts that report hundreds of certificates, check the current system limit before installing the optional [setting](../deploy/90-fastacme-collector.conf). It applies system-wide. Keep a higher existing limit.

```sh
sudo install -m 0644 collector-1.6.0-rc.1/deploy/90-fastacme-collector.conf /etc/sysctl.d/
sudo sysctl -p /etc/sysctl.d/90-fastacme-collector.conf
```

Restart the collector after raising the limit so it can request the larger buffer. A report must arrive completely within 5 seconds. The reporter retries a lost report with a new transfer, but there is no retransmission of single fragments, so a lossy path still affects large reports more than small ones.

### Listen on a VPN address

The units start after `network-online.target`, which covers addresses configured by the system network service. A tunnel interface such as WireGuard can appear later. If `--listen` or `--web-listen` names a tunnel address, order the unit after the tunnel with a drop-in, for example with `sudo systemctl edit fastacme-collector.service`:

```ini
[Unit]
Requires=wg-quick@wg0.service
After=wg-quick@wg0.service
```

Use the same drop-in for the API unit when its `--listen` address is on the tunnel.

### Logs

`serve` logs accepted reports, refused requests with their reason, transfers dropped outside the time window, command delivery and results, TLS reloads, storage warnings and [changes made from the dashboard](dashboard-actions.md#logs) and [sign-ins](sign-in.md#logs). Systemd captures these messages from standard error. Each client is limited to 20 lines a minute and the process to 120. Sign-in entries are counted separately. Read the log with `journalctl -u fastacme-collector.service`. FastACME 2.8.0 logs an encrypted refusal reason when it receives one. Some requests are dropped without a reply. See [reason codes](protocol.md#reason-codes).

If you need the API, [authorize a reader](api.md#authorize-one-reader) before enabling its unit. Run that guide's `deploy/` commands from inside the extracted `collector-1.6.0-rc.1/` directory.

## Updates

**Back up the data directory before you confirm an update.** A package upgrade briefly stops the dashboard and reporting service. After the restart, sign in again and check the host list. For a consistent backup, pause reporting, stop the optional API and the collector, copy the entire directory with its permissions, then restart the services before requesting the update.

Collector keeps command queues and alert data readable by 1.4.0. Keep the companion files together with their JSON files when backing up. Version 1.4.0 sees the earliest expiry for each renewal and can combine alert retry times. If it rewrites an entry, later versions read those edits instead of restoring older details. Reverting a package does not reverse completed host actions or changes to accounts and pairings. For older versions or a full data restore, keep a matching copy of the binaries, settings and data.

### Update check

`serve` checks once a day whether a newer release of FastACME Collector or FastACME is available. The check is on by default and only reports. Nothing is installed until an administrator [installs an update](#install-an-update).

- **Dashboard.** A notice above the table announces a newer Collector release. A host that runs an older FastACME version shows the newer version next to its own. Both link to the release notes. For an eligible package, the notice shows administrators a link to install the release.
- **Email.** The `update-available` [alert](alerts.md) goes to the recipients that chose it.
- **Command line.** `status` shows the result of the last check, and `serve` logs each new release once.

```sh
./FastACME.Collector update-check
./FastACME.Collector update-check off
./FastACME.Collector update-check on
```

Without `on` or `off`, `update-check` checks immediately and prints the result, even while the daily check is off. A running `serve` follows the setting within five minutes and needs no restart. In password mode, administrators have the same controls on the Settings page.

The last attempt covers both products. Each product also shows its last successful check. If a check fails, the previous result is marked stale. Check again before installing a Collector update.

The check needs outbound HTTPS to `github.com` and to the `githubusercontent.com` hosts that GitHub redirects downloads to. It downloads the [signed manifest](update-manifest.md) of the latest release and ignores it when the signature is not valid. The request contains the collector version in the `User-Agent` header and nothing about the hosts or certificates. Without internet access, turn the check off to keep the failed attempts out of the log.

To install a new FastACME release on the hosts from the collector, see [update FastACME on a host](management.md#update-fastacme-on-a-host). FastACME also has its own daily check on each host. See [update notifications](https://github.com/michaelf-coding/FastACME/blob/main/docs/updates.md#update-notifications).

### Install an update

A collector from the [Debian package](#debian-package) or the [Windows installer](#windows-installer) can install the latest release itself. Start the update in one of these places.

- **Dashboard.** In [password mode](#dashboard-access), administrators open **Settings**, select **Install** next to the new version and then **Install update**. A confirmation of the sign-in is needed when the last one is older than 15 minutes. The page follows the progress and shows the result.
- **Command line.** Run `sudo fastacme-collector update` on Linux or `FastACME.Collector.exe update` in the collector command prompt on Windows. Add `--yes` to skip the question.
- **Tray icon.** Select **Check for updates** and answer the question in the console window.

The update takes a few minutes and performs these steps.

1. Reads the [signed manifest](update-manifest.md) of the latest release and checks that the installed version can update to it directly.
2. Downloads the package of the new version and the package of the installed version from GitHub. Each must match the digest in its signed manifest.
3. Installs the new package. The collector and the dashboard stop for a part of this step. Reporting hosts repeat a report that was not acknowledged.
4. Checks the installed version. If the service was running before the update, it then has 90 seconds to become ready and must run without a restart for 10 seconds. If these checks fail, the previous package is installed again.

If the computer stops before the update completes, the next start restores the previous version and repeats the checks. Recovery takes precedence over pending requests. Check the result before requesting another change. The data, changed service options and drop-ins are kept. On Windows, the tray icon closes during the update and returns at the next sign-in. Start it earlier from the Start menu.

The collector service has no right to install software. It can only ask the separate update service for the latest signed release, and the update service refuses an older version, a repeated request and a package without a valid signature. No other program can be named in the request.

Some releases need manual steps. The dashboard and the command then link to the release notes instead of installing the release. The first update from an installed version also needs the signed package of that version on GitHub.

Archives and builds from source are updated manually. Follow the upgrade steps of the [Windows](#windows) or [Debian and Ubuntu](#debian-and-ubuntu) installation.

#### Show the result or restore the previous version

```sh
sudo fastacme-collector update --status
sudo fastacme-collector update --rollback
```

On Windows, run `FastACME.Collector.exe` with the same options in the collector command prompt. `--rollback` restores the version that the last update replaced and is available only to root or administrators. It works once, until the next update. The update check continues to announce the newer release after a rollback.

The update service writes its log to the systemd journal, or to `C:\Program Files\FastACME-Collector\updates\update.log` next to `setup.log` on Windows.

```sh
journalctl -u fastacme-collector-update.service -u fastacme-collector-update-recovery.service
```

#### Release candidates

The update check and `update` only use stable releases. To test a candidate, [back up the data directory](#updates) and install its [Windows installer](#upgrade-or-remove-the-windows-installation) or [Debian package](#upgrade-or-remove-the-package) by hand. The dashboard announces the stable release of the same version when it is published, but a candidate cannot install it. Install that package by hand too. `update --rollback` is not available after an installation by hand.

#### Use a proxy

The update service runs outside the collector service and needs the same outbound HTTPS access. If the collector uses a proxy from a systemd drop-in, add the drop-in to both services with `sudo systemctl edit fastacme-collector-update.service`.

```ini
[Service]
Environment=HTTPS_PROXY=http://proxy.example.net:3128
```

## Dashboard access

Allow inbound UDP only from intended reporter networks. Keep TCP 9443 and the optional [API](api.md) port behind a firewall. Prefer a local tunnel to the dashboard.

Anyone with loopback access can view the default dashboard. To keep local mode on a new collector, skip `setup`. A local reverse proxy may make remote users appear local. On shared hosts or behind a proxy, use password mode. Everyone then [signs in](sign-in.md) with an account and a second step, including on loopback. `serve --remote-dashboard` forces password mode for one process without changing the stored mode.

For the first administrator, `setup` enables password mode and [dashboard actions](dashboard-actions.md) and prints a link to create the account. To start with sign-in alone, use `dashboard-key` and then `dashboard-auth password` on a new collector. With an existing administrator, `setup` preserves the actions setting. To return to local mode, run `dashboard-actions off` before `dashboard-auth local`. See [dashboard access mode](certificates.md#dashboard-access-mode).

Administrators can manage users, email alerts and [Collector updates](#install-an-update) in password mode. Dashboard actions additionally allow pairing, labeling and revoking hosts and queuing or canceling renewals, FastACME updates and rollbacks on hosts. To queue these requests, the systemd unit or Windows service also needs [access to the management key](dashboard-actions.md#let-the-service-read-the-management-key).

Both HTTPS listeners accept HTTP/1.1 only and at most 8 concurrent connections from one client address. Idle connections close after 30 seconds, and request headers must arrive within 10 seconds and stay under 8 KiB. The dashboard sends `Strict-Transport-Security`.

For direct access over a VPN, also set `--web-listen` to the private interface IP. A non-loopback address requires password mode. Wildcard web binds are rejected. `--web-port` changes the TCP port. The initial certificate covers `localhost`, `127.0.0.1` and `::1`. Add other names with `renew-cert --name`, or install a certificate from a certificate authority. Both are described in [TLS certificate](certificates.md#self-signed-certificate).

## Upgrade to the separated folder layout

**If you update both products, upgrade Collector first.** FastACME 2.6.0 or later can keep reporting. Host updates require FastACME 2.9.0 or later and permission on the host. Collector 1.4.0 and later keep the four folders introduced in 1.2.0 and add `alerts` and `accounts`. Upgrading from 1.1.1 or earlier moves files out of the single `state` folder on the first `status` run.

| Folder | Contents |
| --- | --- |
| `state` | Reporting identity, TLS identity, settings and command queues |
| `clients` | Client records, including signing public keys, derived secrets, replay state and the latest reports |
| `management` | Management public key and, for local signing, the encrypted private key |
| `rows` | Certificate rows that `serve` publishes for the read API |
| `alerts` | [Email alert](alerts.md) settings, the mail relay password and delivery state |
| `accounts` | [Dashboard users](sign-in.md) with their password hashes, passkeys and authenticator app secrets |

**Before running the new binary**, review `command list` if you use management, cancel unwanted requests and let active renewals finish. Pause the reporters and back up their state, binaries and service settings with permissions intact. Stop the optional API and the collector. Prevent scheduled tasks or service wrappers from restarting them. Make and verify an encrypted backup of the **whole data directory**. Keep the previous binaries, service definitions and local overrides with that backup. Use the same account and data directory throughout the upgrade. Skip `init` on existing installations.

For a packaged installation, continue with the [Windows installer](#upgrade-or-remove-the-windows-installation) or [Debian package](#upgrade-or-remove-the-package) after the backup. The following steps replace an installation from an archive.

### Upgrade on Windows

1. Stop the API task if installed, then the collector task. Complete the backup above.
2. Install all files from the verified ZIP in place of the old binaries. Retain your existing task settings.
3. Run `status` as the collector account. For the paths used in the [Windows installation](#windows), run the following command.

```powershell
& 'C:\Program Files\FastACME-Collector\FastACME.Collector.exe' status --data 'C:\ProgramData\FastACME-Collector'
```

Check the paired clients and dashboard certificate fingerprint, then restart the collector. Start the API task only if you used it previously. Restore the previous startup settings. Check the dashboard and [query the API](api.md#query-snapshots) from an authorized reader if it was active. Repeat after reboot, verifying that the same tasks start automatically.

### Upgrade on Debian and Ubuntu

These commands use the [installation paths above](#debian-and-ubuntu). If the optional API is running, stop it first with `sudo systemctl stop fastacme-collector-api.service`.

```sh
sudo systemctl stop fastacme-collector.service
```

Complete the backup above. Inspect `systemctl cat fastacme-collector.service` and, if installed, `systemctl cat fastacme-collector-api.service`. Save the existing unit files and drop-ins before replacing them. Compare them with the new files in `collector-1.6.0-rc.1/deploy/`. Preserve local changes such as custom paths, listener addresses and VPN settings as drop-ins.

Install the verified release files and collector unit. If your installation uses custom paths, adjust the examples and corresponding unit settings.

```sh
sudo cp -R collector-1.6.0-rc.1/. /opt/fastacme-collector/
sudo chmod 0755 /opt/fastacme-collector/FastACME.Collector
sudo install -m 0644 collector-1.6.0-rc.1/deploy/fastacme-collector.service /etc/systemd/system/
```

**Only if the API is installed**, update its unit too.

```sh
sudo install -m 0644 collector-1.6.0-rc.1/deploy/fastacme-collector-api.service /etc/systemd/system/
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

On installations older than 1.2.0, `status` moves the client and management files. `serve` can move client records and rebuilds the API rows at startup, but leaves any old management key in `state`. If the log reports a key there, stop the processes, run `status` against the existing data directory and restart the collector before the optional API. The supplied systemd units hide `management` from both processes and `clients` and `alerts` from the API when the folders exist at startup.

Collector 1.1.1 and earlier allowed free text in the website field. Check `status` for hidden certificates and use `show CLIENT_ID` to inspect the affected names. Collector preserves the pairing and full snapshot. It excludes rows that fail the [current website rules](protocol.md#text-fields) from the dashboard, API and checks for new commands.

Correct the names on the reporting host and send a complete report to replace the snapshot. For internationalized names, use the ASCII form, such as `xn--bcher-kva.example` for `bücher.example`. You can also send the corrected report before upgrading.

If `status` reports `missing or invalid client state`, verify the data path, file permissions and backup before resuming. A hidden website in an otherwise readable snapshot does not require a new pairing.

For [host management](management.md), `status` reports whether the key is local or signing takes place offline. Use `manage-key` and the passphrase to display the public key and fingerprint for local signing.

### Update the reporting hosts

When you [upgrade a paired host](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md#upgrade-a-paired-host), keep its existing pairing and skip `setup`. Confirm the client ID and allowed actions with `wacs --collector status`. Resume reporting and check that Collector accepts the next report under that ID. A manual `wacs --collector once` can receive queued commands on a managed host.

### Roll back a reporting host

FastACME 2.8.0 and later stamp each report and poll with a [timed transfer ID](protocol.md#transfer-id). Once Collector accepts one, that pairing requires timed IDs. If you keep Collector and return the host to FastACME 2.7.1 or earlier, restoring the old reporter state alone will not work.

1. Pause the reporter, record the old client ID and review outstanding commands. Restore the matching client files, settings and service configuration.
2. Issue a fresh `key` on Collector. On the host run `wacs --collector setup` and enter that key privately. Setup sends a report and clears management consent.
3. Confirm the new client ID on both sides, then run `revoke OLD_CLIENT_ID` on Collector. If the host administrator still wants remote renewal, [enable it again](management.md#enable-management-on-a-host) and verify the management fingerprint.

If you are also rolling back Collector, restore the matching backups on both sides and [review the restored state](#state-and-recovery) before resuming.

## Rotate the reporting key

Each pairing key contains the collector's reporting public key, and hosts keep it. To replace that key, for example on a schedule or when a backup of `state/identity.json` may have been exposed, start a rotation. Both keys are accepted until you retire the previous one.

```sh
./FastACME.Collector rotate-reporting-key
./FastACME.Collector status
```

New pairing keys use the new reporting key. For a host with FastACME 2.8.0 or later, the first accepted report or poll using the previous key lets Collector announce the replacement. **Wait for a second accepted exchange using the new key.** Check that `status` no longer marks the client with `previous reporting key`. A successful report alone does not confirm the switch.

FastACME 2.7.1 and earlier can keep reporting with the previous key during rotation. Upgrade those hosts or [pair them again](#roll-back-a-reporting-host) with a fresh key and revoke the superseded IDs. Let unused pairing keys issued before rotation expire or revoke them. Once every active client has switched, retire the previous key.

```sh
./FastACME.Collector rotate-reporting-key --retire
```

`--retire` checks paired clients and unexpired pending pairings. Resolve any invalid client records before retirement. `--force` bypasses the waiting list and can leave hosts unable to report until paired again. The listener checks for key changes at most once per second.

Rotation keeps each client's shared secret. If the whole data directory may have been exposed, revoke and pair every client again instead.

## State and recovery

If `revoke CLIENT_ID` fails while removing a published row or command queue, the client has already lost access. The API may still show its rows. Release the file lock or correct the file permissions and run the same command again to finish cleanup.

Collector reserves the `.tmp-` prefix for temporary files and removes abandoned writes older than ten minutes when checking a folder. Older versions used unprefixed random names that can also belong to operator files. After stopping both processes and backing up the data directory, remove only files you can identify as abandoned writes. Treat their contents as private.

To restore a complete backup or return to a version before 1.4.0, stop both processes and restore the previous binaries, unit or task settings and matching pre-upgrade data together. Keep the newer data separate. Collector 1.3.0 ignores dashboard users and email alerts. In password mode, run its `dashboard-key` and `dashboard-auth` commands again. **Collector 1.2.0 rejects client records rewritten by later versions** and can show `missing or invalid client state` with no dashboard rows for the affected clients. Versions before 1.2.0 also expect a different folder layout. Collector 1.0 can reject records written by 1.1, even on reporting-only installations. Reconcile any changes since the backup before reopening access.

Without `--data`, the data directory is the value of the `FASTACME_COLLECTOR_DATA` environment variable or, when the variable is not set, `FastACME-Collector` in the account's local application data directory. With `--data PATH`, it is `PATH`. The `state`, `clients`, `management`, `rows`, `alerts` and `accounts` folders inside it are described in [the folder layout](#upgrade-to-the-separated-folder-layout). Keep them on a local disk. Preserve the private Windows ACL or Linux mode `0700`. Each folder must be owned by root or the collector account on Linux. On Windows, the owner must be the collector account, the collector service account, SYSTEM, Administrators or TrustedInstaller, and no other account may have access. The collector refuses to run with a folder that fails these checks and names the folder in the error. After restoring a backup for the Windows service, run `service-access` from an elevated prompt to apply the access rules of the [installer](#windows-installer) again.

Stop both processes before making a consistent, encrypted backup of the whole data directory. Restore it with the original account permissions. A restored backup can bring back revoked clients, older replay state, removed dashboard users and used recovery codes. Review `status` and repeat any affected revocations before reopening access. Review `command list` and cancel restored commands that should not run, including completed work that is back in the queue. On each managed host, verify the restored consent and allowed actions. Loss of the reporting identity requires fresh pairings. Verify the TLS fingerprint again after recovery. If the restored TLS certificate has expired, run `renew-cert`.
