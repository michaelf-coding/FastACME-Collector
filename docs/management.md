# Manage FastACME hosts

After local opt-in, FastACME 2.8.0 accepts requests to renew a certificate, and FastACME 2.9.0 also accepts requests to [update FastACME](#update-fastacme-on-a-host). Queue signed requests from the Collector command line, or from the browser with [dashboard actions](dashboard-actions.md). The collector never initiates connections to a host. A command waits for the host's next request and travels in the reply. Profile changes and certificate installation require other reporter capabilities, which these versions do not have.

Management is off by default on every host. A host that has not enabled it behaves exactly as before, and the collector cannot change that remotely.

## Security model

- **Local opt-in.** The host administrator pins the collector's management key and enables individual capabilities. The host checks each command against its current local settings.
- **Signed commands.** Each command is signed with the management key. The key is stored encrypted, and by default only the command line asks for its passphrase. The `serve` process relays stored commands and cannot create or alter them. With [dashboard actions](dashboard-actions.md) on and the key readable by the service, `serve` also signs the renewals and updates that an administrator requests with the passphrase.
- **No secrets and no free-form input.** A command names a FastACME version, or a renewal and, where needed, a profile that the host already defines or a public certificate chain. It never carries a path, a download address, a script, a credential or a private key.
- **Limits on the host.** The host runs each command at most once, enforces its own rate limits and checks an installed certificate against its own pending key and trust store. It downloads an update from GitHub itself and installs only the latest release with a valid [signature of the release key](update-manifest.md).

Whoever holds the management key file and its passphrase can run the enabled actions on every managed host. Choose a long passphrase, keep it out of scripts and shell history, and include the key file in encrypted backups only. The wire format is defined in the [protocol document](protocol.md) and has **not been independently audited**.

## Create the management key

Run the command as the collector account. It prompts twice for a passphrase of at least 12 characters.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector manage-key --data /var/lib/fastacme-collector
sudo systemctl try-restart fastacme-collector.service
# If the optional API unit is installed, refresh it too.
sudo systemctl try-restart fastacme-collector-api.service
```

The output shows the management key string, which starts with `fam1.`, and its SHA-256 fingerprint. Running `manage-key` again asks for the passphrase and prints the same values, derived from the decrypted key. The key cannot be replaced, because hosts have pinned it.

The key is stored in its own `management` folder next to the state folder. Only command-line commands use it unless you [let the dashboard sign requests](dashboard-actions.md#let-the-service-read-the-management-key). Both units hide that folder if it exists at startup. `init` creates it, and `status` creates it on an upgraded installation. Restart every running unit after the folder is first created. Skip the API command if its unit is absent. The commands leave stopped services stopped. `serve` and `api` log a warning at startup while they can read the key.

## Enable management on a host

On the managed host, run `wacs --collector manage` as administrator or root. See the [FastACME reporter guide](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md). Enter the management key string, compare the fingerprint with the collector's output, and select the capabilities to allow. The host then sends version 2 requests and polls for commands.

`status` and `show CLIENT_ID` report the last version 2 contact. A later version 1 report leaves the previously advertised capabilities unconfirmed. The host may have disabled management or temporarily fallen back to reporting only. The host checks local consent before acting.

```sh
./FastACME.Collector status
./FastACME.Collector show CLIENT_ID
```

## Queue commands

Review outstanding requests before enabling management again. The collector learns about changed capabilities when it receives a new request. Unexpired commands may still be delivered on the next managed poll. Cancel any unwanted requests before re-enabling the host. A consumed sequence includes rejected commands as well as completed actions.

Each signing command prompts for the management passphrase. With redirected input it reads the passphrase as one line from standard input.

```sh
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID --force
./FastACME.Collector command update CLIENT_ID
./FastACME.Collector command list
./FastACME.Collector command cancel CLIENT_ID SEQUENCE
```

- `renew` renews only when the certificate is due. `--force` requests renewal now. The installed reporter enforces attempt limits per renewal ID. FastACME 2.6.0 limits forced renewal to one attempt per 24 hours. FastACME 2.8.0 also allows [at most one attempt every 10 minutes and six in 24 hours](protocol.md#host-rules), including forced attempts. Check the command result for `rate-limited` before retrying.
- For reporters advertising `challenge-profile`, use `command set-profile CLIENT_ID RENEWAL_ID PROFILE` to select a reported profile. Profiles and credentials stay on the host.
- A command expires after 48 hours. `--ttl HOURS` sets a value from 1 to 720. Hosts reject commands with a lifetime above 30 days.
- The collector requires a confirmed capability and, except for an update or a rollback, a renewal ID from a [compatible certificate row](deployment.md#check-the-migration). A profile change also requires a reported profile name.
- A client can have 16 open commands. Expired commands leave the open list and release capacity even while the host is offline.

With [dashboard actions](dashboard-actions.md) on, the dashboard can queue and cancel `renew`, `update` and `rollback` requests and shows the same results on each host's page.

If the command queue of a host is damaged, Collector still accepts its reports and holds back its commands. `status` and the log name the host. Restore the file from backup or revoke the client.

`show CLIENT_ID` displays each command as queued, delivered, applied, failed, rejected, cancelled, expired or lost. Cancelling stops delivery only. A command that already left the collector stays valid on the host until it expires or the host accepts a command with a higher sequence, and the host's result then replaces the cancelled status. Use a short `--ttl` for commands that may need to be withdrawn.

## Update FastACME on a host

The [update check](deployment.md#update-check) shows which hosts run an older FastACME version. A host with FastACME 2.9.0 or later can install the latest release on request.

1. On the host, run `wacs --collector manage` and allow updates. A separate question covers releases with a new major version. The host advertises `update` and `update-major` with its next request.
2. On the collector, queue the request, or use [dashboard actions](dashboard-actions.md#update-hosts) for one or several hosts.

   ```sh
   ./FastACME.Collector command update CLIENT_ID
   ```

3. The host receives the request with its next poll, downloads the release from GitHub, verifies it and replaces its program files. It restores the previous version if the new one does not work. The result and the new version arrive with the first report after the restart. See the [result list](https://github.com/michaelf-coding/FastACME/blob/main/docs/collector.md#let-the-collector-renew-certificates-and-update-fastacme) in the FastACME guide.

`command rollback CLIENT_ID` returns a host to the version that the last update from the collector replaced. It works once per update, while the host still runs the updated version and unless the release notes rule it out. The collector keeps the last applied version change and its rollback policy separately from the 32 most recent completed commands. If an older collector already discarded that change, upgrading cannot recover it.

The collector refuses the request, with the reason, in these cases:

- The host has not allowed updates, or not for a new major version.
- The latest release needs manual steps, a newer version on the host or a newer collector.
- The host already has an open update or rollback request.
- The latest release is not known. Run `update-check` first.

A request always names the latest release that the collector knows. The host refuses it with `not-latest` when a newer one has been published in the meantime. A host with an earlier FastACME version, or a pluggable installation with plugins that the release does not include, is [updated on the host](https://github.com/michaelf-coding/FastACME/blob/main/docs/updates.md).

## Sign commands on another machine

`sign-command` works without a collector data directory. It uses only the supplied files and passphrase. The management key can stay off the collector host. Create it with `manage-key` as usual, copy `management/management.key` from the data directory to the signing machine together with the collector binary, and confirm there that `sign-command --key management.key` shows the same key string. Then delete `management.key` from the collector. The collector keeps `management.pub` to verify signatures, and `status` reports that commands are signed offline.

1. On the collector, add `--export FILE` to a `command` action. It runs the same checks as signing, writes the unsigned command to `FILE` and queues nothing.

   ```sh
   ./FastACME.Collector command renew CLIENT_ID RENEWAL_ID --export request.json
   ```

2. Move `request.json` to the signing machine. `sign-command` shows the exact command on standard error, asks for the passphrase and writes the signature.

   ```sh
   ./FastACME.Collector sign-command --key management.key --in request.json --out signature.txt
   ```

3. Move `signature.txt` back and queue the command.

   ```sh
   ./FastACME.Collector import-signature --in request.json --signature signature.txt
   ```

`import-signature` verifies the signature against `management.pub`, repeats the checks against the client's latest state and queues the command with the exported sequence and times. If another command was queued after the export, or the exported command has expired, export it again. Neither file is secret, but check the command text before signing it.

## Install a certificate from another CA

This procedure requires the `certificate` capability. FastACME 2.8.0 does not advertise it. The private key is created on the host and never leaves it.

1. Ask the host for a signing request. Wait until `show` reports `signing request pending`.

   ```sh
   ./FastACME.Collector command request-csr CLIENT_ID RENEWAL_ID
   ./FastACME.Collector csr CLIENT_ID RENEWAL_ID > request.csr
   ```

2. Have your CA sign `request.csr`. Save the leaf certificate followed by its intermediates as one PEM file.

3. Queue the installation.

   ```sh
   ./FastACME.Collector command install-certificate CLIENT_ID RENEWAL_ID --cert chain.pem
   ```

`csr` prints the subject, the names and the SHA-256 of the public key on standard error, and the request on standard output. Compare them before you submit the request. `csr` refuses a request with a name that the renewal does not report.

The collector checks that every name in the request belongs to the renewal, that the leaf is valid now, matches the pending request and contains only requested names, and that each certificate is signed by the next one. The host repeats those checks, verifies the issuer, and reports the result. The file may hold up to 5 certificates and 16,384 characters.

## Timing and logs

A command is eligible for delivery at the next successful managed request. Offline hosts, retries, fallback and queue size can increase the delay.

`serve` logs accepted snapshots, command deliveries, results and selected rejections. Successful idle polls are quiet. Check the last contact time for liveness. After 120 entries per minute in total, or 20 per minute for one client, further entries are suppressed and counted. Limit journal access and retention because these entries include client IDs and outcome reasons.

```sh
journalctl -u fastacme-collector.service --since today
```

## Revocation and recovery

`revoke CLIENT_ID` removes a client, its snapshot and its command queue. To stop management of one host without revoking it, disable management on that host.

A restored backup can bring back commands that had finished or been cancelled. A host ignores any command whose sequence it has already consumed. Review `command list` after a restore and cancel what should not run.
