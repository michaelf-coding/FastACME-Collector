# Manage FastACME hosts

FastACME 2.6 supports signed renewal requests. The collector never initiates connections to a host. A command waits for the host's next request and travels in the reply. Profile changes and certificate installation require other reporter capabilities and are unavailable with FastACME 2.6.

Management is off by default on every host. A host that has not enabled it behaves exactly as before, and the collector cannot change that remotely.

## Security model

- **Local opt-in.** The host administrator pins the collector's management key and enables individual capabilities. The host checks each command against its current local settings.
- **Signed commands.** Each command is signed with the management key. The key is stored encrypted, and only the command line asks for its passphrase. The `serve` process relays stored commands and cannot create or alter them.
- **No secrets and no free-form input.** A command names a renewal and, where needed, a profile that the host already defines or a public certificate chain. It never carries a path, a script, a credential or a private key.
- **Limits on the host.** The host runs each command at most once, enforces its own renewal rate limit and checks an installed certificate against its own pending key and trust store.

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

The key is stored in its own `management` folder next to the state folder. Only command-line commands use it. Both units hide that folder if it exists at startup. `init` creates it, and any command-line command creates it on an upgraded installation. Restart every running unit after the folder is first created. Skip the API command if its unit is absent. The commands leave stopped services stopped. `serve` and `api` log a warning at startup while they can read the key.

## Enable management on a host

On the managed host, follow the FastACME reporter guide to enable management. Enter the management key string, compare the fingerprint with the collector's output, and select the capabilities to allow. The host then sends version 2 requests and polls for commands.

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
./FastACME.Collector command list
./FastACME.Collector command cancel CLIENT_ID SEQUENCE
```

- `renew` renews only when the certificate is due. `--force` renews now. A host allows one forced renewal per renewal ID per 24 hours.
- For reporters advertising `challenge-profile`, use `command set-profile CLIENT_ID RENEWAL_ID PROFILE` to select a reported profile. Profiles and credentials stay on the host.
- A command expires after 48 hours. `--ttl HOURS` sets a value from 1 to 720.
- The collector refuses a command for a capability, renewal or profile the host has not reported.
- A client can have 16 open commands. Expired commands leave the open list and release capacity even while the host is offline.

`show CLIENT_ID` displays each command as queued, delivered, applied, failed, rejected, cancelled, expired or lost. A cancelled command that was already delivered may still run. The host's result then replaces the cancelled status.

## Install a certificate from another CA

This procedure requires the `certificate` capability. FastACME 2.6 does not advertise it. The private key is created on the host and never leaves it.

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

The collector checks that the leaf is valid now and matches the pending request. The host repeats those checks, verifies the names and the issuer, and reports the result. The file may hold up to 8 certificates and 16,384 characters.

## Timing and logs

A command is eligible for delivery at the next successful managed request. Offline hosts, retries, fallback and queue size can increase the delay.

`serve` logs accepted snapshots, command deliveries, results and selected rejections. Successful idle polls are quiet. Check the last contact time for liveness. After 120 entries per minute, further entries are suppressed and counted. Limit journal access and retention because these entries include client IDs and outcome reasons.

```sh
journalctl -u fastacme-collector.service --since today
```

## Revocation and recovery

`revoke CLIENT_ID` removes a client, its snapshot and its command queue. To stop management of one host without revoking it, disable management on that host.

A restored backup can bring back commands that had finished or been cancelled. A host ignores any command whose sequence it has already consumed. Review `command list` after a restore and cancel what should not run.
