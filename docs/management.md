# Manage FastACME hosts

A collector can send signed commands to hosts that have enabled management. Three actions exist: renew a certificate, select a challenge profile, and install a certificate for a key the host generated. The collector still never connects to a host. A command waits until the host's next request and travels in the reply.

Management is off by default on every host. A host that has not enabled it behaves exactly as before, and the collector cannot change that remotely.

## Security model

- **Local opt-in.** The host administrator pins the collector's management key and selects the capabilities `renew`, `challenge-profile` and `certificate`. The host rejects every other command.
- **Signed commands.** Each command is signed with the management key. The key is stored encrypted, and only the command line asks for its passphrase. The `serve` process relays stored commands and cannot create or alter them.
- **No secrets and no free-form input.** A command names a renewal and, where needed, a profile that the host already defines or a public certificate chain. It never carries a path, a script, a credential or a private key.
- **Limits on the host.** The host runs each command at most once, enforces its own renewal rate limit and checks an installed certificate against its own pending key and trust store.

Whoever holds the management key file and its passphrase can run the enabled actions on every managed host. Choose a long passphrase, keep it out of scripts and shell history, and include the key file in encrypted backups only. The wire format is defined in the [protocol document](protocol.md) and has **not been independently audited**.

## Create the management key

Run the command as the collector account. It prompts twice for a passphrase of at least 12 characters.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector manage-key --data /var/lib/fastacme-collector
sudo systemctl restart fastacme-collector.service
```

The output shows the management key string, which starts with `fam1.`, and its SHA-256 fingerprint. Running `manage-key` again prints the same values. The key cannot be replaced, because hosts have pinned it.

The restart lets the service unit hide `management.key` from the running process. The unit applies that rule only to a file that exists when the service starts.

## Enable management on a host

On the managed host, follow the FastACME reporter guide to enable management. Enter the management key string, compare the fingerprint with the collector's output, and select the capabilities to allow. The host then sends version 2 requests and polls for commands.

`status` marks such a client as managed. `show CLIENT_ID` lists its capabilities, challenge profiles and renewal IDs.

```sh
./FastACME.Collector status
./FastACME.Collector show CLIENT_ID
```

## Queue commands

Each signing command prompts for the management passphrase. With redirected input it reads the passphrase as one line from standard input.

```sh
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID
./FastACME.Collector command renew CLIENT_ID RENEWAL_ID --force
./FastACME.Collector command set-profile CLIENT_ID RENEWAL_ID PROFILE
./FastACME.Collector command list
./FastACME.Collector command cancel CLIENT_ID SEQUENCE
```

- `renew` renews only when the certificate is due. `--force` renews now. A host allows one forced renewal per certificate per 24 hours.
- `set-profile` selects one of the challenge profiles the host reported. Profiles and their credentials are defined on the host.
- A command expires after 48 hours. `--ttl HOURS` sets a value from 1 to 720.
- The collector refuses a command for a capability, renewal or profile the host has not reported.
- A client can have 16 open commands.

`show CLIENT_ID` displays each command as queued, delivered, applied, failed, rejected, cancelled, expired or lost. A cancelled command that was already delivered may still run. The host's result then replaces the cancelled status.

## Install a certificate from another CA

The private key is created on the host and never leaves it.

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

A command is delivered at the host's next request. The delay equals the host's poll interval.

`serve` writes one line to standard error for each accepted or rejected request, each delivered command and each result. The systemd journal keeps these lines. At most 120 lines per minute are written.

```sh
journalctl -u fastacme-collector.service --since today
```

## Revocation and recovery

`revoke CLIENT_ID` removes a client, its snapshot and its command queue. To stop management of one host without revoking it, disable management on that host.

A restored backup can bring back commands that had finished or been cancelled. A host ignores any command whose sequence it has already consumed. Review `command list` after a restore and cancel what should not run.
