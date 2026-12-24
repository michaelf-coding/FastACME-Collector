# Dashboard access mode and TLS certificate

The dashboard and the [read API](api.md) share one TLS identity in the state directory. The commands on this page change the dashboard access mode and replace that identity. Run them under the collector account with the same `--data` directory as `serve`. No restart is needed. On new connections, each listener checks for a replacement TLS certificate at most once per second.

These commands do not affect reporters. The reporting key and all pairings stay as they are.

## Dashboard access mode

| Mode | Behavior |
| --- | --- |
| `local` | Default. Loopback requests need no password. Requests from other addresses receive `404`. |
| `password` | Everyone [signs in](sign-in.md) with an account and a second step, including on loopback. |

Choose one path on a new collector.

- **Local access only.** Keep the default and skip `setup`.
- **Sign-in with host controls.** Run `./FastACME.Collector setup` and open the link to create the [first administrator](sign-in.md#set-up-the-first-administrator). This enables password mode and [dashboard actions](dashboard-actions.md).
- **Sign-in without host controls.** Run `./FastACME.Collector dashboard-key` and then `./FastACME.Collector dashboard-auth password`. Sign in as `collector` with the printed setup password. This path also works on Collector 1.4.0.

With an existing administrator, `setup` enables password mode and preserves the dashboard actions setting. Avoid running `dashboard-key` again unless you intend to reset the administrator `collector`. Use `status` to check the stored mode.

In password mode, administrators can manage users, email alerts and [Collector updates](deployment.md#install-an-update) with either actions setting. Turning actions on also allows pairing, labeling and revoking hosts and queuing or canceling renewals, FastACME updates and rollbacks on hosts.

To return to local access on a configured collector, turn host controls off first.

```sh
./FastACME.Collector dashboard-actions off
./FastACME.Collector dashboard-auth local
```

`serve --remote-dashboard` still forces password mode for that process, whatever the stored mode is. A non-loopback `--web-listen` address requires password mode, stored or forced, and `serve` refuses to start otherwise. If the mode changes to `local` while `serve` listens on a non-loopback address, remote requests receive `404` until the mode changes back.

A local reverse proxy makes remote users appear local. Use password mode behind a proxy and on shared hosts. If the stored mode cannot be read, the dashboard requires a sign-in.

## Self-signed certificate

`init` creates a self-signed ECDSA P-256 certificate for `localhost`, `127.0.0.1` and `::1`. It is valid for 730 days by default. `--days N` sets another validity of at most 825 days, the longest that Apple platforms accept for a TLS server certificate. `--name HOST` adds a DNS name or IP address and can be repeated.

```sh
./FastACME.Collector init --name collector.example --name 10.8.0.5
./FastACME.Collector renew-cert
./FastACME.Collector renew-cert --days 365 --name collector.example
```

`renew-cert` creates a new key and certificate. It always includes the three loopback names and accepts up to 32 additional DNS names or IP addresses. Without `--name` it keeps the names of the current certificate when they fit those rules. If an imported certificate contains a wildcard, another unsupported name or too many names, renewal stops before generating a key or changing either certificate. Use `renew-cert --name collector.example` and repeat `--name` for each additional host to include. This list replaces the previous additional names.

After a renewal the fingerprint changes. Confirm the new SHA-256 fingerprint from `status` in each browser, and give API readers the new output of `server-cert`.

`status` shows the fingerprint, expiry date, names and issuer. During the last 30 days of validity, or the last quarter of the lifetime if that is less, the dashboard shows a notice, and `serve` and `api` write a daily warning to standard error. Scheduled warnings and email alerts check for certificate changes even when no clients connect.

## Staged replacement

API readers that trust the exact server certificate fail from the moment it changes. To avoid a gap, stage the replacement, distribute it, then activate it.

```sh
./FastACME.Collector renew-cert --stage
./FastACME.Collector server-cert --staged > server-next.crt
./FastACME.Collector renew-cert --activate
```

A staged certificate is stored next to the active one and is not served. Readers can trust both files during the transition. Activation rechecks the key and certificate chain, including current validity, before replacing the active identity. A failed validation preserves both files. `import-cert --stage` works the same way.

A later `renew-cert` or `import-cert` without `--stage` discards the staged certificate. If a file lock prevents cleanup after the switch, the command succeeds, prints the new active fingerprint and warns that the previous staged certificate remains. Release the lock and replace that certificate with `--stage` before using `--activate`.

## Certificate from a certificate authority

The collector validates a certificate before it replaces the active one. On any failure the active certificate stays in place.

### Key created by the collector

```sh
./FastACME.Collector new-csr --name collector.example --name localhost > collector.csr
./FastACME.Collector import-cert --cert chain.pem
```

`new-csr` creates a P-256 key in the state directory and prints a signing request. The key never leaves the state directory. Have a certificate authority sign the request, then pass the result to `import-cert`. The file holds the leaf certificate first, followed by each intermediate in order. If the import warns that the pending key could not be removed, release the file lock before the next request. Running `new-csr` again replaces the pending key, and certificates for the earlier request can no longer be imported.

### Existing key

```sh
./FastACME.Collector import-cert --cert fullchain.pem --key privkey.pem
./FastACME.Collector import-cert --cert fullchain.pem --key - < privkey.pem
./FastACME.Collector import-cert --pfx identity.pfx
```

`--key -` reads an unencrypted PEM key from standard input, which keeps the key file unreadable for the collector account. For an encrypted PEM key or a password-protected PKCS#12 file, the command prompts for the passphrase. With redirected input it reads the passphrase from the first line. Input files are limited to 64 KiB.

### Checks

`import-cert` requires all of the following.

- The private key matches the leaf certificate.
- The key is ECDSA P-256 or P-384, or RSA with at least 2,048 bits.
- Every certificate is signed with SHA-256, SHA-384 or SHA-512.
- The leaf is valid at the current time and is not a CA certificate.
- If the leaf restricts extended key usage, it allows server authentication.
- The leaf has at least one subject alternative name.
- The file holds at most seven intermediates. Each certificate is the verified issuer of the one before it, and all are currently valid. A PKCS#12 file may hold them in any order.
- A TLS handshake on a loopback socket succeeds with the new identity.

The command warns if the certificate expires within 30 days, unless more than a quarter of its lifetime is left. It also warns if the certificate does not cover `localhost`. Without `localhost`, loopback access reports a name mismatch.

The collector does not check whether clients trust the issuer. Browsers and API readers must trust the root of the installed chain. `server-cert` prints the leaf and the intermediates.

### Renewal

Publicly trusted certificates are short-lived, so automate their replacement. Run `import-cert` from the deploy hook of the ACME client that obtains the certificate. This example for Certbot runs as root, copies the public chain to a location the collector account can read, and passes the private key on standard input.

```sh
install -m 0644 "$RENEWED_LINEAGE/fullchain.pem" /run/fastacme-collector-chain.pem
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector import-cert \
  --data /var/lib/fastacme-collector --cert /run/fastacme-collector-chain.pem \
  --key - < "$RENEWED_LINEAGE/privkey.pem"
```

## Recovery

`renew-cert` can replace an expired or misconfigured certificate from a certificate authority with a new self-signed one. Use explicit [host names](#self-signed-certificate) if the current names cannot be retained. If a reload fails, the running process keeps the previous certificate and logs the failure. It retries a temporary file access failure on the next check. Replace a damaged identity file before trying again.

The TLS identity is stored without a password in the state directory and relies on that directory's permissions. Include it in the encrypted backup described in [state and recovery](deployment.md#state-and-recovery).
