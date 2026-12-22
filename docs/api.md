# Read-only certificate API

The optional `api` process reads the certificate rows that `serve` publishes from the latest snapshots. It needs no access to client secrets or the management key. It exposes one HTTPS endpoint and uses mutual TLS. Every authorized reader can see **all** rows. The website filter provides no access control.

Once Collector saves a report, it acknowledges the host even if the API copy fails to update. The API can temporarily show older rows or omit a new host. The `serve` process logs the failure, retries publication every 30 seconds using the latest saved report, and rebuilds the rows at startup.

Keep the default `127.0.0.1:49743` listener or bind a specific VPN address. The Linux unit allows loopback traffic only. When `--listen` selects another address, change `IPAddressAllow=` in the unit to the reader networks. The API accepts loopback, RFC 1918 IPv4, `100.64.0.0/10` and IPv6 unique-local addresses for both the listener and peers. It rejects wildcard and public binds. **TCP can still respond to connection attempts before TLS authentication.** Use a VPN and firewall rules that drop traffic from other interfaces and sources. Do not publish the port through NAT or a public proxy.

## Authorize one reader

Generate a separate certificate and passphrase-protected key on each reader. The following commands use OpenSSL in a POSIX shell.

```sh
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout reader.key -out reader.crt -days 365 -subj '/CN=FastACME reader' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature' -addext 'extendedKeyUsage=clientAuth'
```

Keep `reader.key` on the reader. Transfer only `reader.crt` to the collector through an authenticated channel. Use a dedicated local directory writable only by administrators. The directory and each certificate file must be owned by root or the collector account and must not be writable by group or other accounts. On Windows the owner must be the collector account, SYSTEM, Administrators or TrustedInstaller, and no other account may have write access. The API refuses to start when the directory fails this check and ignores files that fail it. On the [Linux installation](deployment.md), install the public certificate and start the [optional API service](../deploy/fastacme-collector-api.service). The [Debian package](deployment.md#debian-package) has already installed the unit, so skip the third command there.

```sh
sudo install -d -o root -g fastacme-collector -m 0750 /etc/fastacme-collector/readers
sudo install -o root -g fastacme-collector -m 0640 reader.crt /etc/fastacme-collector/readers/monitor.crt
sudo install -m 0644 deploy/fastacme-collector-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fastacme-collector-api.service
```

Alternatively, launch the API in the foreground as the collector account with the same `--data` path as `serve`. Use the appropriate paths and `FastACME.Collector.exe` on Windows.

```sh
./FastACME.Collector api --data /var/lib/fastacme-collector \
  --readers /etc/fastacme-collector/readers --listen 127.0.0.1 --port 49743
```

The server checks the exact, currently valid leaf certificate at the handshake and on every request. Each `.crt` file must contain one PEM certificate with `digitalSignature` and `clientAuth`. CA certificates, linked files and linked trust directories are excluded. The server disables online revocation and certificate downloads. Remove the corresponding file to revoke a reader. To rotate, authorize the replacement, confirm access and remove the old file.

## Query snapshots

Export the server's public certificate on the collector and transfer it securely to the reader. Compare its SHA-256 fingerprint with `status`. The following command uses the Linux service account.

```sh
sudo -u fastacme-collector /opt/fastacme-collector/FastACME.Collector server-cert --data /var/lib/fastacme-collector > server.crt
openssl x509 -in server.crt -noout -fingerprint -sha256
```

On Windows, use `& $collector server-cert --data $data | Set-Content -Encoding ascii server.crt` with the [PowerShell variables](deployment.md#windows).

On new connections the API checks for a replacement certificate at most once per second. Readers that trust the exported file need the new file before the change. Use a [staged replacement](certificates.md#staged-replacement) to distribute it first. With a certificate from a certificate authority, readers trust the authority's root instead, and the URL must use a name the certificate covers.

Use curl with PEM support to retrieve all rows or every exact, case-insensitive match for one website.

```sh
curl --cacert server.crt --cert reader.crt --key reader.key \
  https://127.0.0.1:49743/api/v1/certificates

curl --cacert server.crt --cert reader.crt --key reader.key \
  --get --data-urlencode 'website=example.org' \
  https://127.0.0.1:49743/api/v1/certificates
```

If the API is bound to `10.8.0.5` on a private tunnel, preserve the certificate's `localhost` name while directing the connection to that address.

```sh
curl --noproxy localhost --connect-to localhost:49743:10.8.0.5:49743 \
  --cacert server.crt --cert reader.crt --key reader.key \
  https://localhost:49743/api/v1/certificates
```

A successful GET returns a JSON array, sorted by website, then client ID and expiry, so repeated queries return rows in the same order. Times are in UTC. `lastUpdated` is the time the collector received the last certificate report. A management poll can change `fastAcmeVersion` without changing `lastUpdated`. `clientId` identifies the reporting host, as shown by `status`, and `clientLabel` is the host label set with `key --label` or `label`, or `null`. Multiple reports can contain the same website. Readers that parse the response should ignore properties they do not recognize, because later versions may add more. The `website` filter uses the [same website rules as reports](protocol.md#text-fields). A missing site returns `[]`. A literal `*.example.org` matches only that stored value. Empty, repeated, malformed and unknown filters return HTTP 400.

```json
[
  {
    "website": "example.org",
    "expiresAt": "2027-04-10T12:00:00+00:00",
    "lastUpdated": "2027-02-15T08:30:00+00:00",
    "certificateType": "RSA 2048",
    "challengeType": "dns-01",
    "fastAcmeVersion": "2.8.0",
    "clientId": "Wq0r7v6P2m1QbJcV8hK3Ug",
    "clientLabel": "Web server"
  }
]
```
