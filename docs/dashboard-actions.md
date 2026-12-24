# Dashboard actions

Dashboard actions let [administrators](sign-in.md#users-and-roles) pair, label and revoke hosts and queue or cancel renewals, FastACME updates and rollbacks on hosts. In password mode, administrators can manage [email alerts](alerts.md#set-up-alerts-in-the-dashboard), [users](sign-in.md#users-and-roles) and [Collector updates](deployment.md#install-an-update) in Settings even with dashboard actions off.

Dashboard actions are available from Collector 1.4.0.

## Turn actions on

Actions require [password mode](certificates.md#dashboard-access-mode), so that every request belongs to a sign-in. Run these commands under the collector account with the same `--data` directory as `serve`. With the [Debian package](deployment.md#debian-package), use `sudo fastacme-collector` as the command. With the [Windows installer](deployment.md#windows-installer), use the collector command prompt from the tray icon. Neither needs `--data`.

[Setting up the first administrator](sign-in.md#set-up-the-first-administrator) with `setup` or the Windows installer's browser option turns actions on. To keep local mode or enable sign-in without host controls, choose a different [initial setup path](certificates.md#dashboard-access-mode). If the dashboard already has an administrator, `setup` preserves the actions setting. To enable actions explicitly, run these commands.

```sh
./FastACME.Collector dashboard-auth password
./FastACME.Collector dashboard-actions on
```

`status` shows `Dashboard actions: on`. A running `serve` applies the change within a second and needs no restart. `dashboard-actions off` disables host controls.

- `dashboard-auth local` is refused while actions are on. Turn actions off first.
- `serve --remote-dashboard` forces password mode for one process but does not turn actions on. The stored mode must be `password`.
- If the settings cannot be read, the dashboard requires a sign-in and disables host controls. Collector 1.3.0 and earlier treat a settings file with actions on the same way.

## What administrators can do

| Action | Page | Also needed |
| --- | --- | --- |
| Request a renewal | Certificates, host details | The management passphrase, a host that allows renewals and a [management key that `serve` can read](#let-the-service-read-the-management-key) |
| Update FastACME on hosts, or return a host to its previous version | Hosts, host details | The same, and a host that allows updates |
| Cancel a request | Certificates, host details | Nothing |
| Create a pairing key | Hosts | Nothing |
| Set or clear a label | Host details | Nothing |
| Revoke a host or withdraw an unused pairing key | Hosts, host details | Nothing |

**Certificates** adds an Actions column to the certificate table. **Hosts** lists every paired host and each pairing key that is still waiting for its first report. **Host details** shows one host's certificates with their renewal IDs, its requests with their results, and its label. **Settings** shows the reporting endpoint and key fingerprint, the TLS certificate, the state of remote actions, [updates](deployment.md#updates) and a summary of [email alerts](alerts.md#set-up-alerts-in-the-dashboard).

The Hosts and Host details pages are also available to viewers and while actions are off. They then offer no changes. Creating a pairing key, setting a label, revoking and cancelling ask for the password or a passkey again when the last confirmation is older than 15 minutes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/certificates-dark.png">
  <img alt="The certificate table with an Actions column. Each row has a Renew button, and an open row menu offers Renew when due, Force renewal, Host details and Revoke host." src="screenshots/certificates.png">
</picture>

<img alt="The details of the host labeled Web: its status, label, three certificates with renewal IDs, and three requests of which two are queued and one is cancelled." src="screenshots/host-details.png">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/settings-dark.png">
  <img alt="The Settings page with cards for reporting, the dashboard, the TLS certificate, remote actions, updates and email alerts." src="screenshots/settings.png">
</picture>

On narrow screens, each table row becomes a card with the same actions.

<img alt="Certificate cards on a phone, with the row menu of one card open." src="screenshots/certificates-mobile.png" width="320"> <img alt="The renewal request form on a phone." src="screenshots/request-renewal-mobile.png" width="320">

These stay on the command line: the dashboard access mode and address, the TLS certificate, reporting key rotation, the management key, [offline signing](management.md#sign-commands-on-another-machine), API readers and every command other than `renew`, `update` and `rollback`.

## Pair and revoke hosts

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/hosts-dark.png">
  <img alt="The Hosts page with six paired hosts and one pairing key that waits for its first report. Three hosts allow renewals and updates, one allows renewals and two only report. Two hosts run an older FastACME version." src="screenshots/hosts.png">
</picture>

**Pair a host** creates a single-use pairing key that expires after 15 minutes. The key is shown once. Run `wacs --collector setup` on the host and enter the collector's IP address, the UDP port and the key.

<img alt="The pairing key page with the UDP port, the remote key, its expiry time and a warning that the key is shown once." src="screenshots/pairing-key.png">

**Revoke host** asks for confirmation first. It removes the host's access, certificate rows and requests, and cannot be undone. The host must be paired again with a new key before it can report.

<img alt="The confirmation page for revoking the host labeled Portal, which lists the certificate row that will be removed." src="screenshots/revoke-host.png">

## Request a renewal

Create the [management key](management.md#create-the-management-key) and [enable management on the host](management.md#enable-management-on-a-host) first. A row offers **Renew** when the host's latest report allows renewals. Otherwise the button is disabled and the row menu states the reason.

1. Choose **Renew** in the certificate's row, or **Force renewal** in the row menu.
2. Choose **Renew when due** or **Force renewal now**. A forced renewal can repeat installation steps and counts toward the certificate authority's rate limits.
3. Set the lifetime of the request, from 1 to 720 hours. The default is 48.
4. Enter the management passphrase and choose **Queue renewal**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/request-renewal-dark.png">
  <img alt="The renewal request form with the host, the certificate, a choice between renewing when due and forcing renewal, the request lifetime and the management passphrase." src="screenshots/request-renewal.png">
</picture>

The collector signs the request with the passphrase and discards the passphrase afterwards. The row shows **Queued** until the host's next managed request and **Sent** until the host reports a result. The host details page lists each request as queued, sent, applied, failed, rejected, cancelled, expired or without a reported result.

<img alt="The certificate table after a request, with a confirmation message and two rows marked Queued." src="screenshots/renewal-queued.png">

A certificate can have one open renewal request. **Cancel request** in the row menu stops further delivery. A host that already received the request may still run it.

Five wrong passphrases in a row pause signing from the dashboard for five minutes. The command line is not affected.

## Update hosts

**Hosts** shows which hosts run an older FastACME version. A host can be updated from here when it runs FastACME 2.9.0 or later and [allows updates](management.md#update-fastacme-on-a-host).

1. Choose **Update hosts** above the table, or **Update FastACME** in the row menu of one host.
2. Read the release notes and select the hosts. A host that cannot be updated from here is listed with the reason.
3. Set the lifetime of the requests, enter the management passphrase and choose **Queue update**. One passphrase signs a separate request for each selected host.

Each host downloads and verifies the release itself after its next poll. The host details page shows the result after the host has restarted in the new version. A failed update leaves the host on the version it had before.

After a successful update, the host details page offers **Return to version**, unless the release cannot be undone.

## Let the service read the management key

Queuing a renewal or an update from the dashboard needs the encrypted management key file. A `serve` process that runs in the foreground or from a [Windows task](deployment.md#windows) under the collector account can read it.

### Linux service

The systemd unit from the archive and the [Debian package](deployment.md#debian-package) hides the `management` folder from the service. With the unit unchanged, the dashboard offers every action except renewals and updates, and Settings reports the management key as not available. To allow them, make the folder readable with a drop-in. The first line clears the list of hidden paths and the second keeps the folder read-only:

```sh
sudo systemctl edit fastacme-collector.service
```

```ini
[Service]
InaccessiblePaths=
ReadOnlyPaths=-/var/lib/fastacme-collector/management
```

```sh
sudo systemctl restart fastacme-collector.service
```

### Windows service

The service from the [Windows installer](deployment.md#windows-installer) has no access to the `management` folder either. To allow renewals and updates, choose **Allow renewals from the browser** in the menu of the tray icon. It creates the management key, or asks for the passphrase of the existing one, and lets the service read the encrypted key file. The same steps in the collector command prompt are:

```bat
FastACME.Collector.exe manage-key
FastACME.Collector.exe service-access --management on
```

The change applies without a restart, and later upgrades keep it. `service-access --management off` withdraws the access.

The menu entry and the `--management` option are available from Collector 1.5.0. In 1.4.0, create the key with `manage-key` and grant the access with `icacls`:

```bat
icacls "C:\ProgramData\FastACME-Collector\management" /grant "NT SERVICE\FastACMECollector:(OI)(CI)RX"
```

### After the change

At startup the log states that dashboard actions are on and whether the process can read the key. The key file stays encrypted with the passphrase.

With this access, the process that serves the dashboard also reads the key file and receives the passphrase. To keep both away from it, leave the folder hidden and sign on the command line or [on a separate machine](management.md#sign-commands-on-another-machine).

If you [sign on a separate machine](management.md#sign-commands-on-another-machine), the private key is not on the collector and the dashboard cannot queue renewals or updates.

## How requests are protected

- **Sign-in.** Every request needs a session from a [sign-in with a second step](sign-in.md). Without one, known paths lead to the sign-in page, whether actions are on or off.
- **Forms only.** A change is an HTML form post. These pages contain no script, and the content security policy forbids scripts, external resources and posts to other sites. The sign-in and profile pages load one script from the collector, for passkeys.
- **Same-origin posts.** Each form carries a token derived from the sign-in and a secret that the process creates at startup. The collector also requires the `Origin` header to match the address the browser used and refuses posts that the browser marks as cross-site. After a restart, reload pages that were open before it.
- **Small bodies.** A form post is limited to 16 KiB, or 128 KiB for the choices of an alert recipient and the update page, which can list every host. Other requests may not carry a body.
- **Passphrase per request.** The management passphrase is sent with each form for a renewal, an update or a rollback and is never stored.

With actions on, an administrator account protects more than a view. Whoever controls one can pair and revoke hosts, change labels and cancel requests. Queuing a renewal or an update also needs the management passphrase. Certificate private keys and DNS credentials stay on the hosts, and the collector's own keys are never shown.

Verify the dashboard certificate fingerprint from `status` in each browser. Keep the dashboard on loopback, a VPN address or behind a firewall, and [disable or remove the account](sign-in.md#users-and-roles) of someone who leaves. Turn actions off when you do not need them.

### Behind a reverse proxy

The proxy must serve the dashboard over HTTPS, pass the `Host` header unchanged and be named with `--trusted-proxy`. See [behind a reverse proxy](sign-in.md#behind-a-reverse-proxy).

## Logs

`serve` logs every change with the client ID and the address it came from, and every refused form post. Lines begin with `Dashboard:`.

```text
Dashboard: command 4 (renew) queued for CLIENT_ID by collector from 10.8.0.20.
Dashboard: command 5 (update to 2.10.0) queued for CLIENT_ID by collector from 10.8.0.20.
Dashboard: command 4 for CLIENT_ID cancelled by collector from 10.8.0.20.
Dashboard: pairing key issued for CLIENT_ID by collector from 10.8.0.20.
Dashboard: label set for CLIENT_ID by collector from 10.8.0.20.
Dashboard: client CLIENT_ID revoked by collector from 10.8.0.20.
Dashboard: wrong management passphrase by collector from 10.8.0.20.
Dashboard: form post refused from 10.8.0.20: not sent by this dashboard.
```

Pairing keys, passwords and passphrases are never logged. [Sign-in entries](sign-in.md#logs) begin with `auth:`.
