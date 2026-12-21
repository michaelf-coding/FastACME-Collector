# Dashboard actions

By default the dashboard only displays certificates. With dashboard actions on, signed-in users can also pair, label and revoke hosts, queue or cancel renewal requests and manage email alerts from the browser. Everything else stays on the command line.

Dashboard actions are not part of Collector 1.3.0. Use a later release or [build from source](deployment.md#build-from-source).

## Turn actions on

Actions require [password mode](certificates.md#dashboard-access-mode), so that every request belongs to a sign-in. Run these commands under the collector account with the same `--data` directory as `serve`. With the [Debian package](deployment.md#debian-package), use `sudo fastacme-collector` as the command. With the [Windows installer](deployment.md#windows-installer), use the collector command prompt from the tray icon. Neither needs `--data`. Skip `dashboard-key` if you already have a password, because it replaces the current one.

```sh
./FastACME.Collector dashboard-key
./FastACME.Collector dashboard-auth password
./FastACME.Collector dashboard-actions on
```

`status` shows `Dashboard actions: on`. A running `serve` applies the change within a second and needs no restart. `dashboard-actions off` returns the dashboard to read-only.

- `dashboard-auth local` is refused while actions are on. Turn actions off first.
- `serve --remote-dashboard` forces a password for one process but does not turn actions on. The stored mode must be `password`.
- If the settings cannot be read, the dashboard requires the password and stays read-only. Collector 1.3.0 and earlier treat a settings file with actions on the same way.

## What signed-in users can do

| Action | Page | Also needed |
| --- | --- | --- |
| Request a renewal | Certificates, host details | The management passphrase, a host that allows renewals and a [management key that `serve` can read](#let-the-service-read-the-management-key) |
| Cancel a request | Certificates, host details | Nothing |
| Create a pairing key | Hosts | Nothing |
| Set or clear a label | Host details | Nothing |
| Revoke a host or withdraw an unused pairing key | Hosts, host details | Nothing |
| Turn email alerts on or off and change the relay, rules and recipients | Email alerts | The relay password when the relay changes |

**Certificates** adds an Actions column to the certificate table. **Hosts** lists every paired host and each pairing key that is still waiting for its first report. **Host details** shows one host's certificates with their renewal IDs, its requests with their results, and its label. **Settings** shows the reporting endpoint and key fingerprint, the TLS certificate, the state of remote renewal and a summary of email alerts. **Email alerts**, linked from Settings, manages the mail relay, the rules and the recipients.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/certificates-dark.png">
  <img alt="The certificate table with an Actions column. Each row has a Renew button, and an open row menu offers Renew when due, Force renewal, Host details and Revoke host." src="screenshots/certificates.png">
</picture>

<img alt="The details of the host labeled Web: its status, label, three certificates with renewal IDs, and three requests of which two are queued and one is cancelled." src="screenshots/host-details.png">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/settings-dark.png">
  <img alt="The Settings page with cards for reporting, the dashboard, the TLS certificate, remote renewal and email alerts." src="screenshots/settings.png">
</picture>

On narrow screens, each table row becomes a card with the same actions.

<img alt="Certificate cards on a phone, with the row menu of one card open." src="screenshots/certificates-mobile.png" width="320"> <img alt="The renewal request form on a phone." src="screenshots/request-renewal-mobile.png" width="320">

These stay on the command line: the dashboard password and access mode, the TLS certificate, reporting key rotation, the management key, [offline signing](management.md#sign-commands-on-another-machine), API readers and every command other than `renew`.

## Pair and revoke hosts

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/hosts-dark.png">
  <img alt="The Hosts page with six paired hosts and one pairing key that waits for its first report. Four hosts allow remote renewal and two only report." src="screenshots/hosts.png">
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

## Manage email alerts

Open **Settings** and follow the link in the **Email alerts** card. The page sets the mail relay and the rules, turns alerts on and off, and lists the recipients. Each recipient has its own page with a choice of **Off**, **Daily** or **Immediate** for every alert. [Email alerts](alerts.md#set-up-alerts-in-the-dashboard) describes the setup.

- The relay password is stored on the collector and never shown. It must be entered again when the server, port, security, user name or certificate fingerprint changes, so a saved password is never sent to another relay.
- The dashboard sends at most 10 confirmation codes and test messages in 10 minutes.
- Changes made here and with the `alerts` commands use the same settings.

## Let the service read the management key

Queuing a renewal from the dashboard needs the encrypted management key file. A `serve` process that runs in the foreground or from a [Windows task](deployment.md#windows) under the collector account can read it.

### Linux service

The systemd unit from the archive and the [Debian package](deployment.md#debian-package) hides the `management` folder from the service. With the unit unchanged, the dashboard offers every action except renewals, and Settings reports the management key as not available. To allow renewals, clear the hidden path with a drop-in:

```sh
sudo systemctl edit fastacme-collector.service
```

```ini
[Service]
InaccessiblePaths=
```

```sh
sudo systemctl restart fastacme-collector.service
```

### Windows service

The service from the [Windows installer](deployment.md#windows-installer) has no access to the `management` folder either. To allow renewals, run these commands in the collector command prompt from the tray icon:

```bat
icacls "C:\ProgramData\FastACME-Collector\management" /grant "NT SERVICE\FastACMECollector:(OI)(CI)RX"
net stop FastACMECollector
net start FastACMECollector
```

Later upgrades keep this access. To withdraw it, run `icacls` with `/remove "NT SERVICE\FastACMECollector"` instead of the `/grant` option and restart the service.

### After the change

At startup the log states that dashboard actions are on and whether the process can read the key. The key file stays encrypted with the passphrase. Keep the folder hidden if you prefer to sign on the command line only.

If you [sign on a separate machine](management.md#sign-commands-on-another-machine), the private key is not on the collector and the dashboard cannot queue renewals.

## How requests are protected

- **Sign-in.** Every request needs the dashboard password over TLS. Known paths answer `401` without it, whether actions are on or off.
- **Forms only.** A change is an HTML form post. Pages contain no script, and the content security policy forbids scripts, external resources and posts to other sites.
- **Same-origin posts.** Each form carries a token derived from the sign-in and a secret that the process creates at startup. The collector also requires the `Origin` header to match the address the browser used and refuses posts that the browser marks as cross-site. After a restart, reload pages that were open before it.
- **Small bodies.** A form post is limited to 8 KiB, or 128 KiB for the choices of an alert recipient, which can list every host. Other requests may not carry a body.
- **Passphrase per renewal.** The management passphrase is sent with each renewal request and is never stored.

With actions on, the dashboard password protects more than a view. Anyone who has it can pair and revoke hosts, change labels, cancel requests, choose who receives email alerts and turn alerts off. Queuing a renewal also needs the management passphrase. Certificate private keys and DNS credentials stay on the hosts, and the collector's own keys are never shown.

Verify the dashboard certificate fingerprint from `status` in each browser. Keep the dashboard on loopback, a VPN address or behind a firewall, and rotate the password with `dashboard-key` when someone who knows it leaves. Turn actions off when you do not need them.

### Behind a reverse proxy

The proxy must serve the dashboard over HTTPS and pass the `Host` header unchanged. Otherwise the origin of a form post does not match and the collector answers `403`.

## Logs

`serve` logs every change with the client ID or recipient and the address it came from, and every refused form post. Lines begin with `Dashboard:`.

```text
Dashboard: command 4 (renew) queued for CLIENT_ID by collector from 10.8.0.20.
Dashboard: command 4 for CLIENT_ID cancelled by collector from 10.8.0.20.
Dashboard: pairing key issued for CLIENT_ID by collector from 10.8.0.20.
Dashboard: label set for CLIENT_ID by collector from 10.8.0.20.
Dashboard: client CLIENT_ID revoked by collector from 10.8.0.20.
Dashboard: wrong management passphrase by collector from 10.8.0.20.
Dashboard: mail relay set to smtp.example.net:587 by collector from 10.8.0.20.
Dashboard: alert recipient ops@example.net added by collector from 10.8.0.20.
Dashboard: email alerts turned on by collector from 10.8.0.20.
Dashboard: form post refused from 10.8.0.20: not sent by this dashboard.
```

Pairing keys, passwords, passphrases and confirmation codes are never logged.
