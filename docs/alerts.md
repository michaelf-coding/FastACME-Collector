# Email alerts

Collector can send email when a certificate is due for renewal or has expired, when a renewal fails or succeeds, when a host stops reporting, and when other events need attention. Alerts are off by default. The `serve` process evaluates them once a minute and sends mail through an SMTP relay that you configure.

Each recipient has its own choice of alerts. Every alert can arrive immediately or in a daily summary, or be turned off. Set alerts up [in the dashboard](#set-up-alerts-in-the-dashboard) or with the commands below. Both change the same settings. Dashboard users can also [choose alerts for themselves](#alerts-for-dashboard-users).

## Alerts

Run `./FastACME.Collector alerts events` to list the names used on the command line.

| Group | Name | Sent when | Default |
| --- | --- | --- | --- |
| Certificates | `certificate-due` | A certificate's remaining lifetime crosses one of the due thresholds (30, 14, 7, 3 and 1 days by default, [less for short lifetimes](#due-thresholds-and-certificate-lifetimes)). One email per certificate and threshold. | Immediate |
| | `certificate-expired` | A reported certificate has expired. | Immediate |
| | `certificate-renewed` | A host reports that a certificate's expiry advanced by more than a day. | Daily summary |
| | `certificate-removed` | A host's new report no longer lists a certificate. | Off |
| Renewals | `renewal-failed` | A host reports that its latest recorded renewal attempt failed. Requires a reporter that sends [renewal results](protocol.md#last-renewal). | Immediate |
| | `command-failed` | A requested renewal or other command ends as failed, rejected, expired or lost. | Immediate |
| | `command-applied` | A host applied a command. A renewal check can finish with no change when the certificate is not due. | Daily summary |
| | `command-queued` | A renewal or other command is queued for a host. | Daily summary |
| Hosts | `host-stale` | A host has not reported for longer than the stale threshold of `serve` (48 hours by default). | Immediate |
| | `host-resumed` | A stale host reports again. | Immediate |
| | `host-paired` | A host sends its first report with a new pairing key. | Immediate |
| | `pairing-expired` | A pairing key expires without being used. | Daily summary |
| | `host-revoked` | A paired host is revoked. | Immediate |
| | `reports-refused` | The collector refuses 3 or more requests from a known host within an hour. At most one email per host per day. | Immediate |
| Collector | `collector-certificate` | The dashboard and API certificate has 30 or 7 days left, or a quarter of its lifetime if that is less. | Immediate |
| | `update-available` | The [update check](deployment.md#update-check) finds a newer Collector release, or a FastACME release that is newer than the version on at least one paired host. One email per release. | Daily summary, security releases immediately |
| | `delivery-failed` | Mail for another recipient was dropped after 24 hours of failed attempts. | Immediate |

`failures` selects every alert that reports a problem: `certificate-expired`, `renewal-failed`, `command-failed`, `host-stale`, `reports-refused` and `delivery-failed`. `all` selects every alert.

When alerts are turned on, the first evaluation records the current state. It reports current problems such as due and expired certificates, failed renewal attempts and stale hosts. Later evaluations report each change once, including across restarts.

Certificates under one renewal ID can expire on different dates. Collector tracks expiry and removal for each reported certificate and combines names only when their dates and outcomes match. It preserves the history of an unambiguous match when a host starts or stops including renewal IDs. Reports have no separate order ID, so changes to several otherwise identical rows can be ambiguous.

Renewal history does not identify what started an attempt. If you select both `command-failed` and `renewal-failed`, you can receive the command result and the corresponding history alert.

### Due thresholds and certificate lifetimes

By default FastACME renews a certificate when 30% of its lifetime is left: 27 days for a 90-day certificate and 13.5 days for a 45-day certificate. Collector therefore limits every due threshold to a quarter of the lifetime. For a 45-day certificate, the thresholds of 30 and 14 days both take effect at 11.25 days, as one alert. A `certificate-due` alert then usually means that scheduled renewals have stopped on the host.

Reports do not contain the issue date. Collector derives the lifetime from the [renewal results](protocol.md#last-renewal) that the host sends, while the latest attempt succeeded. In other cases, such as a failed attempt or a reporter that does not send renewal results, the thresholds apply as configured, and certificates with a lifetime of 90 days or less can cause a `certificate-due` alert shortly before a normal renewal.

## Set up alerts in the dashboard

In [password mode](certificates.md#dashboard-access-mode), [administrators](sign-in.md#users-and-roles) can manage alerts under **Settings**, **Email alerts**. The page asks for the password or a passkey again when the last confirmation is older than 15 minutes.

1. Under **Mail relay**, enter the server, port, security and sender, and the user name and password if the relay needs them. Choose **Save relay**.
2. Choose **Add recipient**, enter an address and choose **Off**, **Daily** or **Immediate** for each alert. **Defaults**, **Problems only**, **Everything** and **Nothing** fill in all choices at once. Limit the recipient to selected hosts if needed.
3. Enter the confirmation code from the email that the address receives.
4. Choose **Send test message** to check the relay again at any time.
5. Return to **Email alerts** and choose **Turn alerts on**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/email-alerts-dark.png">
  <img alt="The Email alerts page with the mail relay form, the rules and a table of three recipients, one of which awaits confirmation." src="screenshots/email-alerts.png">
</picture>

<img alt="The page of the recipient ops@example.net with a choice of Off, Daily or Immediate for each alert and the hosts to include." src="screenshots/alert-recipient.png">

The relay password is stored on the collector and never shown. It must be entered again when the server, port, security, user name or certificate fingerprint changes, so a saved password is never sent to another relay. Each user can send at most 10 confirmation codes and test messages in 10 minutes.

An administrator can change who receives alerts and turn them off. `serve` logs every change with the username and address, for example:

```text
Dashboard: mail relay set to smtp.example.net:587 by collector from 10.8.0.20.
Dashboard: alert recipient ops@example.net added by collector from 10.8.0.20.
Dashboard: email alerts turned on by collector from 10.8.0.20.
```

Passwords and confirmation codes are never logged. The sections from [Configure the relay](#configure-the-relay) on describe the same settings on the command line.

## Alerts for dashboard users

Every [dashboard user](sign-in.md#users-and-roles), including viewers, can receive alerts without being added as a recipient. An administrator sets the relay and turns alerts on. Each user then opens **Settings**, **My profile**:

1. Set the email address, if it is missing, and enter the confirmation code that the address receives.
2. Under **My alerts**, select **Choose alerts**. Choose **Off**, **Daily** or **Immediate** for each alert and the hosts to include, then select **Save choices**.

- No alerts are sent before the address is confirmed and the choices are saved.
- `delivery-failed` names other recipients, so only administrators can receive it.
- Alerts stop when the user is disabled or removed. After a change of the email address they wait until the new address is confirmed.
- An address that is also a recipient receives each alert once. If the two choices differ, **Immediate** takes precedence over **Daily**.
- Collector rechecks host and alert choices for waiting mail, including retries and daily summaries. It discards an alert when no subscription for the address still allows it. Switching between **Immediate** and **Daily** leaves already queued alerts on their original schedule.
- The rules, such as the due thresholds and the time of the daily summary, apply to everyone.

While alerts are on, a user with a confirmed address also receives an email when the password, the email address, a passkey, the authenticator app or the recovery codes of the account change, when a recovery code is used, and when an administrator resets, disables or enables the account or changes its role. These messages cannot be turned off for a single user. A change of the email address is reported to the earlier address.

## Configure the relay

Run alert commands as the collector account with the same `--data PATH` as `serve`. With the [Debian package](deployment.md#debian-package), use `sudo fastacme-collector alerts ...`. With the [Windows installer](deployment.md#windows-installer), use the collector command prompt from the tray icon. Neither needs `--data`. On Linux with manually installed units, prefix each command with `sudo -u fastacme-collector` and add `--data /var/lib/fastacme-collector`.

```sh
./FastACME.Collector alerts smtp smtp.example.net 587 starttls --from "FastACME Collector <alerts@example.net>" --user alerts@example.net
```

- **Security.** `starttls` requires STARTTLS, usually on port 587. `tls` uses implicit TLS, usually on port 465. `none` sends without encryption and is accepted only for a relay on the same machine (`localhost` or a loopback address).
- **Relay certificate.** Collector validates the relay certificate against the system trust store and checks whether it was revoked, so it must be able to reach the revocation server of the certificate authority. For an internal relay with a private certificate, or with a certificate from an authority that publishes no revocation list, add `--pin SHA256` with the SHA-256 fingerprint of the relay certificate instead.
- **Password.** `--user` prompts for the password. It is stored in `alerts/smtp.password`, separate from the settings, with the same file permissions as other collector secrets. It is never shown. Run the `smtp` command again to change it. In the dashboard, leave the password empty to keep the saved one.

Check the relay with a test message, then turn alerts on:

```sh
./FastACME.Collector alerts test ops@example.net
./FastACME.Collector alerts on
```

`alerts smtp --clear` removes the relay and its password and turns alerts off.

## Add recipients

```sh
./FastACME.Collector alerts add ops@example.net
./FastACME.Collector alerts confirm ops@example.net CODE
```

`add` sends a confirmation code to the address. No alerts are sent to it until `confirm` receives that code. The code is valid for 24 hours; `alerts resend ADDRESS` sends a new one. Up to 64 recipients are supported.

A new recipient receives the defaults from the table above. Change them when adding the recipient or later with `set`:

```sh
./FastACME.Collector alerts add web-team@example.net --digest all --off host-paired,pairing-expired
./FastACME.Collector alerts set ops@example.net --instant failures,certificate-renewed --off command-queued
./FastACME.Collector alerts set web-team@example.net --hosts CLIENT_ID,CLIENT_ID
./FastACME.Collector alerts show ops@example.net
```

`--instant`, `--digest` and `--off` each take a comma-separated list of alert names, `failures` or `all`, and are applied in that order. `--hosts` limits alerts about hosts to the listed client IDs from `status`; `--hosts all` removes the limit. Collector alerts such as `collector-certificate` are not limited by host.

`alerts remove ADDRESS` deletes a recipient.

## Rules and delivery

```sh
./FastACME.Collector alerts rules --due-days 30,14,7 --digest-hour 8 --dashboard-url https://collector.example.net:9443/
```

| Option | Effect |
| --- | --- |
| `--due-days LIST` | Up to 8 thresholds between 1 and 365 days, limited to a quarter of the [certificate lifetime](#due-thresholds-and-certificate-lifetimes). Default `30,14,7,3,1`. |
| `--digest-hour H` | Local hour of the collector at which the daily summary is sent. Default 8. |
| `--dashboard-url URL` | HTTPS address of the dashboard to link from each email, or `none`. |
| `--hide-websites on` | Sends host names and counts only, without website names or details. Use it when mail leaves your organization. |

The stale threshold is the `--stale-after HOURS` option of `serve`, shared with the dashboard.

Collector combines alerts for the same address and sends account changes separately. A recipient receives at most 30 emails per hour. Further alerts wait for the next available slot. If the relay refuses a message, Collector retries after 1, 2, 4 and up to 60 minutes. Each batch keeps its own retry count and a deadline of 24 hours after its first failed attempt, even when several batches share an email. After that deadline a failed attempt drops the expired alerts and queues a `delivery-failed` alert for other subscribed addresses.

Collector saves newly evaluated alerts before delivery. During an orderly shutdown it saves completed deliveries and retains interrupted and unsent mail. An interrupted message can arrive twice if the relay accepted it before the connection was lost.

After processing due mail, Collector keeps up to 500 waiting batches of up to 1,000 alerts each and up to 1,000 daily summary alerts per address. If a limit is exceeded, it logs the number of discarded alerts. The dashboard and `alerts status` show the cumulative count since alerts were enabled.

`alerts status` shows the relay, the rules, each recipient, the number of dashboard users with alerts of their own, the time of the last successful delivery, the last error and the mail waiting to be sent.

Emails never contain keys, passphrases, pairing keys, signed commands or the relay password. They contain website names, host labels, client IDs, expiry dates and, for failed commands, the reason that the host reported.

## Files and services

Alert state is kept in the `alerts` folder of the data directory:

| File | Contents | Written by |
| --- | --- | --- |
| `settings.json` | Relay, rules and recipients | `alerts` commands, dashboard |
| `smtp.password` | Relay password | `alerts smtp`, dashboard |
| `runtime.json` | Last evaluated state, waiting mail and daily summary | `serve` |

The choices of dashboard users are part of their [account files](sign-in.md#stored-data).

`serve` reads the settings at every evaluation, so changes apply within a minute without a restart. Turning alerts off or clearing the relay marks prior runtime state for reset. At the next evaluation, Collector discards waiting mail, daily summaries and refusal counts even if alerts are already back on. It starts a fresh baseline when enabled.

The supplied API unit hides the `alerts` folder. `init` creates the folder, and `status` creates it on an upgraded installation. Restart the API unit after the folder is first created. The collector unit needs outbound TCP to the relay; add a drop-in if your systemd policy restricts egress. Include the `alerts` folder in backups.
