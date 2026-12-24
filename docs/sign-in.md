# Sign in to the dashboard

In [password mode](certificates.md#dashboard-access-mode) people sign in to the dashboard on a page of its own, which works with browser and password manager autofill. Every account needs a second step: a passkey or an authenticator app.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/sign-in-dark.png">
  <img alt="The sign-in page with fields for the username and password, a Sign in button and a Sign in with a passkey button." src="screenshots/sign-in.png">
</picture>

Accounts are available from Collector 1.4.0. Earlier versions have a single password and HTTP Basic authentication. [Coming from Collector 1.3.0](#coming-from-collector-130) describes the change.

## Set up the first administrator

Run these commands under the collector account with the same `--data` directory as `serve`. With the [Debian package](deployment.md#debian-package), use `sudo fastacme-collector` as the command. With the [Windows installer](deployment.md#windows-installer), use the collector command prompt from the tray icon. Neither needs `--data`.

```sh
./FastACME.Collector setup
```

`setup` turns on password mode and [dashboard actions](dashboard-actions.md), reuses a pending administrator or creates `collector`, and prints a link. Open the link in a browser on the collector machine. It works once and for 15 minutes, and running `setup` again replaces it. Anyone with the link can create the account, so do not share it. If you plan to use passkeys, [set the dashboard address](#passkeys) first.

- **Windows installer.** When offered, **Create the administrator account in the browser** is selected by default. Clear it before choosing **Finish** to keep your current access mode and dashboard actions setting. Later, choose **Set up sign-in** in the menu of the tray icon.
- **Linux without a browser.** For a loopback address, run the SSH forwarding command printed by `setup` on your computer, then open the link there. The default is `ssh -L 9443:127.0.0.1:9443 USER@THIS-HOST`.
- **After an administrator completes sign-in.** `setup` turns on password mode, keeps the current dashboard actions setting and prints the dashboard address. It changes no account. `setup --check` changes nothing and ends with exit code 3 if no administrator has completed the first sign-in.

`setup` is available from Collector 1.5.0. In 1.4.0, run `dashboard-key`, `dashboard-auth password` and `dashboard-actions on`, and sign in as `collector` with the setup password that `dashboard-key` prints. The setup password is valid for one sign-in within 7 days and also works in later versions.

Until you choose an access mode, a notice above the certificates explains how to set up sign-in. Setting or clearing the dashboard address leaves the notice in place. To keep the dashboard without a sign-in and hide the notice, run `dashboard-auth local`.

The first sign-in has three steps, and no other page opens until they are complete.

1. **New password.** Use at least 12 characters. Common, repetitive and guessable passwords are refused.
2. **Second step.** Create a passkey, which is recommended, or scan the QR code with an authenticator app and enter its 6-digit code.
3. **Recovery codes.** Save the ten codes. Each one replaces the second step once, for example after you lose your phone.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/sign-in-second-step-dark.png">
  <img alt="The second step of the first sign-in, which offers a passkey, marked as recommended, or an authenticator app." src="screenshots/sign-in-second-step.png">
</picture>

<img alt="The authenticator app setup with a QR code, the key to enter by hand and a field for the 6-digit code." src="screenshots/sign-in-authenticator-app.png">

<img alt="The recovery codes page with ten codes, the Copy, Download and Print buttons and a checkbox to confirm that the codes are saved." src="screenshots/sign-in-recovery-codes.png">

If the setup is interrupted, the next sign-in continues with the missing step.

Once the setup is complete, an account without a passkey signs in with the password and a code from the app. The pages also fit a phone:

<img alt="The sign-in page on a phone." src="screenshots/sign-in-mobile.png" width="320"> <img alt="The two-step sign-in page on a phone, with a field for the 6-digit code and a link to use a recovery code." src="screenshots/sign-in-code-mobile.png" width="320">

## Passkeys

A passkey signs in with a fingerprint, a face, a device PIN or a security key. It replaces the password and the second step, and it cannot be used on a look-alike site.

Browsers bind a passkey to a host name. They need a DNS name and a certificate that the device trusts, and they do not support passkeys at an IP address such as `https://10.0.0.5:9443`. Set the address that people open:

```sh
./FastACME.Collector dashboard-origin https://collector.example.net:9443
```

The TLS certificate must cover that name. [Import one from a certificate authority](certificates.md#certificate-from-a-certificate-authority), or issue a self-signed certificate with `renew-cert --name` and add it to the trusted certificates of each device. A running `serve` applies the address within a second.

`setup` uses this address, including its port. On Windows, run `dashboard-origin` from the installed collector command prompt to update the tray icon and Start menu shortcut too. They can read the public address without access to the private data directory. Run `dashboard-origin --clear` to use the dashboard listener address again.

- Passkeys work only at this address. At any other address the dashboard offers the password with an authenticator app or a recovery code.
- Changing the host name makes existing passkeys unusable. Changing only the port keeps them.
- Without `dashboard-origin`, passkeys work only at `https://localhost`.

## Users and roles

| Role | Access |
| --- | --- |
| Administrator | Everything, including users, settings and [dashboard actions](dashboard-actions.md) |
| Viewer | Certificates, hosts and their own profile, including their own email alerts. No other changes |

Administrators manage users under **Settings**, **Users**, or on the command line.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/users-dark.png">
  <img alt="The Users page with an administrator and two viewers, their second steps and last sign-ins. One user has not completed the first sign-in." src="screenshots/users.png">
</picture>

The command line offers the same tasks, except for changing a role:

```sh
./FastACME.Collector dashboard-user add dana --role viewer --email dana@example.net
./FastACME.Collector dashboard-user list
./FastACME.Collector dashboard-user reset dana
./FastACME.Collector dashboard-user disable dana
./FastACME.Collector dashboard-user enable dana
./FastACME.Collector dashboard-user sign-out dana
./FastACME.Collector dashboard-user remove dana
```

- `add` and `reset` print a setup password as the only line of standard output. Pass it on over a private channel. The person completes the same first sign-in as above.
- `reset` removes the password, passkeys, authenticator app and recovery codes and signs the person out.
- `sign-out --all` ends every session.
- A change of the role signs the person out.
- One enabled administrator always remains. Administrators cannot change their own role or remove their own account in the dashboard.

Changes on the command line apply to the next request.

## Your profile

**Settings**, **My profile** shows your account and lets you change the email address and password, [choose the alerts](alerts.md#alerts-for-dashboard-users) that you receive by email, add, rename or remove passkeys, replace the authenticator app and create new recovery codes. It also lists the browsers that are signed in and the recent sign-ins and security changes.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/profile-dark.png">
  <img alt="The profile page with cards for the account, alerts, sessions, two-step sign-in and recent activity." src="screenshots/profile.png">
</picture>

- A sign-in lasts at most 12 hours and ends after 60 minutes without activity. A page that only refreshes itself does not count as activity. Restarting `serve` ends every sign-in.
- Security changes, user administration and [dashboard actions](dashboard-actions.md) other than renewals ask for the password or a passkey again when the last confirmation is older than 15 minutes.
- A new password signs out your other browsers. So does the first second step of an account.
- The last second step cannot be removed. Add another one first.
- The email address receives your alerts and messages about security changes to the account. It must be confirmed with a code first, which needs a [mail relay](alerts.md#set-up-alerts-in-the-dashboard). It is never used to sign in or to reset a password.

## Recover access

| Situation | Solution |
| --- | --- |
| The phone or passkey is lost | Sign in with the password and choose **Use a recovery code**, then add a new second step in the profile |
| A user has lost everything | An administrator resets the user |
| No administrator can sign in | Run `dashboard-key`, which resets `collector`, enables it and makes it an administrator |
| Passkeys stopped working after a change of the host name | Sign in with the password and an authenticator app or a recovery code, or reset the user |

## Protection against guessing

The answer to a failed sign-in does not show whether the username exists. The collector pauses repeated attempts:

| Counted by | Limit | Pause |
| --- | --- | --- |
| Client address (IPv6: `/64` network) | 5 failures in 10 minutes | 1 minute, doubling up to 15 minutes |
| Username, for passwords | 10 failures in an hour | 15 minutes, doubling up to 1 hour |
| Username, for codes | 10 failures in an hour | 15 minutes, doubling up to 1 hour |
| Client address (IPv6: `/64` network), for passkeys | 5 refused passkeys in 10 minutes | 1 minute, doubling up to 15 minutes |

A pause does not affect people who are already signed in. A passkey still signs in during a pause for passwords or codes, because only refused passkeys pause sign-in with a passkey. Five wrong codes in a row also end the sign-in that they belong to.

### fail2ban

On Linux, [fail2ban](https://github.com/fail2ban/fail2ban) can block an address in the firewall after repeated failures. The jail reads the systemd journal and blocks an address for one hour after 5 failures within 10 minutes. Each further ban lasts longer, up to a week. A ban covers one address, also for IPv6, while the pauses of the collector cover the whole `/64` network.

The [Debian package](deployment.md#debian-package) installs and enables the filter and the jail, and apt installs fail2ban as a recommended package. On Debian and Ubuntu, fail2ban also protects SSH by default. To leave it out, install the collector with `--no-install-recommends`.

For the tarball, install fail2ban and `python3-systemd`, then copy both files from inside the extracted directory:

```sh
sudo install -m 0644 deploy/fail2ban/filter.d/fastacme-collector.conf /etc/fail2ban/filter.d/
sudo install -m 0644 deploy/fail2ban/jail.d/fastacme-collector.conf /etc/fail2ban/jail.d/
sudo systemctl reload fail2ban
```

Check the jail and lift a ban with `fail2ban-client`:

```sh
sudo fail2ban-client status fastacme-collector
sudo fail2ban-client set fastacme-collector unbanip 10.8.0.20
```

The jail blocks TCP port 9443. If browsers connect to another port, or to exclude an address, add `/etc/fail2ban/jail.d/fastacme-collector.local`:

```ini
[fastacme-collector]
port = 443
ignoreip = 127.0.0.1/8 ::1 10.8.0.10
```

## Behind a reverse proxy

The proxy must serve the dashboard over HTTPS and pass the `Host` header unchanged. Otherwise the origin of a form post does not match and the collector answers `403`.

Without further settings, every request seems to come from the proxy, so pauses and bans would affect everyone. Name the proxy so that the collector uses the client address that it reports:

```sh
./FastACME.Collector serve --trusted-proxy 127.0.0.1
```

The collector then reads the last address of the `X-Forwarded-For` header on requests from that proxy and ignores the header on all others. The option requires password mode. The proxy must append the address of its client to the header, or replace the header. A fail2ban ban takes effect only on the host that clients connect to, so a proxy on another machine needs its own jail.

## Logs

Sign-in entries begin with `auth:`. They contain the client address and the name of an existing account or `-`, never a password, a code or another typed value.

```text
auth: success client=10.8.0.20 method=passkey user=collector
auth: failure client=10.8.0.20 reason=password user=-
auth: change client=10.8.0.20 user=collector event=user-added target=dana
```

The method is `password`, `setup-password`, `setup-link`, `code`, `recovery`, `passkey` or `setup`. The reason is `password`, `code`, `recovery`, `passkey` or `throttled`. Sign-in entries have their own limits of 20 lines a minute for each address and 600 in total, so other entries cannot crowd them out.

## Stored data

Accounts are in the `accounts` folder of the data directory, one private file for each user. Include the folder in [backups](deployment.md#state-and-recovery) and protect them like the collector keys.

- Passwords are stored as PBKDF2-HMAC-SHA256 hashes with 600,000 iterations and a random salt. Setup passwords and recovery codes are random and stored as SHA-256 digests, as is the key of the latest setup link.
- The authenticator app secret must be readable to check codes. It relies on the permissions of the folder.
- For passkeys, only the public key is stored.
- Sessions exist only in the memory of `serve`.

A damaged account file affects only its user. `dashboard-user list` names it. Restore it from a backup, or remove the user and add it again.

## Coming from Collector 1.3.0

The upgrade turns the existing dashboard password into the setup password of the user `collector`. Sign in with it once at the new sign-in page and complete the [first sign-in](#set-up-the-first-administrator). If the password is lost, run `dashboard-key`.

- HTTP Basic authentication no longer works. Scripts should use the [read API](api.md) instead.
- Local mode is unchanged and needs no account.
- After a return to an earlier version, run its `dashboard-key` and `dashboard-auth` commands again.
