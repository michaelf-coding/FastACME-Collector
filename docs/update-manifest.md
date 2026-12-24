# Update manifest

Every stable release of FastACME and FastACME Collector carries `update-manifest.json` and `update-manifest.json.sig`. The manifest lists the installable files of the release with their digests and states how an installed copy may update to it. A program trusts a release only through this signature.

## Signature

`update-manifest.json.sig` is an ECDSA signature over the exact bytes of `update-manifest.json`, with curve P-256 and SHA-256, in DER encoding. Two release keys are compiled into both programs: the current key and its replacement. Either one is accepted. The private keys are not stored on GitHub, and the release workflow cannot use them.

| Key | SHA-256 of the public key (SPKI, DER) |
| --- | --- |
| Current | `fb204c97907f2c77a0fcd829ddb4b483285fa2e9be1505d108af311b3d9c5e8a` |
| Replacement | `cfcea244142bf6866bb2e232bf9bbb9b2ea720a0ba298076f89c71f346f07cea` |

The current key is:

```text
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAv9BbyK8sIysGKx3OjNjveRhGnyU
DB6ffbYICdBkTfJvzce+tcAezPWN66KGD6kVlT30dKjVppq/L4as2+Wvbg==
-----END PUBLIC KEY-----
```

Save it as `release.pub` to check a manifest by hand.

```sh
openssl dgst -sha256 -verify release.pub -signature update-manifest.json.sig update-manifest.json
```

## Fields

The file is UTF-8 JSON of at most 256 KiB. Readers ignore unknown properties and refuse duplicate ones. Versions have the form `major.minor.patch` without leading zeros. Prereleases have no manifest.

| Field | Meaning |
| --- | --- |
| `v` | Format version, `1`. A reader refuses any other value. |
| `product` | `fastacme` or `fastacme-collector` |
| `version` | Version of the release |
| `published` | Time the manifest was written, in UTC, such as `2027-01-20T12:00:00Z` |
| `notes` | Address of the release page. It must match the product and the version. |
| `security` | `true` for a release that fixes a security problem |
| `oneClick` | `false` when the release needs manual steps. Programs then refer to the release notes and do not install it. |
| `rollbackSafe` | `false` when the previous version cannot read data written by this release |
| `minUpdateFrom` | Oldest installed version that may update directly |
| `requires` | Oldest version of the other product that works with this release, by product name. It can be empty. |
| `files` | Installable files, at most 500 |

Each entry in `files` has these fields.

| Field | Meaning |
| --- | --- |
| `name` | Name of the release asset. ASCII letters, digits, `.`, `-` and `_` only. |
| `kind` | `pluggable`, `trimmed` or `plugin` for FastACME; `archive`, `deb` or `installer` for Collector |
| `rid` | .NET runtime identifier. Absent for plugins and the Debian package. |
| `plugin` | Plugin name. Present for plugins only. |
| `size` | Size in bytes, at most 512 MiB |
| `sha256` | SHA-256 of the file in lowercase hexadecimal |

## Publish a release

Before cutting a new stable line, check the [upgrade workflow](../.github/workflows/package-upgrade.yml). Pin the last published stable Windows installer and Debian package by filename and SHA-256 from its verified manifest. On fresh hosted runners, both upgrades must retain the existing data directory, client IDs, TLS identity and optional API state after restarting the services. Keep the fresh installation and candidate reinstall tests too.

1. Add `docs/release-notes/<version>.json` next to the release notes. It needs all five policy fields. The release workflow stops without it.

   Enable one-click installation only after checking the shipped updater, the installation path and the saved data. The Collector updater restores the previous package if startup fails. It requires both flags below and an eligible installed version. Test that version’s readers against populated queues and alert data. The FastACME client can allow installation with rollback disabled. Its confirmation then warns users to keep a backup.

   ```json
   {
     "security": false,
     "oneClick": true,
     "rollbackSafe": true,
     "minUpdateFrom": "1.4.0",
     "requires": { "fastacme": "2.6.0" }
   }
   ```

2. For a stable release, confirm the release line in `SECURITY.md` and keep the other supported lines until their support changes. Push the version tag and approve the `release` environment. If starting a manual run, use the same tag for the workflow ref and input, for example `gh workflow run release.yml --ref v1.4.0 -f tag=v1.4.0`. The workflow builds and attests the files, writes the manifest and creates a **draft** release.
   The workflow signs the Windows programs, the installer and its uninstaller when the `signing` environment has an Azure Artifact Signing account, and otherwise adds a warning to the run. Set it up as described for [FastACME](https://github.com/michaelf-coding/FastACME/blob/main/CONTRIBUTING.md#code-signing), with a separate federated credential for this repository.
3. Verify the attestation of `update-manifest.json` against the release tag, sign the file with the release key and add `update-manifest.json.sig` to the draft.
4. Publish the draft as the latest release. Programs read the manifest of the latest release only.

To build a version again, delete its draft first. The files change with every build, so an existing signature does not fit the new manifest.
