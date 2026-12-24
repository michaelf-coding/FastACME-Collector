#!/usr/bin/env python3
"""Write update-manifest.json for the files of one release.

Usage: update_manifest.py PRODUCT VERSION FOLDER POLICY

FOLDER holds the release files. POLICY is the JSON file that states how installed
copies may update to this release. The manifest is written to FOLDER.
Keep this file identical in FastACME and FastACME-Collector.
"""
import datetime
import hashlib
import json
import os
import re
import sys

MANIFEST = "update-manifest.json"
VERSION = re.compile(r"(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})")
RIDS = ("win-x64", "win-x86", "win-arm64", "linux-x64", "linux-arm64")
REPOSITORIES = {"fastacme": "FastACME", "fastacme-collector": "FastACME-Collector"}


class ManifestError(Exception):
    pass


def patterns(product, version):
    """File name patterns, with the kind of each file. None marks files left out of the manifest."""
    v = re.escape(version)
    rid = "(?P<rid>" + "|".join(RIDS) + ")"
    ignored = [(r"SHA256SUMS\.txt", None)]
    if product == "fastacme":
        return ignored + [
            (rf"FastACME\.v{v}\.{rid}\.pluggable\.zip", "pluggable"),
            (rf"FastACME\.v{v}\.{rid}\.trimmed\.zip", "trimmed"),
            (rf"(?P<plugin>plugin(\.[a-z0-9]+)+)\.v{v}\.zip", "plugin"),
            (rf"FastACME\.{v}\.nupkg", None),
            (rf"FastACME\.v{v}\.(win-x64|win-arm64)-setup\.exe", None),
        ]
    return ignored + [
        (rf"FastACME-Collector\.v{v}\.(?P<rid>linux-x64)\.tar\.gz", "archive"),
        (rf"FastACME-Collector\.v{v}\.(?P<rid>win-x64)\.zip", "archive"),
        (rf"fastacme-collector_{v}_amd64\.deb", "deb"),
        (rf"FastACME-Collector\.v{v}\.win-x64-setup\.exe", "installer"),
    ]


def required(product):
    """The files every release of the product has, as (kind, rid)."""
    if product == "fastacme":
        return {(kind, rid) for kind in ("pluggable", "trimmed") for rid in RIDS}
    return {("archive", "linux-x64"), ("archive", "win-x64")}


def read_policy(path, product, version):
    with open(path, encoding="utf-8") as stream:
        policy = json.load(stream)
    expected = {"security": bool, "oneClick": bool, "rollbackSafe": bool, "minUpdateFrom": str, "requires": dict}
    if not isinstance(policy, dict) or set(policy) != set(expected):
        raise ManifestError(f"{path} must contain exactly: {', '.join(expected)}")
    for name, kind in expected.items():
        if type(policy[name]) is not kind:
            raise ManifestError(f"{path}: {name} has the wrong type")
    if not VERSION.fullmatch(policy["minUpdateFrom"]):
        raise ManifestError(f"{path}: minUpdateFrom is not a version")
    if parts(policy["minUpdateFrom"]) >= parts(version):
        raise ManifestError(f"{path}: minUpdateFrom must be older than the release")
    # The package updater restores the previous version if startup fails. It must
    # be able to read any data the candidate wrote before the failure.
    if product == "fastacme-collector":
        if policy["oneClick"] and not policy["rollbackSafe"]:
            raise ManifestError(f"{path}: Collector one-click updates require rollbackSafe.")
        if (parts(policy["minUpdateFrom"]) < (1, 4, 0) < parts(version)
                and (policy["oneClick"] or policy["rollbackSafe"])):
            raise ManifestError(f"{path}: the first supported package upgrade starts at Collector 1.4.0.")
    for name, value in policy["requires"].items():
        if name not in REPOSITORIES or not isinstance(value, str) or not VERSION.fullmatch(value):
            raise ManifestError(f"{path}: requires has an unknown product or an invalid version")
    return policy


def parts(version):
    return tuple(int(part) for part in version.split("."))


def describe(folder, name, product, version):
    for pattern, kind in patterns(product, version):
        match = re.fullmatch(pattern, name)
        if not match:
            continue
        if kind is None:
            return None
        path = os.path.join(folder, name)
        with open(path, "rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        entry = {"name": name, "kind": kind}
        entry.update({key: value for key, value in match.groupdict().items() if value})
        entry.update(size=os.path.getsize(path), sha256=digest)
        return entry
    raise ManifestError(f"Unexpected release file: {name}")


def build(product, version, folder, policy, published):
    if product not in REPOSITORIES:
        raise ManifestError(f"Unknown product: {product}")
    if not VERSION.fullmatch(version):
        raise ManifestError(f"Not a stable version: {version}")
    names = sorted(name for name in os.listdir(folder) if name != MANIFEST)
    files = [entry for name in names if (entry := describe(folder, name, product, version))]
    missing = required(product) - {(entry["kind"], entry.get("rid")) for entry in files}
    if missing:
        raise ManifestError("Missing release files: " + ", ".join(sorted(f"{rid} {kind}" for kind, rid in missing)))
    return {
        "v": 1,
        "product": product,
        "version": version,
        "published": published.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notes": f"https://github.com/michaelf-coding/{REPOSITORIES[product]}/releases/tag/v{version}",
        **read_policy(policy, product, version),
        "files": files,
    }


def main(arguments):
    if len(arguments) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    product, version, folder, policy = arguments
    try:
        manifest = build(product, version, folder, policy, datetime.datetime.now(datetime.timezone.utc))
    except (ManifestError, OSError, ValueError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    with open(os.path.join(folder, MANIFEST), "w", encoding="utf-8", newline="\n") as stream:
        json.dump(manifest, stream, indent=2)
        stream.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
