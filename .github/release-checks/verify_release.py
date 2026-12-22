"""Check the ref and the project's stated support policy before building a release."""
import os
import re
from pathlib import Path


def verify(tag: str, ref: str, policy: str) -> None:
    match = re.fullmatch(r"v([0-9]+\.[0-9]+)\.[0-9]+(?:-([0-9A-Za-z.-]+))?", tag)
    if not match:
        raise ValueError(f"Invalid release tag {tag!r}.")
    if ref != f"refs/tags/{tag}":
        raise ValueError(f"Select refs/tags/{tag} when starting a release. The workflow is running on {ref}.")
    train, prerelease = match.groups()
    if not prerelease:
        rows = [[cell.strip() for cell in line.strip().strip("|").split("|")]
                for line in policy.splitlines() if line.startswith("|")]
        if [f"{train}.x", "Yes"] not in rows:
            raise ValueError(f"Confirm support for {train}.x in SECURITY.md before publishing {tag}.")


if __name__ == "__main__":
    try:
        verify(os.environ["RELEASE_TAG"], os.environ["GITHUB_REF"],
               Path("SECURITY.md").read_text(encoding="utf-8"))
    except ValueError as error:
        raise SystemExit(str(error)) from error
