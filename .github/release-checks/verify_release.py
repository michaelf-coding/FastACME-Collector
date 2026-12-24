"""Check the ref, the project's stated support policy and the package lock files before building a release."""
import json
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


def verify_locks(root: Path) -> None:
    """NuGet creates a missing lock file even in locked mode, so every project needs a committed one."""
    projects = sorted(project for folder in ("src", "tests") for project in (root / folder).glob("*/*.csproj"))
    if not projects:
        raise ValueError(f"No projects found in {root}.")
    for project in projects:
        lock = project.with_name("packages.lock.json")
        if not lock.is_file():
            raise ValueError(f"{lock.relative_to(root)} is missing. Run dotnet restore and commit it.")
        targets = json.loads(lock.read_text(encoding="utf-8"))["dependencies"]
        for platform in ("linux-x64", "win-x64"):
            if not any(target.endswith("/" + platform) for target in targets):
                raise ValueError(f"{lock.relative_to(root)} does not cover {platform}.")


if __name__ == "__main__":
    try:
        verify(os.environ["RELEASE_TAG"], os.environ["GITHUB_REF"],
               Path("SECURITY.md").read_text(encoding="utf-8"))
        verify_locks(Path.cwd())
    except ValueError as error:
        raise SystemExit(str(error)) from error
