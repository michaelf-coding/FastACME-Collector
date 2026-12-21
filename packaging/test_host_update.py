#!/usr/bin/env python3
"""Test how the collector updates FastACME on a host, with real builds and the reporter service.

Usage: test_host_update.py build FASTACME
       test_host_update.py run

build publishes this collector and three versions of FastACME from the repository in the folder
FASTACME, with a temporary release key and short waiting times. It changes source files in both
repositories, so use disposable copies. run installs the oldest FastACME version with its reporter
service, pairs it with the collector and updates it from a local stand-in for github.com. It needs
root or administrator rights and changes the machine, so run it only on a disposable machine such
as a CI runner.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import test_update
from test_update import BROKEN, NEW, OLD, ROOT, WINDOWS, WORK, change, check, create_key, eventually, run, run_quiet, sign, stand_in

RUNTIME = "win-x64" if WINDOWS else "linux-x64"
SUFFIX = ".exe" if WINDOWS else ""
COLLECTOR = WORK / "collector" / f"FastACME.Collector{SUFFIX}"
DATA = WORK / "data"
PASSPHRASE = "correct horse battery"
PORT = "7555"

if WINDOWS:
    PROGRAM = Path(os.environ["ProgramFiles"]) / "FastACME"
    STATE = Path(os.environ["ProgramData"]) / "FastACME-Reporter"
else:
    # Hosted runners make /opt writable for every user, which the service installation refuses.
    PROGRAM = Path("/srv/fastacme")
    STATE = Path("/var/lib/fastacme-reporter")
WACS = PROGRAM / f"wacs{SUFFIX}"


def archive(version):
    return f"FastACME.v{version}.{RUNTIME}.trimmed.zip"


def build(fastacme):
    library = fastacme / "src" / "main.lib"
    create_key(ROOT / "src" / "FastACME.Collector" / "Updates" / "UpdateManifest.cs", library / "Updates" / "UpdateManifest.cs")
    # The host polls every few minutes and starts one update every 10 minutes.
    change(library / "Collector" / "Management.cs", r"(TimeSpan PollInterval =>) [^;]+;", r"\1 TimeSpan.FromSeconds(3);")
    change(library / "Collector" / "RenewalLimits.cs", r"(TimeSpan AttemptSpacing =) [^;]+;", r"\1 TimeSpan.FromSeconds(1);")
    run("dotnet", "publish", ROOT / "src" / "FastACME.Collector", "-c", "Release", "-r", RUNTIME, "--self-contained", "true",
        "-o", COLLECTOR.parent, "-p:DebugType=None", "-p:DebugSymbols=false")
    for version in (OLD, NEW, BROKEN):
        # The archive of the broken release contains the program of the version before it.
        program = WORK / f"program-{NEW if version == BROKEN else version}"
        if version != BROKEN:
            run("dotnet", "publish", fastacme / "src" / "main" / "wacs.csproj", "-c", "ReleaseTrimmed", "-r", RUNTIME,
                "--self-contained", "true", "-o", program, f"-p:Version={version}", f"-p:AssemblyVersion={version}.0",
                f"-p:FileVersion={version}.0", "-p:WarningLevel=0")
        release = WORK / f"v{version}"
        release.mkdir()
        file = release / archive(version)
        with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as target:
            target.write(program / WACS.name, WACS.name)
            target.write(program / ("settings.json" if WINDOWS else "settings.linux.json"), "settings_default.json")
            target.writestr("version.txt", f"FastACME v{version} ({RUNTIME}, ReleaseTrimmed, test)\n")
            for path in (fastacme / "dist").rglob("*"):
                if path.is_file():
                    target.write(path, path.relative_to(fastacme / "dist").as_posix())
        manifest = release / "update-manifest.json"
        manifest.write_text(json.dumps({
            "v": 1, "product": "fastacme", "version": version, "published": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "notes": f"https://github.com/michaelf-coding/FastACME/releases/tag/v{version}", "security": False, "oneClick": True,
            "rollbackSafe": True, "minUpdateFrom": OLD, "requires": {},
            "files": [{"name": file.name, "kind": "trimmed", "rid": RUNTIME, "size": file.stat().st_size,
                       "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}]}), encoding="utf-8")
        sign(manifest)


def answer(program, *arguments, lines):
    """Runs a command that reads its answers from standard input. The answers are not printed."""
    print("> " + " ".join([Path(program).name, *arguments]), flush=True)
    result = subprocess.run([str(program), *arguments], input="\n".join(lines) + "\n", text=True, encoding="utf-8",
                            errors="replace", stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        print(result.stdout)
        raise AssertionError(f"{arguments[0]} returned {result.returncode}")
    return result.stdout


def collector(*arguments, lines=()):
    return answer(COLLECTOR, *arguments, "--data", str(DATA), lines=lines)


def reporter_running():
    if WINDOWS:
        return "RUNNING" in run_quiet("sc.exe", "query", "FastACMEReporter").stdout
    return run_quiet("systemctl", "is-active", "--quiet", "fastacme-reporter.service").returncode == 0


def installed(version, when):
    check(f"Software version {version} " in run(WACS, "--version").stdout, f"version {version} is installed {when}")
    eventually(reporter_running, "the reporter service runs")
    check(not (PROGRAM / "update-in-progress.json").exists(), "no update is in progress")


def request(client, action, expected, version):
    """Queues a request and waits for the result and the version that the host reports afterwards."""
    print(collector("command", action, client, lines=[PASSPHRASE]).strip())
    shown = ""

    def finished():
        nonlocal shown
        shown = run_quiet(COLLECTOR, "show", client, "--data", DATA).stdout
        return expected in shown.splitlines()[-1] and f"{version}" in shown
    try:
        eventually(finished, f"{action} ends with: {expected}", 180)
    except AssertionError:
        print(shown)
        raise


def test():
    print("== Pair")
    collector("init", "--port", PORT, "--name", "localhost")
    key = next(word for word in collector("manage-key", lines=[PASSPHRASE, PASSPHRASE]).split() if word.startswith("fam1."))
    token = next(line for line in collector("key").splitlines() if line.startswith("fac1."))
    client = token.split(".")[2]
    with open(WORK / "collector.log", "w", encoding="utf-8") as log:
        server = subprocess.Popen([str(COLLECTOR), "serve", "--data", str(DATA)], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    try:
        with zipfile.ZipFile(WORK / f"v{OLD}" / archive(OLD)) as source:
            source.extractall(PROGRAM)
        if not WINDOWS:
            WACS.chmod(0o755)
        time.sleep(5)
        answer(WACS, "--collector", "setup", lines=["127.0.0.1", PORT, token, "n"])
        # The key, its fingerprint, renewals, updates, new major versions and the polling interval.
        answer(WACS, "--collector", "manage", lines=[key, "y", "n", "y", "n", ""])
        run(WACS, "--collector", "install")
        installed(OLD, "at the start")
        # The manifest of the collector is not available here, so the check reports a failure for it.
        test_update.GitHub.latest = NEW
        print(run(COLLECTOR, "update-check", "--data", DATA, check=False).stdout)
        eventually(lambda: "update" in run_quiet(COLLECTOR, "show", client, "--data", DATA).stdout, "the host allows updates")

        print("== Update")
        request(client, "update", "applied (updated)", NEW)
        installed(NEW, "after the update")

        print("== Rollback")
        request(client, "rollback", "applied (restored)", OLD)
        installed(OLD, "after the rollback")

        print("== Release that does not work")
        test_update.GitHub.latest = BROKEN
        run(COLLECTOR, "update-check", "--data", DATA, check=False)
        request(client, "update", "failed (update-failed)", OLD)
        installed(OLD, "after the failed update")
    finally:
        server.kill()
        server.wait()


def show_logs():
    for log in (WORK / "collector.log", STATE / "reporter.log"):
        if log.is_file():
            print(f"== {log}")
            print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-80:]))
    logs = Path(os.environ["ProgramData"]) / "FastACME" if WINDOWS else Path("/var/log/fastacme")
    for log in sorted(logs.rglob("*.txt")) if logs.is_dir() else ():
        print(f"== {log}")
        print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-80:]))
    if not WINDOWS:
        print(run_quiet("journalctl", "--no-pager", "-n", "120", "-u", "fastacme-reporter.service", "-u", "fastacme-action.service",
                        "-u", "fastacme-action.path").stdout)


def main():
    if PROGRAM.exists() or STATE.exists():
        raise SystemExit("FastACME is already installed on this machine.")
    if not (WORK / f"v{BROKEN}" / "update-manifest.json.sig").is_file():
        raise SystemExit("Run the build command first.")
    test_update.GitHub.releases = "/michaelf-coding/FastACME/releases/"
    shutil.rmtree(DATA, ignore_errors=True)
    with stand_in():
        try:
            test()
        except BaseException as error:
            print(f"FAIL {error}", flush=True)
            show_logs()
            raise
        finally:
            if WACS.exists():
                run(WACS, "--collector", "uninstall", check=False)
    print("All checks passed.")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "build":
        build(Path(sys.argv[2]).resolve())
    elif sys.argv[1:] == ["run"]:
        main()
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
