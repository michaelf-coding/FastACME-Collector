#!/usr/bin/env python3
"""Test how an installed collector updates itself, with real packages and the installed services.

Usage: test_update.py build
       test_update.py run

build creates packages of three versions that trust a temporary release key. It changes
UpdateManifest.cs, so use a disposable copy of the repository. run installs the oldest version
and updates it from a local stand-in for github.com. It needs root or administrator rights,
installs a certificate authority and deletes the collector data at the end, so run it only on a
disposable machine such as a CI runner.
"""
import base64
import contextlib
import http.server
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "out" / "update-test"
KEY, CERTIFICATE, CERTIFICATE_KEY = WORK / "release.key", WORK / "github.crt", WORK / "github.key"
WINDOWS = os.name == "nt"
# The package of the broken release contains the program of the version before it.
OLD, NEW, BROKEN = "90.0.0", "90.1.0", "90.2.0"
ADDRESS = "127.0.0.9"
# The values of UpdateOutcome in PackageInstallation.cs.
OUTCOMES = ("running", "updated", "refused", "restored", "rolled back", "broken")

if WINDOWS:
    PROGRAM = Path(os.environ["ProgramFiles"]) / "FastACME-Collector"
    COLLECTOR = PROGRAM / "FastACME.Collector.exe"
    COMMAND = [str(COLLECTOR)]
    HOME = PROGRAM / "updates"
    DATA = Path(os.environ["ProgramData"]) / "FastACME-Collector"
    HOSTS = Path(os.environ["SystemRoot"]) / "System32" / "drivers" / "etc" / "hosts"
else:
    PROGRAM = Path("/opt/fastacme-collector")
    COLLECTOR = PROGRAM / "FastACME.Collector"
    COMMAND = ["fastacme-collector"]
    HOME = Path("/var/lib/fastacme-collector-update")
    DATA = Path("/var/lib/fastacme-collector")
    HOSTS = Path("/etc/hosts")
    AUTHORITY = Path("/usr/local/share/ca-certificates/fastacme-collector-test.crt")

UPDATE_SERVICE = "FastACMECollectorUpdate" if WINDOWS else "fastacme-collector-update.service"
RECOVERY = "FastACME Collector update recovery" if WINDOWS else "fastacme-collector-update-recovery.service"


def run(*command, check=True, **options):
    print("> " + " ".join(str(part) for part in command), flush=True)
    result = subprocess.run([str(part) for part in command], text=True, encoding="utf-8", errors="replace",
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **options)
    if check and result.returncode != 0:
        print(result.stdout)
        raise SystemExit(f"{command[0]} returned {result.returncode}.")
    return result


def check(condition, name):
    if not condition:
        raise AssertionError(name)
    print(f"PASS {name}", flush=True)


def eventually(condition, name, seconds=60):
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(name)
        time.sleep(0.25)
    print(f"PASS {name}", flush=True)


def package(version):
    return f"FastACME-Collector.v{version}.win-x64-setup.exe" if WINDOWS else f"fastacme-collector_{version}_amd64.deb"


def create_key(*sources):
    """Creates a release key in an empty work folder and adds it to copies of UpdateManifest.cs."""
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", KEY)
    public = WORK / "release.der"
    run("openssl", "pkey", "-in", KEY, "-pubout", "-outform", "DER", "-out", public)
    encoded = base64.b64encode(public.read_bytes()).decode()
    for source in sources:
        change(source, r'(?<=ReleaseKeys =)(\s*\[\s*")[^"]+', lambda match: match[1] + encoded)


def change(source, pattern, replacement):
    text, changed = re.subn(pattern, replacement, source.read_text(encoding="utf-8"), count=1)
    check(changed == 1, f"changed {source.name} for the test")
    source.write_text(text, encoding="utf-8")


def sign(manifest):
    run("openssl", "dgst", "-sha256", "-sign", KEY, "-out", f"{manifest}.sig", manifest)


def build():
    create_key(ROOT / "src" / "FastACME.Collector" / "Updates" / "UpdateManifest.cs")
    policy = WORK / "policy.json"
    policy.write_text(json.dumps({"security": False, "oneClick": True, "rollbackSafe": True, "minUpdateFrom": "89.0.0", "requires": {}}))
    runtime = "win-x64" if WINDOWS else "linux-x64"
    for version in (OLD, NEW, BROKEN):
        program = WORK / f"program-{NEW if version == BROKEN else version}"
        if version != BROKEN:
            for project in ("FastACME.Collector.Tray", "FastACME.Collector") if WINDOWS else ("FastACME.Collector",):
                run("dotnet", "publish", ROOT / "src" / project, "-c", "Release", "-r", runtime, "--self-contained", "true",
                    "-o", program, f"-p:Version={version}", "-p:DebugType=None", "-p:DebugSymbols=false")
        release = WORK / f"v{version}"
        if WINDOWS:
            run("pwsh", "-File", ROOT / "packaging" / "windows" / "build.ps1", "-Source", program, "-Version", version, "-Output", release)
        else:
            run("sh", ROOT / "packaging" / "debian" / "build.sh", program, version, release)
        # Every release has these files. They are not used here.
        for name in (f"FastACME-Collector.v{version}.linux-x64.tar.gz", f"FastACME-Collector.v{version}.win-x64.zip"):
            (release / name).write_bytes(b"test")
        run(sys.executable, ROOT / ".github" / "scripts" / "update_manifest.py", "fastacme-collector", version, release, policy)
        sign(release / "update-manifest.json")
    print("Built " + ", ".join(package(version) for version in (OLD, NEW, BROKEN)))


class GitHub(http.server.BaseHTTPRequestHandler):
    """Serves the release files of one product under the addresses of github.com."""
    latest = OLD
    releases = "/michaelf-coding/FastACME-Collector/releases/"

    def do_GET(self):
        path = self.path.removeprefix(self.releases)
        match = re.fullmatch(r"(?:latest/download|download/(v[0-9.]+))/([A-Za-z0-9._-]+)", path) if path != self.path else None
        file = WORK / (match[1] or f"v{self.latest}") / match[2] if match else None
        if file is None or not file.is_file():
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(file.stat().st_size))
        self.end_headers()
        with open(file, "rb") as stream:
            shutil.copyfileobj(stream, self.wfile)

    def log_message(self, format, *arguments):
        print(f"  github.com: {format % arguments}", flush=True)


def trust(install):
    if WINDOWS:
        run("certutil", *(("-addstore", "-f", "Root", CERTIFICATE) if install else ("-delstore", "Root", "github.com")), check=install)
        return
    if install:
        shutil.copyfile(CERTIFICATE, AUTHORITY)
    else:
        AUTHORITY.unlink(missing_ok=True)
    run("update-ca-certificates", *(() if install else ("--fresh",)))


def service_running():
    if WINDOWS:
        return "RUNNING" in run_quiet("sc.exe", "query", "FastACMECollector").stdout
    return run_quiet("systemctl", "is-active", "--quiet", "fastacme-collector.service").returncode == 0


def run_quiet(*command):
    return subprocess.run([str(part) for part in command], text=True, encoding="utf-8", errors="replace",
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def read(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def result():
    return read(HOME / "result.json")


def wait_for(outcome, previous, name):
    """Waits for the result of a request that is newer than the previous one."""
    eventually(lambda: result() not in ({}, previous) and result().get("outcome", 0) != 0, f"{name} finishes", 300)
    print("  " + run(*COMMAND, "update", "--status").stdout.strip())
    check(OUTCOMES[result()["outcome"]] == outcome, f"{name} has the result: {outcome}")


def installed(version, when):
    check(run(COLLECTOR, "--version").stdout.strip() == version, f"version {version} is installed {when}")
    eventually(lambda: service_running() and read(DATA / "state" / "running.json").get("version") == version,
               f"the service runs version {version}")
    check(not (HOME / "in-progress.json").exists(), "no update is in progress")


def update_as_service():
    """Requests an update with the rights of the collector service, as the dashboard does."""
    if not WINDOWS:
        # The command changes to the service account.
        return run(*COMMAND, "update", "--yes", check=False).returncode
    task = "FastACME Collector update test"
    run("schtasks", "/create", "/f", "/tn", task, "/sc", "once", "/st", "00:00", "/ru", "NT SERVICE\\FastACMECollector",
        "/tr", f'"{COLLECTOR}" update --yes --data "{DATA}"')
    run("schtasks", "/run", "/tn", task)
    return None


def interrupt():
    """Ends the update service and the installation that it started, as a power failure would."""
    if WINDOWS:
        run("pwsh", "-Command", "Get-Process | Where-Object { $_.Path -like '*\\FastACME-Collector\\updates\\*' -or "
            "$_.Name -like 'FastACME-Collector.v*' } | Stop-Process -Force")
    else:
        run("systemctl", "kill", "--signal=KILL", UPDATE_SERVICE)


def recover():
    """Starts what the system starts after a restart."""
    if WINDOWS:
        run("schtasks", "/run", "/tn", RECOVERY)
    else:
        run("systemctl", "start", RECOVERY)


def test():
    print("== Install")
    source = WORK / f"v{OLD}" / package(OLD)
    if WINDOWS:
        run(source, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
        # Setup sets this variable for new prompts, not for this process.
        os.environ["FASTACME_COLLECTOR_DATA"] = str(DATA)
    else:
        run("apt-get", "install", "-y", "--no-install-recommends", source)
    installed(OLD, "at the start")
    identity = read(DATA / "state" / "identity.json")
    check(bool(identity), "the collector has an identity")
    check("No update" in run(*COMMAND, "update", "--status").stdout, "status before the first update")
    check("latest release" in run(*COMMAND, "update", "--yes").stdout, "no update without a newer release")

    print("== Interrupted update")
    GitHub.latest = NEW
    before = result()
    command = subprocess.Popen([*COMMAND, "update", "--yes"], stdin=subprocess.DEVNULL)
    eventually((HOME / "in-progress.json").exists, "the installation starts", 120)
    time.sleep(1)
    interrupt()
    check((HOME / "in-progress.json").exists(), "the update was interrupted")
    recover()
    wait_for("restored", before, "the recovery")
    command.wait(60)
    installed(OLD, "after the interruption")
    check(read(DATA / "state" / "identity.json") == identity, "the identity is still the same")

    print("== Update")
    before = result()
    code = update_as_service()
    wait_for("updated", before, "the update")
    check(code in (0, None), "the command succeeds")
    installed(NEW, "after the update")
    check(read(DATA / "state" / "identity.json") == identity, "the identity is kept")

    print("== Release that does not work")
    GitHub.latest = BROKEN
    before = result()
    run(*COMMAND, "update", "--yes", check=False)
    wait_for("restored", before, "the failed update")
    installed(NEW, "after the failed update")

    print("== Rollback")
    before = result()
    run(*COMMAND, "update", "--rollback", "--yes")
    wait_for("rolled back", before, "the rollback")
    installed(OLD, "after the rollback")
    check(run(*COMMAND, "update", "--rollback", "--yes", check=False).returncode != 0, "a second rollback is refused")


def show_logs():
    if WINDOWS:
        for log in (HOME / "update.log", HOME / "setup.log", DATA / "logs" / "collector.log"):
            if log.is_file():
                print(f"== {log}")
                print("\n".join(log.read_text(encoding="utf-8", errors="replace").splitlines()[-60:]))
    else:
        print(run_quiet("journalctl", "--no-pager", "-n", "120", "-u", UPDATE_SERVICE, "-u", RECOVERY,
                        "-u", "fastacme-collector.service").stdout)


def remove():
    if WINDOWS:
        run(PROGRAM / "unins000.exe", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
        eventually(lambda: not PROGRAM.exists(), "the program folder is removed")
        check(run_quiet("sc.exe", "query", UPDATE_SERVICE).returncode != 0, "the update service is removed")
        run("takeown", "/f", DATA, "/a", "/r", "/d", "y")
        run("icacls", DATA, "/reset", "/t", "/c", "/q")
        shutil.rmtree(DATA)
    else:
        run("apt-get", "purge", "-y", "fastacme-collector")
        check(not PROGRAM.exists() and not HOME.exists() and not DATA.exists(), "every file is removed")


@contextlib.contextmanager
def stand_in():
    """Answers for github.com on this machine with a certificate that the machine trusts."""
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
        "-subj", "/CN=github.com", "-addext", "subjectAltName=DNS:github.com", "-keyout", CERTIFICATE_KEY, "-out", CERTIFICATE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTIFICATE, CERTIFICATE_KEY)
    server = http.server.ThreadingHTTPServer((ADDRESS, 443), GitHub)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    hosts = HOSTS.read_bytes()
    try:
        trust(True)
        with open(HOSTS, "ab") as stream:
            stream.write(f"\n{ADDRESS} github.com\n".encode())
        yield
    finally:
        with open(HOSTS, "wb") as stream:
            stream.write(hosts)
        trust(False)


def main():
    if PROGRAM.exists() or DATA.exists():
        raise SystemExit("A collector is already installed on this machine.")
    if not (WORK / f"v{BROKEN}" / "update-manifest.json.sig").is_file():
        raise SystemExit("Run the build command first.")
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    with stand_in():
        try:
            test()
            print("== Remove")
            remove()
        except BaseException as error:
            print(f"FAIL {error}", flush=True)
            show_logs()
            raise
    print("All checks passed.")


if __name__ == "__main__":
    if sys.argv[1:] == ["build"]:
        build()
    elif sys.argv[1:] == ["run"]:
        main()
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
