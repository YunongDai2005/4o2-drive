#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Smoke tests must execute the exact native archive on the release runner.
host=$(rustc -vV | awk '/^host: / {sub(/\r$/, ""); print $2}')
target=${TARGET:-$host}
if [[ -z "$host" || "$host" != "$target" ]]; then
    echo "Package $target on a matching Rust host (found $host)." >&2
    exit 1
fi
python=${PYTHON:-python3}
# Stripping symbols still leaves paths in panic messages. Use native paths
# (including on Git Bash) and one encoded argument per flag, even with spaces.
home=$("$python" -c 'from pathlib import Path; print(Path.home(), end="")')
repo=$("$python" -c 'from pathlib import Path; print(Path.cwd(), end="")')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$home=~"$'\x1f'"--remap-path-prefix=$repo=."
export CARGO_PROFILE_RELEASE_STRIP=true
cargo build --release --locked --target "$target"
"$python" - "$target" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
from http.server import BaseHTTPRequestHandler, HTTPServer

target = sys.argv[1]
version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf8"))["package"]["version"]
if os.getenv("RELEASE_TAG", f"v{version}") != f"v{version}":
    sys.exit(f"Release tag must match Cargo.toml (v{version})")
name = f"4o2-drive-v{version}-{target}"
exe = "4o2-drive.exe" if "windows" in target else "4o2-drive"
binary = Path(os.getenv("CARGO_TARGET_DIR", "target")) / target / "release" / exe
if os.fsencode(Path.home()) in binary.read_bytes():
    sys.exit("Release binary contains the build user's home path")
files = {exe: binary, "README.md": Path("README.md"), "LICENSE": Path("LICENSE")}
if "windows" not in target:
    for script in ("scripts/install.sh", "scripts/uninstall.sh"):
        files[script] = Path(script)


class Probe(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        if self.path != "/api/show":
            return self.send_error(404)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"details":{}}')

    def log_message(self, *args):
        pass


dist = Path("dist")
dist.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=dist) as tmp:
    work = Path(tmp).resolve()
    archive = work / f"{name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for dest, src in files.items():
            # Explicit metadata keeps local usernames and extended attributes out.
            member = tarfile.TarInfo(f"{name}/{dest}")
            member.mode = 0o644 if dest in ("README.md", "LICENSE") else 0o755
            member.size = src.stat().st_size
            with src.open("rb") as stream:
                tar.addfile(member, stream)
    with tarfile.open(archive) as tar:
        tar.extractall(work, filter="data")
    packaged = work / name / exe

    def invoke(*args):
        return subprocess.check_output([str(packaged), *args], text=True, timeout=15).strip()

    if invoke("--version") != f"4o2-drive {version}":
        sys.exit("Packaged binary version mismatch")
    with HTTPServer(("127.0.0.1", 0), Probe) as mock:
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        try:
            report = json.loads(invoke("doctor", "--state-dir", str(work / "state"),
                                       "--upstream-url", f"http://127.0.0.1:{mock.server_port}"))
        finally:
            mock.shutdown()
    if not report["backend"]["ready"] or report["certRemainingSeconds"] <= 0:
        sys.exit("Packaged doctor check failed")
    checksum = work / f"{archive.name}.sha256"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum.write_bytes(f"{digest}  {archive.name}\n".encode("ascii"))
    archive.replace(dist / archive.name)
    checksum.replace(dist / checksum.name)
    print(f"Verified --version and doctor. Wrote dist/{archive.name} and {checksum.name}")
PY
