#!/usr/bin/env python3
"""Install one checksum-pinned scanner in a temporary Linux CI tools directory."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import sys
import tarfile
import urllib.request

def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"gitleaks", "trivy"}:
        raise SystemExit("Choose gitleaks or trivy")
    if platform.system() != "Linux" or platform.machine() not in {"x86_64", "AMD64"}:
        raise SystemExit("This installer targets the ubuntu-24.04 x64 CI runner only")
    manifest = json.loads((Path(__file__).resolve().parents[1] / "security-tools.json").read_text())
    item = manifest[sys.argv[1]]
    if not item["url"].startswith("https://github.com/"):
        raise SystemExit("Unexpected scanner source")
    with urllib.request.urlopen(item["url"], timeout=60) as response:
        data = response.read(100 * 1024 * 1024 + 1)
    if len(data) > 100 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise SystemExit("Scanner download failed integrity verification")
    target = Path(os.environ["RUNNER_TEMP"]) / "portfolio-bin"
    target.mkdir(mode=0o700, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        matching = [m for m in archive.getmembers() if m.name in {item["binary"], "./" + item["binary"]} and m.isfile()]
        if len(matching) != 1:
            raise SystemExit("Unexpected scanner archive structure")
        destination = target / item["binary"]
        with archive.extractfile(matching[0]) as source:
            destination.write_bytes(source.read())
        destination.chmod(0o700)
    print(f"Installed {sys.argv[1]} {item['version']}; SHA256 verified")

if __name__ == "__main__":
    main()
