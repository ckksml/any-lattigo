"""Checks for a new release of Lattigo and moves the bridge to it.

Reads the releases from the Go module proxy. If one is newer than go.mod, updates go.mod, go.sum, LATTIGO_VERSION,
the third-party licenses and the package version (last number + 1), and prints the Lattigo version (nothing when the
bridge is current). The upstream workflow then builds and tests every wheel on a branch. A new major version of
Lattigo has another import path and needs changes in the code: the script then stops with an error.

Needs Go on PATH (or in $GO).
"""

import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/tuneinsight/lattigo/v"
GO = os.environ.get("GO", "go")


def releases(major: int) -> list[tuple[int, ...]]:
    try:
        with urllib.request.urlopen(f"https://proxy.golang.org/{MODULE}{major}/@v/list", timeout=30) as response:
            tags = response.read().decode().split()
    except urllib.error.HTTPError as error:
        if error.code in (404, 410):
            return []
        raise
    return sorted(tuple(map(int, tag[1:].split("."))) for tag in tags if re.fullmatch(r"v\d+\.\d+\.\d+", tag))


def main() -> None:
    init = ROOT / "ckksml_lattigo" / "__init__.py"
    text = init.read_text(encoding="utf-8")
    current = re.search(r'^LATTIGO_VERSION = "([^"]+)"$', text, flags=re.MULTILINE).group(1)
    pinned = tuple(map(int, current.split(".")))
    if releases(pinned[0] + 1):
        sys.exit(f"Lattigo v{pinned[0] + 1} is out: its import path is new, so the bridge has to be ported by hand")
    latest = releases(pinned[0])[-1]
    if latest <= pinned:
        return
    version = ".".join(map(str, latest))
    subprocess.run([GO, "get", f"{MODULE}{pinned[0]}@v{version}"], cwd=ROOT, check=True)
    subprocess.run([GO, "mod", "tidy"], cwd=ROOT, check=True)
    text = text.replace(f'LATTIGO_VERSION = "{current}"', f'LATTIGO_VERSION = "{version}"', 1)
    text = re.sub(r'^(__version__ = "\d+\.\d+\.)(\d+)', lambda m: m[1] + str(int(m[2]) + 1), text, count=1,
                  flags=re.MULTILINE)
    init.write_text(text, encoding="utf-8", newline="\n")
    subprocess.run([sys.executable, str(ROOT / "ci" / "third_party_licenses.py")], check=True)
    print(version)


if __name__ == "__main__":
    main()
