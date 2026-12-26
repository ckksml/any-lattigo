"""Writes THIRD_PARTY_LICENSES.txt: the license and notice of every Go module linked into the
library, from the module cache.

    python ci/third_party_licenses.py            # rewrite the file
    python ci/third_party_licenses.py --check    # fail if the file is not up to date

Needs Go on PATH (or in $GO).
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "THIRD_PARTY_LICENSES.txt"
RULE = "=" * 80
#: every platform the wheels are built for: a module may be linked on one of them only
PLATFORMS = (("linux", "amd64"), ("linux", "arm64"), ("windows", "amd64"), ("darwin", "amd64"), ("darwin", "arm64"))


def modules() -> dict[str, tuple[str, str]]:
    """{path: (version, directory)} of the modules in the library, on any platform."""
    template = "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}"
    found = {}
    for goos, goarch in PLATFORMS:
        out = subprocess.run([os.environ.get("GO", "go"), "list", "-buildvcs=false", "-deps", "-f", template, "."], cwd=ROOT, check=True,
                             env=dict(os.environ, GOOS=goos, GOARCH=goarch, CGO_ENABLED="1"),
                             capture_output=True, text=True).stdout
        for line in filter(None, out.splitlines()):
            path, version, directory = line.split("\t")
            found[path] = (version, directory)
    return found


def render() -> str:
    found = modules()
    first = "github.com/tuneinsight/lattigo/v6"
    parts = ["ckksml-lattigo links the following Go modules. Their licences follow.\n"]
    for path in sorted(found, key=lambda p: (p != first, p)):
        version, directory = found[path]
        files = [f for f in sorted(Path(directory).iterdir()) if f.name.upper().startswith(("LICENSE", "LICENCE", "NOTICE"))]
        if not files:
            raise SystemExit(f"no license file in {path} {version}")
        text = "\n\n".join(f.read_text(encoding="utf-8").replace("\r\n", "\n").strip("\n") for f in files)
        parts.append(f"{RULE}\n{path} {version}\n{RULE}\n{text}\n")
    return "\n".join(parts)


if __name__ == "__main__":
    expected = render()
    if "--check" in sys.argv:
        if TARGET.read_text(encoding="utf-8") != expected:
            raise SystemExit("THIRD_PARTY_LICENSES.txt is not up to date: run python ci/third_party_licenses.py")
    else:
        TARGET.write_text(expected, encoding="utf-8", newline="\n")
