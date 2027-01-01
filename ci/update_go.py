"""Checks for a new release of Go and moves the build to it.

The go line of go.mod fixes the release that compiles the library in the wheels, whose standard library goes into
them. If go.dev has a newer patch of the same version (1.26.12 -> 1.26.13), updates go.mod and the package version
(last number + 1), and prints the Go release (nothing when the build is current). When Go no longer supports that
version, moves to the oldest one that it does. The upstream workflow then builds and tests every wheel on a branch.
"""

import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def supported() -> list[tuple[int, ...]]:
    """The latest patch of each version of Go that still receives security fixes."""
    with urllib.request.urlopen("https://go.dev/dl/?mode=json", timeout=30) as response:
        names = [release["version"] for release in json.load(response) if release["stable"]]
    return sorted(tuple(map(int, name.removeprefix("go").split("."))) for name in names)


def target(pinned: tuple[int, ...], releases: list[tuple[int, ...]]) -> tuple[int, ...]:
    same = [release for release in releases if release[:2] == pinned[:2]]
    return max(pinned, same[0] if same else releases[0])


def main() -> None:
    mod, init = ROOT / "go.mod", ROOT / "any_lattigo" / "__init__.py"
    text = mod.read_text(encoding="utf-8")
    current = re.search(r"^go (\d+\.\d+\.\d+)$", text, flags=re.MULTILINE).group(1)
    version = ".".join(map(str, target(tuple(map(int, current.split("."))), supported())))
    if version == current:
        return
    mod.write_text(text.replace(f"go {current}\n", f"go {version}\n", 1), encoding="utf-8", newline="\n")
    package = re.sub(r'^(__version__ = "\d+\.\d+\.)(\d+)', lambda m: m[1] + str(int(m[2]) + 1),
                     init.read_text(encoding="utf-8"), count=1, flags=re.MULTILINE)
    init.write_text(package, encoding="utf-8", newline="\n")
    print(version)


if __name__ == "__main__":
    main()
