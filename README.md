# any-lattigo

The CKKS scheme of [Lattigo](https://github.com/tuneinsight/lattigo), a homomorphic encryption library written in Go,
as a compiled C library in a Python package, installed with pip on Linux, Windows and macOS.

It was first made for [ckksml](https://github.com/ckksml/ckksml), but it does not depend on it and can be used in any
project. It is not an official Lattigo package.

Lattigo has no Python package. This repository holds a bridge that exports its CKKS scheme with a C interface, and
builds it for:

| System | Python |
|---|---|
| Linux x86-64, glibc 2.28 or later (Ubuntu 20.04+, Debian 10+, RHEL 8+) | 3.12, 3.13, 3.14 |
| Linux ARM64, glibc 2.28 or later | 3.12, 3.13, 3.14 |
| Windows 10 or later, x86-64 | 3.12, 3.13, 3.14 |
| macOS 12 or later, Intel | 3.12, 3.13, 3.14 |
| macOS 12 or later, Apple silicon | 3.12, 3.13, 3.14 |

These are the versions tested. The library does not use the Python C API, so there is one wheel per system, which
installs on Python 3.9 or later.

## Why this package exists

ckksml had to run on Lattigo on every platform, without Go or a compiler. The same package is useful elsewhere:

- **Lattigo's CKKS from Python**, or from any language that can call a C library.
- **Bootstrapping and multiparty keys**, which the bridge exports along with encryption and arithmetic.
- **Several cores**: the operations of independent ciphertexts run in parallel, without the Python lock.
- **ARM servers and boards**, such as AWS Graviton or a 64-bit Raspberry Pi OS.
- **An example** of how to call a Go library from Python on five platforms.

Feel free to use it in your project. If it helps you, please leave a star on this repository: it helps other people
find it.

The bridge is ours and is not part of Lattigo: it exports what ckksml needs, not the whole library, and its interface
may change between versions. Lattigo itself is compiled from its official release, without changes. A weekly check
looks for a new release, which we then build, test and adopt.

This is not an official project of Lattigo or Tune Insight. Lattigo is the work of its authors: please credit them,
and report problems of these wheels here rather than to them.

## Installation

```bash
pip install any-lattigo
```

The first release on PyPI is in preparation; until then this command does not find the package.

With ckksml, choose the backend by name:

```python
from ckksml import CKKSParams
from ckksml.sklearn import LogisticRegression

model = LogisticRegression(ckks_params=CKKSParams(backend="lattigo")).fit(X, y)
model.compile(X)
model.predict(X_test, fhe="execute")
```

Without ckksml, load the library with `ctypes`:

```python
import ctypes
import any_lattigo

lib = ctypes.CDLL(any_lattigo.library_path())
```

The functions are those marked `//export` in [bridge.go](bridge.go) and [multiparty.go](multiparty.go).
[tests/test_bridge.py](tests/test_bridge.py) is a complete example: it creates keys, encrypts two vectors, adds,
multiplies and rotates them, and decrypts the results.

## Versions

The package has its own version numbers, because the bridge changes independently of Lattigo.
`any_lattigo.LATTIGO_VERSION` is the Lattigo release inside, pinned in [go.mod](go.mod).

## How the wheels are built

[.github/workflows/wheels.yml](.github/workflows/wheels.yml):

1. Checks the bridge: formatting, `go vet`, tests of concurrent use under the race detector, and the list of licenses.
2. Compiles it with `go build -buildmode=c-shared` for each system. Both macOS wheels are built on an Intel Mac, the
   Apple silicon one by cross-compilation. Each library must need nothing but the system's own libraries.
3. Installs each wheel on a clean machine of its system, without Go or a compiler, where the
   [tests of the C interface](tests), the backend tests of ckksml and encrypted predictions must pass.

A version tag publishes the wheels only if every build and every test passed.
[.github/workflows/upstream.yml](.github/workflows/upstream.yml) checks for new releases of Lattigo every week, and
builds and tests them on a branch.

## Building locally

With Go (the version in `go.mod`) and a C compiler, gcc or clang (MinGW-w64 on Windows):

```bash
pip install .
pytest tests
```

`CKKSML_LATTIGO_LIBRARY=/path/to/libany_lattigo.so` makes ckksml load a library built by hand.

## License

The bridge is under the [BSD 3-Clause License](LICENSE), like ckksml. The compiled library also contains Lattigo,
under the Apache License 2.0 (Copyright 2022 EPFL, Tune Insight SA; see [NOTICE](NOTICE)), and the Go modules listed
with their licenses (BSD 3-Clause, MIT, ISC) in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
