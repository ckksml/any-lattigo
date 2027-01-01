# any-lattigo

[![PyPI version](https://img.shields.io/pypi/v/any-lattigo)](https://pypi.org/project/any-lattigo/)
[![Wheels](https://github.com/enkando/any-lattigo/actions/workflows/wheels.yml/badge.svg?branch=main&event=push)](https://github.com/enkando/any-lattigo/actions/workflows/wheels.yml?query=branch%3Amain)
[![Lattigo version](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Fenkando%2Fany-lattigo%2Fmain%2Fgo.mod&search=lattigo%2Fv6%20v%28.%2B%29&replace=%241&label=Lattigo&color=blue)](https://github.com/tuneinsight/lattigo/releases)
[![Python 3.12 | 3.13 | 3.14 | 3.15](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14%20%7C%203.15-blue)](https://github.com/enkando/any-lattigo#readme)
[![Platforms: Linux | Windows | macOS](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-blue)](https://github.com/enkando/any-lattigo#readme)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](https://github.com/enkando/any-lattigo/blob/main/LICENSE)

[Lattigo](https://github.com/tuneinsight/lattigo), a homomorphic encryption library written in Go, for Python:
computations on encrypted integers and real numbers, installed with pip on Linux, Windows and macOS.

It was first made for [ckksml](https://ckksml.org), but it does not depend on it and can be used in any
project. It is not an official Lattigo package.

```python
import any_lattigo as lattigo

ctx = lattigo.BFV(depth=2)
ctx.keygen()

a = ctx.encrypt([1, 2, 3])
b = ctx.encrypt([4, 5, 6])
ctx.decrypt(a * b + 1)          # array([ 5, 11, 19])
```

Lattigo has no Python package. This repository holds a bridge that exports it with a C interface and a Python
interface over it, and builds them for:

| System | Python |
|---|---|
| Linux x86-64, glibc 2.28 or later (Ubuntu 20.04+, Debian 10+, RHEL 8+) | 3.12, 3.13, 3.14, 3.15 |
| Linux ARM64, glibc 2.28 or later | 3.12, 3.13, 3.14, 3.15 |
| Windows 10 or later, x86-64 | 3.12, 3.13, 3.14, 3.15 |
| macOS 12 or later, Intel | 3.12, 3.13, 3.14, 3.15 |
| macOS 12 or later, Apple silicon | 3.12, 3.13, 3.14, 3.15 |

These are the versions tested. The library does not use the Python C API, so there is one wheel per system, which
installs on Python 3.9 or later.

## Why this package exists

ckksml had to run on Lattigo on every platform, without Go or a compiler. The same package is useful elsewhere:

- **Lattigo from Python**, or from any language that can call a C library.
- **Learning and teaching**: encrypted vectors with `+`, `*` and `@`, and parameters chosen for you.
- **Data of several owners**: keys made by all of them together, thresholds and shared decryption.
- **Several cores**: the operations of independent ciphertexts run in parallel, without the Python lock.
- **ARM servers and boards**, such as AWS Graviton or a 64-bit Raspberry Pi OS.
- **An example** of how to call a Go library from Python on five platforms.

Feel free to use it in your project. If it helps you, please leave a star on this repository: it helps other people
find it.

The bridge and the Python interface are ours and are not part of Lattigo, and may change between versions. Lattigo
itself is compiled from its official release, without changes. A weekly check looks for a new release, which we then
build, test and adopt.

Lattigo is the work of its authors: please credit them, and report problems of these wheels here rather than to
them.

## Installation

```bash
pip install any-lattigo
```

## What it does

| | |
|---|---|
| `BFV`, `BGV` | exact integers modulo a prime |
| `CKKS` | approximate real and complex numbers, with bootstrapping |
| all three | sums, products, rotations, matrices, polynomials, encrypted choices (`select`) |
| `CKKS` | Chebyshev approximations, sign, step, maximum, minimum, inverse |
| `LookupTables` | any function of one number, step functions included (blind rotation) |
| `Server`, `Party` | keys shared by several parties, thresholds, decryption and refresh with all of them |

The low-level parts of Lattigo, such as the arithmetic of polynomial rings, are not exposed: a program that needs them
is better written in Go.

### Real numbers

```python
import numpy as np
import any_lattigo as lattigo

ctx = lattigo.CKKS(depth=6)
ctx.keygen()

x = np.array([0.5, -1.2, 2.0])
weights = np.array([[0.1, 0.2, 0.3], [1.0, 0.0, -1.0]])
y = weights @ ctx.encrypt(x) + 0.5

# any smooth function, by a polynomial that is near it on an interval
tanh = np.polynomial.Chebyshev.interpolate(np.tanh, 15, (-3, 3)).coef
ctx.decrypt(ctx.chebyshev(y, tanh, (-3, 3)))
```

`depth` is the number of products that can follow one another, and the ring and the primes are chosen for it with 128
bits of security. `ctx.refresh(a)`, in a context made with `bootstrapping=True`, gives a ciphertext all its levels
again; that takes a ring of dimension 2^16 and several gigabytes of memory.

### A server that computes without the key

```python
ctx.rotation_keys([1], sums=[3], matrices=[weights])   # what the computation will need
server = lattigo.load(ctx.to_bytes())                   # parameters and public keys, not the secret key

a = server.load(ctx.encrypt([1.0, 2.0, 3.0]).to_bytes())
answer = (weights @ a).to_bytes()

ctx.decrypt(ctx.load(answer))
```

With the secret key at hand, the keys of rotations are made when they are first needed. A server does not have it, so
`rotation_keys` makes them in advance.

### Several parties

Each party holds a share of the secret key, a server without secrets computes, and a result opens only if the parties
take part. The [documentation of the module](https://github.com/enkando/any-lattigo/blob/main/any_lattigo/_parties.py) shows the exchange, all of it in bytes, and what
it protects from.

### With ckksml

```python
from ckksml import CKKSParams
from ckksml.sklearn import LogisticRegression

model = LogisticRegression(ckks_params=CKKSParams(backend="lattigo")).fit(X, y)
model.compile(X)
model.predict(X_test, fhe="execute")
```

### From C and other languages

`any_lattigo.library_path()` gives the compiled library, and importing the package loads neither it nor NumPy. The
functions are those marked `//export` in the `.go` files; [tests/test_bridge.py](https://github.com/enkando/any-lattigo/blob/main/tests/test_bridge.py) is a complete
example with `ctypes`.

## Before you rely on it

- The parameters have 128 bits of security by the tables of the Homomorphic Encryption Standard. `security=None`
  removes the check, for tests only.
- A decrypted CKKS result carries an error that depends on the secret key. Do not send decrypted values to whoever made
  the ciphertext.
- The noise that hides the key in the shares of `Party` is part of a CKKS result; with the default `scale_bits=40` it is
  small. Use 55 to hide the key better, or BFV and BGV, where it costs no precision.
- The protocols of several parties assume that everyone follows them. They do not detect a party that cheats.
- The bridge has not been audited.
- Lattigo runs on Go, which does not survive `fork`: with `multiprocessing`, use the `spawn` start method.

## Versions

The package has its own version numbers, because the bridge changes independently of Lattigo.
`any_lattigo.LATTIGO_VERSION` is the Lattigo release inside, pinned in [go.mod](https://github.com/enkando/any-lattigo/blob/main/go.mod).

## How the wheels are built

[.github/workflows/wheels.yml](https://github.com/enkando/any-lattigo/blob/main/.github/workflows/wheels.yml):

1. Checks the bridge: formatting, `go vet`, tests of concurrent use under the race detector, and the list of licenses.
2. Compiles it with `go build -buildmode=c-shared` for each system. Both macOS wheels are built on an Intel Mac, the
   Apple silicon one by cross-compilation. Each library must need nothing but the system's own libraries.
3. Installs each wheel on a clean machine of its system, without Go or a compiler, where the
   [tests of both interfaces](https://github.com/enkando/any-lattigo/blob/main/tests), the backend tests of ckksml and encrypted predictions must pass.

A version tag publishes the wheels only if every build and every test passed.
[.github/workflows/upstream.yml](https://github.com/enkando/any-lattigo/blob/main/.github/workflows/upstream.yml) checks for new releases of Lattigo, and of
Go, which compiles it, every week, and builds and tests them on a branch.

## Building locally

With Go (the version in `go.mod`) and a C compiler, gcc or clang (MinGW-w64 on Windows):

```bash
pip install .
pytest tests
```

`CKKSML_LATTIGO_LIBRARY=/path/to/libany_lattigo.so` makes ckksml load a library built by hand.

## License

The bridge is under the [BSD 3-Clause License](https://github.com/enkando/any-lattigo/blob/main/LICENSE), like ckksml. The compiled library also contains Lattigo,
under the Apache License 2.0 (Copyright 2022 EPFL, Tune Insight SA; see [NOTICE](https://github.com/enkando/any-lattigo/blob/main/NOTICE)), and the Go modules listed
with their licenses (BSD 3-Clause, MIT, ISC) in [THIRD_PARTY_LICENSES.txt](https://github.com/enkando/any-lattigo/blob/main/THIRD_PARTY_LICENSES.txt).
