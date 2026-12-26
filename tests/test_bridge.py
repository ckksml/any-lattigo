"""The C interface called with ctypes, without ckksml: keys, encryption, arithmetic, rotation and decryption."""

import ctypes
import re
from pathlib import Path

import numpy as np
import pytest

import ckksml_lattigo

LOG_N, SCALE = 12, 2.0**40      # a small ring: fast, and not secure
SLOTS = 1 << (LOG_N - 1)
handle, double_p = ctypes.c_uint64, ctypes.POINTER(ctypes.c_double)


def is_prime(n):
    """Miller-Rabin with bases that decide every 64-bit integer."""
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def primes(bits, count):
    """The largest primes under 2^bits that are 1 modulo 2N, as the ring needs."""
    step, found = 2 << LOG_N, []
    candidate = (1 << bits) - step + 1
    while len(found) < count:
        if is_prime(candidate):
            found.append(candidate)
        candidate -= step
    return found


@pytest.fixture(scope="module")
def lib():
    library = ctypes.CDLL(ckksml_lattigo.library_path())
    library.ckl_free.argtypes, library.ckl_free.restype = [handle], None
    return library


def call(lib, name, *args):
    """Calls a function whose last argument receives a handle."""
    out = handle()
    check(lib, getattr(lib, name)(*args, ctypes.byref(out)))
    return out


def check(lib, code):
    if code:
        message = ctypes.create_string_buffer(512)
        lib.ckl_last_error(code, message, len(message))
        raise RuntimeError(message.value.decode())


@pytest.fixture(scope="module")
def context(lib):
    q, p = primes(55, 2)[:1] + primes(40, 2), primes(55, 2)[1:]
    ctx = call(lib, "ckl_context_new", LOG_N, (handle * len(q))(*q), len(q), (handle * len(p))(*p), len(p))
    steps = (ctypes.c_longlong * 1)(1)
    check(lib, lib.ckl_keygen(ctx, steps, 1))
    yield ctx
    lib.ckl_free(ctx)


def encrypt(lib, ctx, values):
    values = np.ascontiguousarray(values, dtype=np.float64)
    return call(lib, "ckl_encrypt", ctx, values.ctypes.data_as(double_p), len(values), 2, ctypes.c_double(SCALE))


def decrypt(lib, ctx, ciphertext):
    out = np.empty(SLOTS)
    check(lib, lib.ckl_decrypt(ctx, ciphertext, out.ctypes.data_as(double_p), SLOTS))
    return out


def test_arithmetic_on_encrypted_vectors(lib, context):
    rng = np.random.default_rng(0)
    x, y = rng.uniform(-1, 1, SLOTS), rng.uniform(-1, 1, SLOTS)
    a, b = encrypt(lib, context, x), encrypt(lib, context, y)
    np.testing.assert_allclose(decrypt(lib, context, a), x, atol=1e-6)
    np.testing.assert_allclose(decrypt(lib, context, call(lib, "ckl_add", context, a, b)), x + y, atol=1e-6)
    np.testing.assert_allclose(decrypt(lib, context, call(lib, "ckl_mul", context, a, b)), x * y, atol=1e-6)
    rotated = call(lib, "ckl_rotate", context, a, ctypes.c_longlong(1))
    np.testing.assert_allclose(decrypt(lib, context, rotated), np.roll(x, -1), atol=1e-6)


def test_errors_come_back_as_messages(lib, context):
    a = encrypt(lib, context, np.zeros(SLOTS))
    lib.ckl_free(a)
    with pytest.raises(RuntimeError, match=r"\w"):
        decrypt(lib, context, a)


def test_lattigo_version_matches_go_mod():
    go_mod = Path(__file__).resolve().parent.parent / "go.mod"
    assert re.search(r"lattigo/v6 v(\S+)", go_mod.read_text())[1] == ckksml_lattigo.LATTIGO_VERSION
