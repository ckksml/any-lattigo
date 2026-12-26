"""BFV and BGV: exact computations on vectors of integers, modulo the plaintext modulus."""

from __future__ import annotations

import ctypes
import math

import numpy as np

from . import _library as c
from ._context import Ciphertext, Context
from ._library import LattigoError
from ._parameters import MAX_PRIME_BITS, candidate_rings, check_security, choose, is_prime, prime_below


class _Integers(Context):
    def __init__(self, depth: int = 2, plain_modulus: int = 65537, *, slots: int = 1, ring_dim: int | None = None,
                 security: int | None = 128):
        super().__init__()
        depth, t = int(depth), int(plain_modulus)
        if depth < 0:
            raise ValueError("depth cannot be negative")
        if not is_prime(t) or t.bit_length() > 32:
            raise ValueError(f"plain_modulus must be a prime of at most 32 bits, not {t}")
        rings = [n for n in candidate_rings(ring_dim, slots, lambda n: n, security) if t % (2 * n) == 1]
        if not rings:
            raise ValueError(f"plain_modulus={t} is not 1 modulo twice the ring dimension, which a vector in every "
                             f"slot needs; for a ring of dimension {ring_dim or 8192} use for example "
                             f"{prime_below(20, ring_dim or 8192, set())}")
        n, q, p = choose(lambda n, used: self._data_primes(n, depth, t, used), rings, security)
        self._build({"scheme": self.scheme, "ring_dim": n, "q": q, "p": p, "plain_modulus": t, "security": security})

    def _build(self, parameters: dict) -> None:
        n, q, p, t = (parameters[k] for k in ("ring_dim", "q", "p", "plain_modulus"))
        check_security(q + p, n, parameters["security"])
        self._parameters = parameters
        self._handle = c.new("ckl_int_context_new", n.bit_length() - 1, c.unsigned(q), len(q), c.unsigned(p), len(p),
                             t, int(self.scheme == "BFV"))
        self.ring_dim = self.slots = n
        self.row, self.levels, self.plain_modulus = n // 2, len(q) - 1, t

    def _integers(self, values) -> np.ndarray:
        array = np.asarray(values)
        if array.dtype == object or not (np.issubdtype(array.dtype, np.integer) or array.dtype == bool):
            raise TypeError(f"{self.scheme} computes on integers of at most 64 bits, not {array.dtype}; CKKS takes "
                            "real numbers")
        if array.size and (int(array.min()) < -(self.plain_modulus // 2) or int(array.max()) >= self.plain_modulus):
            raise ValueError(f"values outside the plaintext modulus {self.plain_modulus}: they must be between "
                             f"{-(self.plain_modulus // 2)} and {self.plain_modulus - 1}")
        return array.astype(np.int64)

    _matrix_values = _integers

    def encrypt(self, values) -> Ciphertext:
        """Encrypts a vector of integers with the public key."""
        self._needs_relinearization()
        array = self._vector(self._integers(values), np.int64)
        out = c.new("ckl_int_encrypt", self._h, c.integers(array), len(array), self.levels)
        return Ciphertext(self, out, self.levels, 1.0, len(array))

    def decrypt(self, x: Ciphertext, size: int | None = None) -> np.ndarray:
        """The integers, between -t/2 and t/2 for the plaintext modulus t; only the first ``size``, if given."""
        self._check(x)
        if not self._has_secret:
            raise LattigoError("this context has no secret key")
        if self.noise_budget(x) <= 0:
            raise LattigoError("this key does not decrypt the ciphertext; let the parties make their shares first"
                               if self._is_party else
                               "the noise of the ciphertext is too large and its values are lost: use a larger depth")
        out = np.empty(x.size if size is None else self._size(size), np.int64)
        c.run("ckl_int_decrypt", self._h, x._h, c.integers(out), len(out))
        return out

    def noise_budget(self, x: Ciphertext) -> float:
        """Bits left before the noise destroys the values. It needs the secret key."""
        self._check(x)
        out = ctypes.c_double()
        c.run("ckl_int_noise_budget", self._h, x._h, ctypes.byref(out))
        return out.value

    # ------------------------------------------------------------------------------------------------- operations

    def _scale(self, level: int) -> float:
        return 1.0

    def _canonical(self, x: Ciphertext) -> Ciphertext:
        return x

    def _lower(self, x: Ciphertext, level: int) -> Ciphertext:
        if x.level == level:
            return x
        return Ciphertext(self, c.new("ckl_int_drop_level", self._h, x._h, x.level - level), level, 1.0, x.size)

    def _operand(self, x: Ciphertext, other) -> tuple[Ciphertext, int | c.Object, int]:
        """The other operand, a number or an object at the level of x, and the size of the result."""
        if isinstance(other, Ciphertext):
            self._check(other)
            level = min(x.level, other.level)
            return self._lower(x, level), self._lower(other, level)._object, max(x.size, other.size)
        array = self._integers(other)
        if array.ndim == 0:
            return x, int(array), x.size
        array = self._vector(array, np.int64)
        return x, c.new("ckl_int_plaintext", self._h, c.integers(array), len(array), x.level), max(x.size, len(array))

    def _linear(self, name: str, x: Ciphertext, other, sign: int) -> Ciphertext:
        x, y, size = self._operand(x, other)
        if isinstance(y, int):
            values = np.full(x.size, sign * y, np.int64)  # a number is added to the values, not to the empty slots
            y, name = c.new("ckl_int_plaintext", self._h, c.integers(values), len(values), x.level), "ckl_int_add"
        return Ciphertext(self, c.new(name, self._h, x._h, y.handle), x.level, 1.0, size)

    def _add(self, x, other):
        return self._linear("ckl_int_add", x, other, 1)

    def _subtract(self, x, other):
        return self._linear("ckl_int_sub", x, other, -1)

    def _negate(self, x):
        return Ciphertext(self, c.new("ckl_int_mul_const", self._h, x._h, -1), x.level, 1.0, x.size)

    def _multiply(self, x, other):
        x, y, size = self._operand(x, other)
        self._needs_level(x)
        if isinstance(y, int):
            out = c.new("ckl_int_mul_const", self._h, x._h, y)
        else:
            self._needs_relinearization()
            out = c.new("ckl_int_mul", self._h, x._h, y.handle)
        return self._after_product(out, x.level, 1.0, 1.0, size)

    def _rotate(self, x, k):
        if not k % self.row:
            return x
        self._need([self._rotation(k)], f"the rotation by {k}")
        return Ciphertext(self, c.new("ckl_int_rotate", self._h, x._h, k % self.row), x.level, 1.0,
                          self.row if x.size <= self.row else self.slots)

    def _swap_rows(self, x):
        self._need([self._conjugation()], "swap_rows()")
        return Ciphertext(self, c.new("ckl_int_swap_rows", self._h, x._h), x.level, 1.0, self.slots)

    def _polynomial(self, x, coefficients):
        coefficients = self._vector(self._integers(coefficients), np.int64)
        degree = len(coefficients) - 1
        if degree < 1:
            raise ValueError("a polynomial of degree 1 or more is needed")
        self._needs_relinearization()
        self._needs_level(x, degree.bit_length())
        # the constant is added to the values only, so that the empty slots stay 0 and do not count in a sum
        constant, coefficients[0] = int(coefficients[0]), 0
        result = c.new("ckl_int_poly", self._h, x._h, c.integers(coefficients), len(coefficients))
        return self._add(self._wrap(result, x.size), constant)

    def _encode_matrix(self, indices, diagonals, level):
        both = np.concatenate([diagonals, np.zeros_like(diagonals)], axis=1)  # it acts on the first row of slots
        return c.new("ckl_int_matrix_new", self._h, c.integers(indices), len(indices), c.integers(both), level)


class BFV(_Integers):
    """Exact integers. The noise of every product adds up, and the parameters leave room for ``depth`` of them one
    after the other.

    depth
        products that can follow one another.
    plain_modulus
        a prime t; the results are exact modulo t, so they must stay between -t/2 and t/2.
    slots
        the least length of the vectors.
    ring_dim, security
        the ring is the smallest with ``security`` bits (128, 192, 256) unless ``ring_dim`` sets it. ``None``
        removes the check, for tests only.
    """

    scheme = "BFV"

    @staticmethod
    def _data_primes(n, depth, t, used):
        # each product multiplies the noise by about t times the dimension; some 20 bits are left for sums
        bits = t.bit_length() + 22 + depth * (t.bit_length() + n.bit_length())
        count = max(1, math.ceil(bits / 55))
        return [_prime(max(30, math.ceil(bits / count)), n, used, t) for _ in range(count)]

    def _needs_level(self, x, count=1):
        pass  # decrypt() checks the noise

    def _after_product(self, out, level, a, b, size):
        return Ciphertext(self, out, level, 1.0, size)


class BGV(_Integers):
    """Exact integers. Every product uses one of the ``depth`` levels, which removes its noise; the later products are
    faster, on fewer primes. The arguments are those of BFV."""

    scheme = "BGV"

    @staticmethod
    def _data_primes(n, depth, t, used):
        # one prime for each level, a little larger than what a product adds to the noise
        bits = min(MAX_PRIME_BITS, max(30, t.bit_length() + n.bit_length() + 10))
        return [_prime(MAX_PRIME_BITS, n, used, t)] + [_prime(bits, n, used, t) for _ in range(depth)]

    def _needs_level(self, x, count=1):
        if x.level < count:
            raise LattigoError(f"this operation uses {count} level(s) and the ciphertext has {x.level} left: make the "
                               "context with a larger depth")

    def _after_product(self, out, level, a, b, size):
        return Ciphertext(self, c.new("ckl_int_rescale", self._h, out.handle), level - 1, 1.0, size)


def _prime(bits: int, ring_dim: int, used: set[int], t: int) -> int:
    used.add(t)
    return prime_below(bits, ring_dim, used)
