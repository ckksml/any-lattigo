"""CKKS: approximate computations on vectors of real or complex numbers."""

from __future__ import annotations

import ctypes
import math

import numpy as np

from . import _library as c
from ._context import Ciphertext, Context
from ._library import LattigoError
from ._parameters import (
    MAX_MODULUS_BITS,
    MAX_PRIME_BITS,
    candidate_rings,
    check_security,
    choose,
    modulus_bits,
    prime_below,
    prime_near,
)

_SIGN, _STEP, _MAX, _MIN = range(4)
_SAME_SCALE = 1e-11  # relative difference below which two scales are one, up to the rounding of the floats


class CKKS(Context):
    """Approximate real and complex numbers.

    depth
        products that can follow one another; each uses a level.
    scale_bits
        precision: the errors are around 2^-(scale_bits - 20), for values below 2^(59 - scale_bits).
    slots
        the least length of the vectors.
    bootstrapping
        ``refresh()`` gives a ciphertext its levels back, so that a computation has no limit; the comparisons and the
        inverse use it by themselves. It needs a ring of dimension 2^16 and several gigabytes of keys.
    ring_dim, security
        the ring is the smallest with ``security`` bits (128, 192, 256) unless ``ring_dim`` sets it. ``None``
        removes the check, for tests only.

    A decrypted result reveals a little about the secret key through its error. Do not send it to whoever made the
    ciphertext; for that, use Party and Server, whose shares hide it.
    """

    scheme = "CKKS"

    def __init__(self, depth: int = 4, scale_bits: int = 40, *, slots: int = 1, bootstrapping: bool = False,
                 ring_dim: int | None = None, security: int | None = 128):
        super().__init__()
        depth, scale_bits = int(depth), int(scale_bits)
        if depth < 0:
            raise ValueError("depth cannot be negative")
        if not 20 <= scale_bits <= 58:
            raise ValueError(f"scale_bits must be between 20 and 58, not {scale_bits}")
        if bootstrapping:
            if security not in (128, None):
                raise ValueError("bootstrapping is available with 128 bits of security")
            if depth < 2:
                raise ValueError("bootstrapping needs a depth of 2 or more")
            ring_dim = ring_dim or 1 << 16

        def data_primes(n, used):
            return _chain(prime_below(MAX_PRIME_BITS, n, used), depth, scale_bits, n, used)[0]

        rings = candidate_rings(ring_dim, slots, lambda n: n // 2, security)
        n, q, p = choose(data_primes, rings, security)
        self._build({"scheme": "CKKS", "ring_dim": n, "q": q, "p": p, "scale_bits": scale_bits, "security": security,
                     "bootstrapping": bool(bootstrapping)})

    def _build(self, parameters: dict) -> None:
        n, q, p, scale_bits = (parameters[k] for k in ("ring_dim", "q", "p", "scale_bits"))
        check_security(q + p, n, parameters["security"])
        self._parameters = parameters
        self._handle = c.new("ckl_context_new", n.bit_length() - 1, c.unsigned(q), len(q), c.unsigned(p), len(p))
        c.run("ckl_set_scale", self._h, scale_bits)
        self.ring_dim, self.levels = n, len(q) - 1
        self.slots = self.row = n // 2
        self.scale_bits, self.bootstrapping = scale_bits, parameters["bootstrapping"]
        self._primes, self._scales = q, _scales(q, scale_bits)
        self._limit = 2.0 ** (modulus_bits(q[:1]) - 1) / self._scales[0]
        if self.bootstrapping:
            bits, depth = ctypes.c_double(), ctypes.c_int()
            c.run("ckl_boot_setup", self._h, scale_bits, ctypes.byref(bits), ctypes.byref(depth))
            limit = MAX_MODULUS_BITS.get(n, {}).get(parameters["security"], math.inf)
            if parameters["security"] is not None and bits.value > limit:
                raise ValueError(f"the bootstrapping circuit needs a modulus of {bits.value:.0f} bits above "
                                 f"{len(q) - 1} levels, and {limit} are secure: use a smaller depth, which "
                                 "refresh() renews")

    # ----------------------------------------------------------------------------------------- encrypt and decrypt

    def _numbers(self, values) -> np.ndarray:
        array = np.asarray(values)
        if np.iscomplexobj(array):
            array = array.astype(np.complex128)
        else:
            array = array.astype(np.float64)
        if array.size and not np.all(np.abs(array) < self._limit):  # false for NaN as well
            raise ValueError(f"values must be finite and below {self._limit:.3g} in magnitude")
        return array

    def _matrix_values(self, values) -> np.ndarray:
        array = self._numbers(values)
        if array.dtype != np.float64:
            raise TypeError("a matrix must have real entries")
        return array

    def _encoded(self, name: str, values: np.ndarray, level: int, scale: float) -> c.Object:
        values = self._vector(values, values.dtype)
        if values.dtype == np.float64:
            return c.new(name, self._h, c.doubles(values), len(values), level, scale)
        real, imaginary = values.real.copy(), values.imag.copy()
        return c.new(f"{name}_complex", self._h, c.doubles(real), c.doubles(imaginary), len(values), level, scale)

    def encrypt(self, values) -> Ciphertext:
        """Encrypts a vector of real or complex numbers with the public key."""
        self._needs_relinearization()
        array = np.atleast_1d(self._numbers(values))
        scale = self._scales[self.levels]
        return Ciphertext(self, self._encoded("ckl_encrypt", array, self.levels, scale), self.levels, scale, len(array))

    def decrypt(self, x: Ciphertext, size: int | None = None) -> np.ndarray:
        """The real numbers; only the first ``size``, if given. See decrypt_complex for complex ones."""
        return self._decrypt(x, size, False)

    def decrypt_complex(self, x: Ciphertext, size: int | None = None) -> np.ndarray:
        """The complex numbers; only the first ``size``, if given."""
        return self._decrypt(x, size, True)

    def _decrypt(self, x, size, is_complex):
        self._check(x)
        if not self._has_secret:
            raise LattigoError("this context has no secret key")
        size = x.size if size is None else self._size(size)
        real = np.empty(size)
        if not is_complex:
            c.run("ckl_decrypt", self._h, x._h, c.doubles(real), size)
            return real
        imaginary = np.empty(size)
        c.run("ckl_decrypt_complex", self._h, x._h, c.doubles(real), c.doubles(imaginary), size)
        return real + 1j * imaginary

    # ------------------------------------------------------------------------------------------------- operations
    #
    # A ciphertext at level l has the scale _scales[l], so that the results of different computations can be added.
    # The primes are chosen for it: _scales[l - 1] = _scales[l]^2 / q[l]. Some circuits return another scale, very near;
    # _lower corrects it, exactly, with a level.

    def _scale(self, level: int) -> float:
        return self._scales[level]

    def _is_canonical(self, x: Ciphertext) -> bool:
        return abs(x.scale / self._scales[x.level] - 1) < _SAME_SCALE

    def _lower(self, x: Ciphertext, level: int) -> Ciphertext:
        """x at a level, with the scale of that level."""
        if x.level == level and self._is_canonical(x):
            return x
        if x.level <= level:
            raise _no_levels(1, x.level)
        if x.level > level + 1:
            out = c.new("ckl_drop_level", self._h, x._h, x.level - level - 1)
            x = Ciphertext(self, out, level + 1, x.scale, x.size)
        factor = self._scales[level] * self._primes[x.level] / x.scale
        out = c.new("ckl_mul_const", self._h, x._h, 1.0, factor)
        return self._after_product(out, x.level, x.scale, factor, x.size)

    def _canonical(self, x: Ciphertext) -> Ciphertext:
        return x if self._is_canonical(x) else self._lower(x, x.level - 1)

    def _needs_level(self, x: Ciphertext, count: int = 1) -> None:
        if x.level < count:
            raise _no_levels(count, x.level)

    def _after_product(self, out, level, a, b, size):
        scale = a * b / self._primes[level]
        if abs(scale / self._scales[level - 1] - 1) < _SAME_SCALE:
            scale = self._scales[level - 1]
        return Ciphertext(self, c.new("ckl_rescale", self._h, out.handle, scale), level - 1, scale, size)

    def _align(self, x: Ciphertext, y: Ciphertext) -> tuple[Ciphertext, Ciphertext]:
        level = min(x.level, y.level)
        if x.level == y.level and abs(x.scale / y.scale - 1) < _SAME_SCALE:
            return x, y
        if any(z.level == level and not self._is_canonical(z) for z in (x, y)):
            level -= 1
            if level < 0:
                raise _no_levels(1, 0)
        return self._lower(x, level), self._lower(y, level)

    def _linear(self, name: str, x: Ciphertext, other, sign: int) -> Ciphertext:
        if isinstance(other, Ciphertext):
            self._check(other)
            x, y = self._align(x, other)
            return Ciphertext(self, c.new(name, self._h, x._h, y._h), x.level, x.scale, max(x.size, y.size))
        values = sign * self._numbers(other)
        if values.ndim == 0:
            values = np.full(x.size, values)  # a number is added to the values, not to the empty slots
        y = self._encoded("ckl_plaintext", values, x.level, x.scale)
        out = c.new("ckl_add_plain", self._h, x._h, y.handle)
        return Ciphertext(self, out, x.level, x.scale, max(x.size, len(values)))

    def _add(self, x, other):
        return self._linear("ckl_add", x, other, 1)

    def _subtract(self, x, other):
        return self._linear("ckl_sub", x, other, -1)

    def _negate(self, x):
        return Ciphertext(self, c.new("ckl_neg", self._h, x._h), x.level, x.scale, x.size)

    def _multiply(self, x, other):
        self._needs_level(x)
        if isinstance(other, Ciphertext):
            self._check(other)
            self._needs_relinearization()
            x, y = self._align(x, other)
            self._needs_level(x)
            out = c.new("ckl_mul", self._h, x._h, y._h)
            return self._after_product(out, x.level, x.scale, y.scale, max(x.size, y.size))
        values = self._numbers(other)
        scale = self._scales[x.level - 1] * self._primes[x.level] / x.scale
        if values.ndim == 0 and values.dtype == np.float64:
            return self._after_product(c.new("ckl_mul_const", self._h, x._h, float(values), scale), x.level, x.scale,
                                       scale, x.size)
        if values.ndim == 0:
            values = np.full(x.size, values)
        y = self._encoded("ckl_plaintext", values, x.level, scale)
        out = c.new("ckl_mul_plain", self._h, x._h, y.handle)
        return self._after_product(out, x.level, x.scale, scale, max(x.size, len(values)))

    def _rotate(self, x, k):
        if not k % self.row:
            return x
        self._need([self._rotation(k)], f"the rotation by {k}")
        return Ciphertext(self, c.new("ckl_rotate", self._h, x._h, k % self.row), x.level, x.scale, self.row)

    def _swap_rows(self, x):
        raise TypeError("the slots of CKKS are one vector: use rotate()")

    def conjugate(self, x: Ciphertext) -> Ciphertext:
        """The complex conjugates."""
        self._check(x)
        self._need([self._conjugation()], "conjugate()")
        return Ciphertext(self, c.new("ckl_conjugate", self._h, x._h), x.level, x.scale, x.size)

    def _encode_matrix(self, indices, diagonals, level):
        return c.new("ckl_matrix_new", self._h, c.integers(indices), len(indices), c.doubles(diagonals), level,
                     self._scales[level])

    def _polynomial(self, x, coefficients):
        return self._evaluate(x, self._coefficients(coefficients), False)

    def chebyshev(self, x: Ciphertext, coefficients, interval: tuple[float, float] = (-1.0, 1.0)) -> Ciphertext:
        """c[0] + c[1] T1(x) + c[2] T2(x) + ... in the Chebyshev polynomials of an interval, which must contain the
        values. ``numpy.polynomial.Chebyshev.interpolate(f, degree, interval).coef`` gives the coefficients that
        approximate a function f. This is more precise than powers of x for degrees above about 7. An interval other
        than [-1, 1] takes one more level."""
        self._check(x)
        low, high = map(float, interval)
        if not low < high or not math.isfinite(high - low):
            raise ValueError(f"[{low}, {high}] is not an interval")
        coefficients = self._coefficients(coefficients)
        if (low, high) != (-1.0, 1.0):
            self._needs_level(x, 1 + (len(coefficients) - 1).bit_length())
            x = x * (2 / (high - low)) - (low + high) / (high - low)
        return self._evaluate(x, coefficients, True)

    def _coefficients(self, coefficients) -> np.ndarray:
        array = np.array(coefficients, dtype=np.float64)
        if array.ndim != 1 or len(array) < 2 or not np.all(np.isfinite(array)):
            raise ValueError("the coefficients must be a vector of 2 or more finite numbers")
        return array

    def _evaluate(self, x: Ciphertext, coefficients: np.ndarray, chebyshev: bool) -> Ciphertext:
        self._needs_relinearization()
        x = self._canonical(x)
        depth = (len(coefficients) - 1).bit_length()
        self._needs_level(x, depth)
        out = c.new("ckl_poly", self._h, x._h, c.doubles(coefficients), len(coefficients), int(chebyshev),
                    self._scales[x.level - depth])
        # the empty slots, at 0, must be 0 again in the result
        at_zero = np.polynomial.chebyshev.chebval(0, coefficients) if chebyshev else coefficients[0]
        return self._fill(self._wrap(out, x.size), -at_zero)

    def _fill(self, x: Ciphertext, value: float) -> Ciphertext:
        """Adds a number to the empty slots."""
        if not value or x.size == self.slots:
            return x
        values = np.full(self.slots, float(value))
        values[:x.size] = 0
        y = self._encoded("ckl_plaintext", values, x.level, x.scale)
        return Ciphertext(self, c.new("ckl_add_plain", self._h, x._h, y.handle), x.level, x.scale, x.size)

    def refresh(self, x: Ciphertext, bound: float = 1.0) -> Ciphertext:
        """The same values with all the levels again (bootstrapping). ``bound`` is above the largest value."""
        self._check(x)
        if not self.bootstrapping:
            raise LattigoError("the context was made without bootstrapping: CKKS(bootstrapping=True)")
        if not 0 < bound < self._limit:
            raise ValueError(f"bound must be between 0 and {self._limit:.3g}")
        self._needs_level(x)
        shift = max(0, math.ceil(math.log2(bound)))
        return self._wrap(c.new("ckl_bootstrap", self._h, x._h, shift), x.size)

    def _compare(self, kind: int, x: Ciphertext, y: Ciphertext | None = None) -> Ciphertext:
        self._need([self._conjugation()], "the comparisons; rotation_keys(conjugate=True)")
        self._needs_relinearization()
        if y is None:
            x = self._fill(self._canonical(x), 1.0)
            size, second = x.size, 0
        else:
            x, y = self._align(self._canonical(x), self._canonical(y))
            size, second = max(x.size, y.size), y._h
        result = self._wrap(c.new("ckl_compare", self._h, x._h, second, kind), size)
        return self._fill(result, -1.0) if y is None else result

    def sign(self, x: Ciphertext) -> Ciphertext:
        """1 for the positive values and -1 for the negative ones. The values must be between -1 and 1 and not too
        near 0, where the result is between -1 and 1. The comparisons need many levels, or bootstrapping."""
        self._check(x)
        return self._compare(_SIGN, x)

    def step(self, x: Ciphertext) -> Ciphertext:
        """1 for the positive values and 0 for the negative ones, under the conditions of sign()."""
        self._check(x)
        return self._compare(_STEP, x)

    def maximum(self, a: Ciphertext, b: Ciphertext) -> Ciphertext:
        """The larger of the values of each position. They must differ by at most 1."""
        self._check(a, b)
        return self._compare(_MAX, a, b)

    def minimum(self, a: Ciphertext, b: Ciphertext) -> Ciphertext:
        """The smaller of the values of each position. They must differ by at most 1."""
        self._check(a, b)
        return self._compare(_MIN, a, b)

    def inverse(self, x: Ciphertext, smallest: float, largest: float, sign: str = "positive") -> Ciphertext:
        """1/x, for magnitudes between ``smallest`` (at most 1) and ``largest``. ``sign`` tells whether the values are
        "positive", "negative" or "both". It needs many levels, or bootstrapping."""
        self._check(x)
        domains = {"positive": 0, "negative": 1, "both": 2}
        if sign not in domains:
            raise ValueError('sign must be "positive", "negative" or "both"')
        if not 0 < smallest < largest or smallest > 1 or not math.isfinite(largest):
            raise ValueError("smallest must be above 0, at most 1 and below largest")
        self._needs_relinearization()
        if sign == "both":
            self._need([self._conjugation()], "this inverse; rotation_keys(conjugate=True)")
        empty = -float(largest) if sign == "negative" else float(largest)
        x = self._fill(self._canonical(x), empty)
        out = c.new("ckl_inverse", self._h, x._h, math.log2(smallest), math.log2(largest), domains[sign])
        return self._fill(self._wrap(out, x.size), -1 / empty)


def _scales(primes: list[int], scale_bits: int) -> list[float]:
    scales = [2.0**scale_bits]
    for q in reversed(primes[1:]):
        scales.append(scales[-1] * scales[-1] / q)
    return scales[::-1]


def _chain(first: int, depth: int, scale_bits: int, ring_dim: int, used: set[int]) -> tuple[list[int], list[float]]:
    """The primes of the levels, each the nearest to the scale of its level (see CKKS._scale)."""
    primes, scale = [], 2.0**scale_bits
    for _ in range(depth):
        primes.append(prime_near(scale, ring_dim, used))
        scale = scale * scale / primes[-1]
    primes = [first, *reversed(primes)]
    return primes, _scales(primes, scale_bits)


def _no_levels(needed: int, left: int) -> LattigoError:
    return LattigoError(f"this operation uses {needed} level(s) and the ciphertext has {left} left: make the context "
                        "with a larger depth, or with bootstrapping and call refresh()")
