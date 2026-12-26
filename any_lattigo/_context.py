"""What the schemes share: keys, ciphertexts, rotations, sums, matrices, selectors and their transport as bytes."""

from __future__ import annotations

import ctypes
import json
import threading
from collections.abc import Iterable, Sequence

import numpy as np

from . import _library as c
from ._library import LattigoError

_SECRET, _PUBLIC, _RELINEARIZATION, _ROTATIONS, _BOOTSTRAPPING = range(5)
_CONTEXT_FORMAT, _CIPHERTEXT_FORMAT, _SELECTOR_FORMAT = b"any-lattigo context 1", b"ciphertext 1", b"selector 1"


class Context:
    """The parameters of a scheme and the keys. Made by BFV, BGV and CKKS."""

    scheme: str
    slots: int
    #: length of the vectors that rotate, half the slots in BFV and BGV
    row: int
    levels: int
    _parameters: dict
    _handle: c.Object

    def __init__(self):
        self._lock = threading.RLock()
        self._owned: set[int] | None = set()
        self._has_secret = self._has_public = self._is_party = False

    # ----------------------------------------------------------------------------------------------------- keys

    def keygen(self) -> None:
        """Makes the secret, public and relinearization keys. The keys of rotations are made when first needed."""
        if self._is_party:
            raise LattigoError("the keys of a computation with several parties come from Party and Server")
        with self._lock:
            c.run("ckl_keygen", self._h, None, 0)
            self._owned, self._has_secret, self._has_public = set(), True, True

    def rotation_keys(self, steps: Iterable[int] = (), *, sums: Iterable[int] = (), matrices: Iterable = (),
                      swap_rows: bool = False, conjugate: bool = False) -> None:
        """Makes keys in advance, for a server that will compute without the secret key: rotations by ``steps``,
        sums of vectors of the sizes ``sums``, products by ``matrices``, ``swap_rows()`` (BFV, BGV), and
        ``conjugate()``, which the comparisons of CKKS need as well."""
        elements = {self._rotation(k) for k in steps}
        for size in sums:
            elements.update(self._sum_elements(size))
        for m in matrices:
            elements.update((m if isinstance(m, Matrix) else self.matrix(m)).elements)
        if swap_rows or conjugate:
            elements.add(self._conjugation())
        self._need(elements - {1}, "")

    def _need(self, elements: Iterable[int], what: str) -> None:
        with self._lock:
            missing = sorted(set(elements) - self._owned)
            if not missing:
                return
            if not self._has_secret or self._is_party:
                raise LattigoError(f"this context has no key for {what or 'these rotations'}; whoever has the secret "
                                   "key makes it with rotation_keys() before sending the keys")
            c.run("ckl_keygen_galois", self._h, c.unsigned(missing), len(missing))
            self._owned.update(missing)

    def _read_owned(self) -> None:
        self._owned = set(c.take_handles("ckl_galois_keys", self._h))

    def _rotation(self, k: int) -> int:
        out = c.Handle()
        c.run("ckl_galois_rotation", self._h, int(k) % self.row, ctypes.byref(out))
        return out.value

    def _conjugation(self) -> int:
        out = c.Handle()
        c.run("ckl_galois_conjugate", self._h, ctypes.byref(out))
        return out.value

    def _sum_width(self, size: int) -> int:
        if not 1 <= size <= self.slots:
            raise ValueError(f"cannot add {size} slots of {self.slots}")
        return min(self.row, 1 << (int(size) - 1).bit_length())

    def _sum_elements(self, size: int) -> set[int]:
        width = self._sum_width(size)
        elements = set(c.take_handles("ckl_galois_inner_sum", self._h, 1, width)) if width > 1 else set()
        if size > self.row:
            elements.add(self._conjugation())
        return elements

    @property
    def _h(self) -> int:
        return self._handle.handle

    # ------------------------------------------------------------------------------------------------ transport

    def to_bytes(self, *, secret_key: bool = False) -> bytes:
        """The parameters and the keys. Without ``secret_key``, what a server needs to compute: it cannot decrypt."""
        if secret_key and not self._has_secret:
            raise LattigoError("this context has no secret key")
        keys = []
        for kind, present in ((_SECRET, secret_key), (_PUBLIC, self._has_public),
                              (_RELINEARIZATION, self._has_public), (_ROTATIONS, bool(self._owned)),
                              (_BOOTSTRAPPING, self._has_public and self._parameters.get("bootstrapping", False))):
            keys.append(c.take_bytes("ckl_key_save", self._h, kind) if present else b"")
        return c.pack([_CONTEXT_FORMAT, json.dumps(self._parameters).encode(), *keys])

    def _load_keys(self, keys: Sequence[bytes]) -> None:
        for kind, key in enumerate(keys):
            if key:
                c.run("ckl_key_load", self._h, kind, key, len(key))
        self._has_secret, self._has_public = bool(keys[_SECRET]), bool(keys[_PUBLIC])
        self._read_owned()

    def without_keys(self) -> Context:
        """A context with the same parameters and no keys."""
        return _restore(self._parameters)

    def load(self, data: bytes) -> Ciphertext | Selector:
        """Reads a ciphertext or a selector written by ``to_bytes()``."""
        parts = c.unpack(data)
        if len(parts) != 3 or parts[0] not in (_CIPHERTEXT_FORMAT, _SELECTOR_FORMAT) or len(parts[1]) != 8:
            raise ValueError("not a ciphertext or a selector of this package")
        number = int.from_bytes(parts[1], "little")
        if parts[0] == _SELECTOR_FORMAT:
            if number > self.levels:
                raise ValueError(f"a selector for level {number} in a context of {self.levels} levels")
            return Selector(self, c.new("ckl_selector_load", self._h, number, parts[2], len(parts[2])), number)
        if not 1 <= number <= self.slots:
            raise ValueError(f"a ciphertext of {number} values in a context of {self.slots} slots")
        return self._wrap(c.new("ckl_ciphertext_load", self._h, parts[2], len(parts[2])), number)

    def _wrap(self, handle: c.Object, size: int) -> Ciphertext:
        """A ciphertext whose level and scale are read from the library, which waits for its computation."""
        level, scale = ctypes.c_int(), ctypes.c_double()
        c.run("ckl_info", handle.handle, ctypes.byref(level), ctypes.byref(scale))
        return Ciphertext(self, handle, level.value, scale.value, size)

    # ------------------------------------------------------------------------------------------------- operations

    def _vector(self, values, dtype) -> np.ndarray:
        array = np.atleast_1d(np.asarray(values))
        if array.ndim != 1 or not 1 <= len(array) <= self.slots:
            raise ValueError(f"expected a vector of 1 to {self.slots} values, not an array of shape {array.shape}")
        return np.ascontiguousarray(array, dtype=dtype)

    def _size(self, size: int) -> int:
        if not 1 <= size <= self.slots:
            raise ValueError(f"size must be between 1 and {self.slots}, not {size}")
        return int(size)

    def _check(self, *ciphertexts) -> None:
        for x in ciphertexts:
            if not isinstance(x, Ciphertext):
                raise TypeError(f"expected a ciphertext, not {type(x).__name__}")
            if x.context is not self:
                raise ValueError("the ciphertext belongs to another context; send it with to_bytes() and load()")

    def _needs_relinearization(self) -> None:
        if not self._has_public:
            raise LattigoError("the context has no keys: call keygen() first")

    def matrix(self, values) -> Matrix:
        """Prepares a matrix for several products ``matrix @ ciphertext``."""
        return Matrix(self, values)

    def selector(self, value: int, level: int | None = None) -> Selector:
        """Encrypts a small integer, usually 0 or 1, that multiplies ciphertexts with little noise and without using a
        level (an RGSW ciphertext). It needs the secret key."""
        if not self._has_secret or self._is_party:
            raise LattigoError("a selector is encrypted with the secret key, which this context does not have")
        level = self.levels if level is None else int(level)
        return Selector(self, c.new("ckl_selector_encrypt", self._h, int(value), level), level)

    def select(self, selector: Selector, a: Ciphertext, b: Ciphertext) -> Ciphertext:
        """``a`` where the selector encrypts 1 and ``b`` where it encrypts 0, without revealing which."""
        return selector * (a - b) + b

    def dot(self, a: Ciphertext, b) -> Ciphertext:
        """The scalar product of two vectors."""
        self._check(a)
        return (a * b).sum()


class Ciphertext:
    """An encrypted vector. ``+``, ``-`` and ``*`` take ciphertexts, vectors and numbers, slot by slot."""

    __slots__ = ("context", "_object", "level", "scale", "size")
    __array_ufunc__ = None  # numpy leaves array * ciphertext and matrix @ ciphertext to this class

    def __init__(self, context: Context, handle: c.Object, level: int, scale: float, size: int):
        self.context, self._object = context, handle
        #: products that can still be computed one after the other
        self.level = level
        self.scale = scale
        #: number of values of the vector, which decrypt() gives
        self.size = size

    def __repr__(self) -> str:
        return f"<{self.context.scheme} ciphertext of {self.size} values at level {self.level}>"

    @property
    def _h(self) -> int:
        return self._object.handle

    def __add__(self, other):
        return self.context._add(self, other)

    __radd__ = __add__

    def __sub__(self, other):
        return self.context._subtract(self, other)

    def __rsub__(self, other):
        return -self + other

    def __neg__(self):
        return self.context._negate(self)

    def __mul__(self, other):
        return other * self if isinstance(other, Selector) else self.context._multiply(self, other)

    __rmul__ = __mul__

    def __pow__(self, exponent: int):
        if not isinstance(exponent, (int, np.integer)) or exponent < 1:
            raise ValueError("the exponent must be a positive integer")
        result, power, exponent = None, self, int(exponent)
        while True:
            if exponent & 1:
                result = power if result is None else result * power
            exponent >>= 1
            if not exponent:
                return result
            power = power * power

    def __rmatmul__(self, matrix):
        return self.context.matrix(matrix) @ self

    def rotate(self, k: int) -> Ciphertext:
        """Moves the values k positions to the left, or to the right when k is negative. The vector that rotates has
        ``context.row`` positions; in BFV and BGV the two halves of the slots rotate separately."""
        return self.context._rotate(self, int(k))

    def sum(self) -> Ciphertext:
        """The sum of the values, in the first position."""
        ctx, x = self.context, self
        ctx._need(ctx._sum_elements(self.size), "this sum; rotation_keys(sums=[size])")
        if self.size > ctx.row:
            x = x + x.swap_rows()
        width = ctx._sum_width(self.size)
        out = c.new("ckl_inner_sum", ctx._h, x._h, 1, width) if width > 1 else x._object
        return Ciphertext(ctx, out, x.level, x.scale, 1)

    def swap_rows(self) -> Ciphertext:
        """Exchanges the two halves of the slots (BFV and BGV)."""
        return self.context._swap_rows(self)

    def polynomial(self, coefficients) -> Ciphertext:
        """c[0] + c[1] x + c[2] x^2 + ... for each value x. A degree d uses about log2(d + 1) levels."""
        return self.context._polynomial(self, coefficients)

    def to_bytes(self) -> bytes:
        data = c.take_bytes("ckl_ciphertext_save", self._h)
        return c.pack([_CIPHERTEXT_FORMAT, self.size.to_bytes(8, "little"), data])


class Selector:
    """An encrypted small integer that multiplies ciphertexts (see Context.selector)."""

    __slots__ = ("context", "_object", "level")

    def __init__(self, context: Context, handle: c.Object, level: int):
        self.context, self._object, self.level = context, handle, level

    def __mul__(self, x: Ciphertext) -> Ciphertext:
        ctx = self.context
        ctx._check(x)
        if x.level < self.level:
            raise LattigoError(f"the selector was made for level {self.level} and the ciphertext is at {x.level}; "
                               f"make it with selector(value, level={x.level})")
        x = ctx._lower(x, self.level)
        out = c.new("ckl_selector_mul", ctx._h, x._h, self._object.handle)
        return Ciphertext(ctx, out, x.level, x.scale, x.size)

    __rmul__ = __mul__

    def to_bytes(self) -> bytes:
        return c.pack([_SELECTOR_FORMAT, self.level.to_bytes(8, "little"),
                       c.take_bytes("ckl_selector_save", self._object.handle)])


class Matrix:
    """A plaintext matrix, encoded by diagonals; the encodings are kept for the next products."""

    __array_ufunc__ = None

    def __init__(self, context: Context, values):
        values = context._matrix_values(values)
        if values.ndim != 2 or not values.size or max(values.shape) > context.row:
            raise ValueError(f"expected a matrix of at most {context.row} rows and columns, not shape {values.shape}")
        self.context, self.shape = context, values.shape
        rows, columns = np.nonzero(values)
        offsets = (columns - rows) % context.row
        self._indices = np.unique(offsets).astype(np.int64)
        if not len(self._indices):
            self._indices = np.zeros(1, np.int64)
        self._diagonals = np.zeros((len(self._indices), context.row), values.dtype)
        self._diagonals[np.searchsorted(self._indices, offsets), rows] = values[rows, columns]
        self._encoded: dict[int, c.Object] = {}

    @property
    def elements(self) -> set[int]:
        found = c.take_handles("ckl_galois_matrix", self.context._h, c.integers(self._indices), len(self._indices))
        return set(found) - {1}

    def __matmul__(self, x: Ciphertext) -> Ciphertext:
        ctx = self.context
        ctx._check(x)
        if x.size > self.shape[1]:
            raise ValueError(f"a matrix of {self.shape[1]} columns and a vector of {x.size} values")
        ctx._needs_level(x)
        ctx._need(self.elements, "this matrix; rotation_keys(matrices=[matrix])")
        x = ctx._canonical(x)
        encoded = self._encoded.get(x.level)
        if encoded is None:
            encoded = self._encoded[x.level] = ctx._encode_matrix(self._indices, self._diagonals, x.level)
        out = c.new("ckl_matrix_mul", ctx._h, x._h, encoded.handle)
        return ctx._after_product(out, x.level, x.scale, ctx._scale(x.level), self.shape[0])


def _restore(parameters: dict) -> Context:
    from ._ckks import CKKS
    from ._integers import BFV, BGV

    schemes = {"BFV": BFV, "BGV": BGV, "CKKS": CKKS}
    if not isinstance(parameters, dict) or parameters.get("scheme") not in schemes:
        raise ValueError("unknown scheme")
    context = object.__new__(schemes[parameters["scheme"]])
    Context.__init__(context)
    context._build(parameters)
    return context


def load(data: bytes) -> Context:
    """Reads a context written by ``Context.to_bytes()``."""
    parts = c.unpack(data)
    if len(parts) != 7 or parts[0] != _CONTEXT_FORMAT:
        raise ValueError("not a context of this package")
    context = _restore(json.loads(parts[1]))
    context._load_keys(parts[2:])
    return context
