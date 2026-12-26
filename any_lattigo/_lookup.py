"""Lookup tables: any function of an encrypted number, computed by blind rotation as in FHEW and TFHE."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence

import numpy as np

from . import _library as c
from ._library import LattigoError
from ._parameters import check_security

_FORMAT, _INPUT, _RESULT = b"any-lattigo lookup tables 1", b"lookup input 1", b"lookup result 1"
_KEYS, _SECRET = 0, 1


class LookupTables:
    """Applies functions, step functions included, to encrypted numbers between -1 and 1.

        tables = lattigo.LookupTables()
        tables.keygen()
        x = tables.encrypt([-0.5, 0.25, 0.75])
        y = tables.apply(np.sign, x)
        tables.decrypt(y)                       # about [-1, 1, 1]

    The function is read at ``ring_dim`` points of [-1, 1] and its values must be in [-1, 1] as well. The noise moves
    the input by about 0.01 to 0.05, so a result next to a jump may fall on its other side. The default parameters have
    128 bits of security. Unlike the vectors of the other schemes, each number takes a rotation of its own.
    """

    _DEFAULT = {"input_log_dim": 9, "input_modulus": 0x3001, "log_dim": 10, "modulus": 0x7FFF801, "digit_bits": 7}

    def __init__(self):
        self._build(dict(self._DEFAULT))

    def _build(self, parameters: dict) -> None:
        if parameters != self._DEFAULT:
            raise ValueError("unknown parameters of lookup tables")
        self._parameters = parameters
        self.ring_dim = 1 << parameters["log_dim"]
        self.max_size = 1 << parameters["input_log_dim"]
        check_security([parameters["modulus"]], self.ring_dim, 128)
        self._handle = c.new("ckl_lookup_new", parameters["input_log_dim"], parameters["input_modulus"],
                             parameters["log_dim"], parameters["modulus"], parameters["digit_bits"])
        self._has_keys = self._has_secret = False

    @property
    def _h(self) -> int:
        return self._handle.handle

    def keygen(self) -> None:
        """Makes the secret keys and the keys for a server."""
        c.run("ckl_lookup_keygen", self._h)
        self._has_keys = self._has_secret = True

    def encrypt(self, values) -> LookupInput:
        """Encrypts numbers between -1 and 1, at most ``max_size`` of them, with the secret key."""
        if not self._has_secret:
            raise LattigoError("the numbers are encrypted with the secret key: call keygen() first")
        array = np.ascontiguousarray(np.atleast_1d(np.asarray(values)), dtype=np.float64)
        if array.ndim != 1 or not 1 <= len(array) <= self.max_size:
            raise ValueError(f"expected 1 to {self.max_size} numbers, not an array of shape {array.shape}")
        if not np.all(np.abs(array) <= 1):
            raise ValueError("the numbers must be between -1 and 1")
        return LookupInput(c.new("ckl_lookup_encrypt", self._h, c.doubles(array), len(array)), len(array))

    def apply(self, function: Callable[[np.ndarray], np.ndarray], x: LookupInput) -> LookupResult:
        """The function of each number. It receives an array of points and gives an array of values."""
        if not isinstance(x, LookupInput):
            raise TypeError(f"expected an encrypted input, not {type(x).__name__}")
        if not self._has_keys:
            raise LattigoError("the context has no keys: call keygen() first")
        points = -1 + 2 * np.arange(self.ring_dim) / self.ring_dim
        table = np.ascontiguousarray(np.broadcast_to(function(points), points.shape), dtype=np.float64)
        if not np.all(np.abs(table) <= 1):
            raise ValueError("the values of the function must be between -1 and 1")
        out = (c.Handle * x.size)()
        c.run("ckl_lookup_apply", self._h, x._object.handle, c.doubles(table), len(table), x.size, out)
        return LookupResult([c.Object(h) for h in out])

    def decrypt(self, x: LookupResult) -> np.ndarray:
        """The numbers of a result."""
        if not isinstance(x, LookupResult):
            raise TypeError(f"expected a result of apply(), not {type(x).__name__}")
        if not self._has_secret:
            raise LattigoError("these lookup tables have no secret key")
        out = np.empty(x.size)
        for i, part in enumerate(x._objects):
            value = np.empty(1)
            c.run("ckl_lookup_decrypt", self._h, part.handle, c.doubles(value))
            out[i] = value[0]
        return out

    # ------------------------------------------------------------------------------------------------- transport

    def to_bytes(self, *, secret_key: bool = False) -> bytes:
        """The keys. Without ``secret_key``, what a server needs to apply functions: it cannot decrypt."""
        if not self._has_keys or secret_key and not self._has_secret:
            raise LattigoError("the keys have not been made")
        keys = c.take_bytes("ckl_lookup_save", self._h, _KEYS)
        secret = c.take_bytes("ckl_lookup_save", self._h, _SECRET) if secret_key else b""
        return c.pack([_FORMAT, json.dumps(self._parameters).encode(), keys, secret])

    @classmethod
    def from_bytes(cls, data: bytes) -> LookupTables:
        parts = c.unpack(data)
        if len(parts) != 4 or parts[0] != _FORMAT:
            raise ValueError("not lookup tables of this package")
        self = object.__new__(cls)
        self._build(json.loads(parts[1]))
        c.run("ckl_lookup_load", self._h, _KEYS, parts[2], len(parts[2]))
        if parts[3]:
            c.run("ckl_lookup_load", self._h, _SECRET, parts[3], len(parts[3]))
        self._has_keys, self._has_secret = True, bool(parts[3])
        return self

    def load(self, data: bytes) -> LookupInput | LookupResult:
        """Reads an encrypted input or a result written by ``to_bytes()``."""
        parts = c.unpack(data)
        if len(parts) == 3 and parts[0] == _INPUT and len(parts[1]) == 8:
            size = int.from_bytes(parts[1], "little")
            if not 1 <= size <= self.max_size:
                raise ValueError(f"an input of {size} numbers, of at most {self.max_size}")
            return LookupInput(self._load(0, parts[2]), size)
        if len(parts) > 1 and parts[0] == _RESULT:
            return LookupResult([self._load(1, part) for part in parts[1:]])
        raise ValueError("not an input or a result of lookup tables")

    def _load(self, which: int, data: bytes) -> c.Object:
        return c.new("ckl_lookup_ciphertext_load", self._h, which, data, len(data))


class LookupInput:
    """Encrypted numbers, to which LookupTables.apply gives a function."""

    __slots__ = ("_object", "size")

    def __init__(self, handle: c.Object, size: int):
        self._object, self.size = handle, size

    def to_bytes(self) -> bytes:
        data = c.take_bytes("ckl_ciphertext_save", self._object.handle)
        return c.pack([_INPUT, self.size.to_bytes(8, "little"), data])


class LookupResult:
    """The encrypted values of a function."""

    __slots__ = ("_objects",)

    def __init__(self, objects: Sequence[c.Object]):
        self._objects = list(objects)

    @property
    def size(self) -> int:
        return len(self._objects)

    def to_bytes(self) -> bytes:
        return c.pack([_RESULT, *(c.take_bytes("ckl_ciphertext_save", part.handle) for part in self._objects)])
