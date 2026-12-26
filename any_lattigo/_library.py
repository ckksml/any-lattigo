"""The compiled library, loaded once: the C functions, their errors and the objects they return."""

from __future__ import annotations

import ctypes
import os
import threading
from collections.abc import Sequence

import numpy as np

from . import library_path

Handle = ctypes.c_uint64
_HP = ctypes.POINTER(Handle)
_BYTES = ctypes.POINTER(ctypes.c_ubyte)
_BP, _NP = ctypes.POINTER(_BYTES), ctypes.POINTER(ctypes.c_size_t)
_DP, _I64P = ctypes.POINTER(ctypes.c_double), ctypes.POINTER(ctypes.c_int64)
_int, _i64, _double, _size, _data = ctypes.c_int, ctypes.c_int64, ctypes.c_double, ctypes.c_size_t, ctypes.c_char_p

# argument types of the functions (the exports of the .go files); all of them return an error code
_FUNCTIONS = {
    "ckl_context_new": [_int, _HP, _int, _HP, _int, _HP],
    "ckl_int_context_new": [_int, _HP, _int, _HP, _int, Handle, _int, _HP],
    "ckl_set_scale": [Handle, _int],
    "ckl_boot_setup": [Handle, _int, _DP, ctypes.POINTER(_int)],
    "ckl_keygen": [Handle, _I64P, _int],
    "ckl_key_save": [Handle, _int, _BP, _NP],
    "ckl_key_load": [Handle, _int, _data, _size],
    "ckl_keygen_galois": [Handle, _HP, _int],
    "ckl_galois_rotation": [Handle, _i64, _HP],
    "ckl_galois_conjugate": [Handle, _HP],
    "ckl_galois_step": [Handle, Handle, _I64P],
    "ckl_galois_keys": [Handle, _HP, _int, ctypes.POINTER(_int)],
    "ckl_galois_inner_sum": [Handle, _int, _int, _HP, _int, ctypes.POINTER(_int)],
    "ckl_galois_matrix": [Handle, _I64P, _int, _HP, _int, ctypes.POINTER(_int)],
    "ckl_plaintext": [Handle, _DP, _int, _int, _double, _HP],
    "ckl_plaintext_complex": [Handle, _DP, _DP, _int, _int, _double, _HP],
    "ckl_encrypt": [Handle, _DP, _int, _int, _double, _HP],
    "ckl_encrypt_complex": [Handle, _DP, _DP, _int, _int, _double, _HP],
    "ckl_decrypt": [Handle, Handle, _DP, _int],
    "ckl_decrypt_complex": [Handle, Handle, _DP, _DP, _int],
    "ckl_add": [Handle, Handle, Handle, _HP],
    "ckl_sub": [Handle, Handle, Handle, _HP],
    "ckl_mul": [Handle, Handle, Handle, _HP],
    "ckl_add_plain": [Handle, Handle, Handle, _HP],
    "ckl_mul_plain": [Handle, Handle, Handle, _HP],
    "ckl_add_const": [Handle, Handle, _double, _HP],
    "ckl_mul_const": [Handle, Handle, _double, _double, _HP],
    "ckl_neg": [Handle, Handle, _HP],
    "ckl_rescale": [Handle, Handle, _double, _HP],
    "ckl_drop_level": [Handle, Handle, _int, _HP],
    "ckl_rotate": [Handle, Handle, _i64, _HP],
    "ckl_conjugate": [Handle, Handle, _HP],
    "ckl_bootstrap": [Handle, Handle, _int, _HP],
    "ckl_info": [Handle, ctypes.POINTER(_int), _DP],
    "ckl_ciphertext_save": [Handle, _BP, _NP],
    "ckl_ciphertext_load": [Handle, _data, _size, _HP],
    "ckl_inner_sum": [Handle, Handle, _int, _int, _HP],
    "ckl_matrix_new": [Handle, _I64P, _int, _DP, _int, _double, _HP],
    "ckl_int_matrix_new": [Handle, _I64P, _int, _I64P, _int, _HP],
    "ckl_matrix_mul": [Handle, Handle, Handle, _HP],
    "ckl_poly": [Handle, Handle, _DP, _int, _int, _double, _HP],
    "ckl_compare": [Handle, Handle, Handle, _int, _HP],
    "ckl_inverse": [Handle, Handle, _double, _double, _int, _HP],
    "ckl_int_plaintext": [Handle, _I64P, _int, _int, _HP],
    "ckl_int_encrypt": [Handle, _I64P, _int, _int, _HP],
    "ckl_int_decrypt": [Handle, Handle, _I64P, _int],
    "ckl_int_noise_budget": [Handle, Handle, _DP],
    "ckl_int_add": [Handle, Handle, Handle, _HP],
    "ckl_int_sub": [Handle, Handle, Handle, _HP],
    "ckl_int_mul": [Handle, Handle, Handle, _HP],
    "ckl_int_add_const": [Handle, Handle, _i64, _HP],
    "ckl_int_mul_const": [Handle, Handle, _i64, _HP],
    "ckl_int_rescale": [Handle, Handle, _HP],
    "ckl_int_drop_level": [Handle, Handle, _int, _HP],
    "ckl_int_rotate": [Handle, Handle, _i64, _HP],
    "ckl_int_swap_rows": [Handle, Handle, _HP],
    "ckl_int_poly": [Handle, Handle, _I64P, _int, _HP],
    "ckl_selector_encrypt": [Handle, _i64, _int, _HP],
    "ckl_selector_mul": [Handle, Handle, Handle, _HP],
    "ckl_selector_save": [Handle, _BP, _NP],
    "ckl_selector_load": [Handle, _int, _data, _size, _HP],
    "ckl_lookup_new": [_int, Handle, _int, Handle, _int, _HP],
    "ckl_lookup_keygen": [Handle],
    "ckl_lookup_encrypt": [Handle, _DP, _int, _HP],
    "ckl_lookup_apply": [Handle, Handle, _DP, _int, _int, _HP],
    "ckl_lookup_decrypt": [Handle, Handle, _DP],
    "ckl_lookup_save": [Handle, _int, _BP, _NP],
    "ckl_lookup_load": [Handle, _int, _data, _size],
    "ckl_lookup_ciphertext_load": [Handle, _int, _data, _size, _HP],
    "ckl_mp_party_round1": [Handle, _data, _size, _I64P, _int, _BP, _NP],
    "ckl_mp_server_round1": [Handle, _data, _size, _I64P, _int, _data, _size, _BP, _NP],
    "ckl_mp_party_round2": [Handle, _data, _size, _BP, _NP],
    "ckl_mp_server_round2": [Handle, _data, _size],
    "ckl_mp_decrypt_share": [Handle, Handle, _int, _double, _BP, _NP],
    "ckl_mp_decrypt_combine": [Handle, Handle, _data, _size, _HP],
    "ckl_mp_threshold_deal": [Handle, _int, _int, _BP, _NP],
    "ckl_mp_threshold_collect": [Handle, _int, _int, _data, _size],
    "ckl_mp_threshold_choose": [Handle, _I64P, _int],
    "ckl_mp_refresh_share": [Handle, Handle, _data, _size, _int, _double, _BP, _NP],
    "ckl_mp_refresh_combine": [Handle, Handle, _data, _size, _data, _size, _HP],
}


class LattigoError(RuntimeError):
    """An error reported by Lattigo or by the bridge."""


_lib = None
_loading = threading.Lock()
_forked = False


def _after_fork() -> None:
    global _forked
    _forked = _lib is not None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def library() -> ctypes.CDLL:
    global _lib
    if _forked:
        # the threads of the Go runtime do not exist in the child: any call would wait forever
        raise LattigoError("this process was forked after Lattigo was loaded, which Go does not support; "
                           'use the "spawn" start method of multiprocessing')
    if _lib is None:
        with _loading:
            if _lib is None:
                lib = ctypes.CDLL(library_path())
                for name, arguments in _FUNCTIONS.items():
                    function = getattr(lib, name)
                    function.argtypes, function.restype = arguments, _int
                lib.ckl_last_error.argtypes = [_int, ctypes.c_char_p, _int]
                lib.ckl_free.argtypes, lib.ckl_free.restype = [Handle], None
                lib.ckl_buffer_free.argtypes, lib.ckl_buffer_free.restype = [ctypes.c_void_p], None
                lib.ckl_slots.argtypes, lib.ckl_set_threads.argtypes = [Handle], [_int]
                lib.ckl_set_threads.restype = None
                _lib = lib
    return _lib


def run(name: str, *arguments) -> None:
    """Calls a function and raises its error."""
    lib = library()
    code = getattr(lib, name)(*arguments)
    if code:
        message = ctypes.create_string_buffer(2048)
        lib.ckl_last_error(code, message, len(message))
        raise LattigoError(message.value.decode(errors="replace"))


class Object:
    """An object of the library, freed with the last reference to it."""

    __slots__ = ("handle", "_free")

    def __init__(self, handle: int):
        self.handle, self._free = handle, library().ckl_free

    def __del__(self):
        if not _forked and getattr(self, "handle", 0):
            self._free(self.handle)


def new(name: str, *arguments) -> Object:
    """Calls a function whose last argument receives an object."""
    out = Handle()
    run(name, *arguments, ctypes.byref(out))
    return Object(out.value)


def take_bytes(name: str, *arguments) -> bytes:
    """Calls a function whose last two arguments receive a buffer."""
    data, size = _BYTES(), ctypes.c_size_t()
    run(name, *arguments, ctypes.byref(data), ctypes.byref(size))
    try:
        if not size.value:
            return b""
        # ctypes.string_at takes a 32-bit size, and evaluation keys can be larger
        return bytes(memoryview((ctypes.c_ubyte * size.value).from_address(ctypes.addressof(data.contents))))
    finally:
        library().ckl_buffer_free(data)


def take_handles(name: str, *arguments) -> list[int]:
    """Calls a function that fills a buffer of 64-bit integers, first asking for its size."""
    count = _int()
    run(name, *arguments, None, 0, ctypes.byref(count))
    if not count.value:
        return []
    buffer = (Handle * count.value)()
    run(name, *arguments, buffer, count.value, ctypes.byref(count))
    return list(buffer)


def unsigned(values: Sequence[int]):
    return (Handle * len(values))(*values)


def doubles(array: np.ndarray):
    return array.ctypes.data_as(_DP)


def integers(array: np.ndarray):
    return array.ctypes.data_as(_I64P)


def pack(parts: Sequence[bytes]) -> bytes:
    """A list of byte strings as one: a 32-bit count, then the 64-bit length and the bytes of each."""
    return b"".join([len(parts).to_bytes(4, "little"), *(b for p in parts for b in (len(p).to_bytes(8, "little"), p))])


def unpack(data: bytes) -> list[bytes]:
    data = bytes(data)
    count, position, parts = int.from_bytes(data[:4], "little"), 4, []
    if len(data) < 4 or count > (len(data) - 4) // 8:
        raise ValueError("malformed data")
    for _ in range(count):
        size = int.from_bytes(data[position:position + 8], "little")
        position += 8
        if position > len(data) or size > len(data) - position:
            raise ValueError("truncated data")
        parts.append(data[position:position + size])
        position += size
    if position != len(data):
        raise ValueError("malformed data: trailing bytes")
    return parts


def set_threads(count: int) -> None:
    """Number of operations that Lattigo runs at the same time (all the cores at first)."""
    if count < 1:
        raise ValueError("at least one thread is needed")
    library().ckl_set_threads(int(count))
