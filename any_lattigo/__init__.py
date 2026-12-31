"""Lattigo for Python: the CKKS, BGV and BFV schemes, lookup tables and computations with several parties.

    import any_lattigo as lattigo

    ctx = lattigo.BFV(depth=2)
    ctx.keygen()
    a = ctx.encrypt([1, 2, 3])
    ctx.decrypt(a * a + 1)          # array([ 2,  5, 10])

``library_path()`` gives the compiled C library, for programs that call it directly; importing the package does not
load it, nor NumPy.
"""

from __future__ import annotations

import os
import sys

__version__ = "0.1.2"
#: the Lattigo release the library is built from
LATTIGO_VERSION = "6.3.0"

_NAMES = {"win32": "any_lattigo.dll", "darwin": "libany_lattigo.dylib"}


def library_name() -> str:
    """File name of the library on this platform."""
    return _NAMES.get(sys.platform, "libany_lattigo.so")


def library_path() -> str:
    """Absolute path of the compiled library."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), library_name())
    if not os.path.isfile(path):
        raise ImportError(f"any-lattigo is installed without its library ({path}); reinstall it with "
                          "pip install --force-reinstall any-lattigo")
    return path


_EXPORTS = {
    "BFV": "_integers", "BGV": "_integers", "CKKS": "_ckks", "LookupTables": "_lookup",
    "Party": "_parties", "Server": "_parties", "Ciphertext": "_context", "load": "_context",
    "LattigoError": "_library", "set_threads": "_library",
}
__all__ = ["LATTIGO_VERSION", "library_name", "library_path", *_EXPORTS]


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib import import_module

    value = globals()[name] = getattr(import_module(f".{_EXPORTS[name]}", __name__), name)
    return value


def __dir__():
    return sorted({*globals(), *_EXPORTS})
