"""A C library over Lattigo's CKKS scheme, for ctypes or any language that can call C.

This package ships only the compiled library; it has no Python dependencies and works with any CPython 3.
"""

from __future__ import annotations

import os
import sys

__version__ = "0.1.0"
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
