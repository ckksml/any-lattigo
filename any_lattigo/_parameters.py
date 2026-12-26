"""Choice of the ring and of the primes, within the security tables."""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable

#: largest log2(QP) by ring dimension for 128, 192 and 256 bits of security: the table of the Homomorphic Encryption
#: Standard for uniform ternary secrets and classical attacks, extended to 2^16 and 2^17 as in OpenFHE
MAX_MODULUS_BITS = {
    1 << 10: {128: 27, 192: 19, 256: 14},
    1 << 11: {128: 54, 192: 37, 256: 29},
    1 << 12: {128: 109, 192: 75, 256: 58},
    1 << 13: {128: 218, 192: 152, 256: 118},
    1 << 14: {128: 438, 192: 305, 256: 237},
    1 << 15: {128: 881, 192: 611, 256: 476},
    1 << 16: {128: 1747, 192: 1199, 256: 929},
    1 << 17: {128: 3523, 192: 2411, 256: 1866},
}
MAX_PRIME_BITS = 60


def is_prime(n: int) -> bool:
    """Miller-Rabin, exact for every 64-bit integer."""
    bases = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    if n < 2:
        return False
    for p in bases:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def prime_below(bits: int, ring_dim: int, used: set[int]) -> int:
    """The largest free prime of at most ``bits`` bits that is 1 modulo twice the ring dimension."""
    step = 2 * ring_dim
    q = ((1 << bits) - 2) // step * step + 1
    while q > step:
        if q not in used and is_prime(q):
            used.add(q)
            return q
        q -= step
    raise ValueError(f"not enough primes of {bits} bits for a ring of dimension {ring_dim}")


def prime_near(target: float, ring_dim: int, used: set[int]) -> int:
    """The free prime nearest to a target, 1 modulo twice the ring dimension."""
    step = 2 * ring_dim
    base = round((target - 1) / step) * step + 1
    for k in range(1 << 20):
        for q in (base + k * step, base - k * step):
            if q > step and q not in used and is_prime(q):
                used.add(q)
                return q
    raise ValueError(f"no prime near {target:.4g} for a ring of dimension {ring_dim}")


def modulus_bits(primes: Iterable[int]) -> float:
    return sum(math.log2(q) for q in primes)


def check_security(primes: Iterable[int], ring_dim: int, security: int | None) -> None:
    if security is None:
        return
    if security not in (128, 192, 256):
        raise ValueError(f"security must be 128, 192, 256 or None, not {security!r}")
    limit = MAX_MODULUS_BITS.get(ring_dim, {}).get(security, 0)
    bits = modulus_bits(primes)
    if bits > limit:
        raise ValueError(f"a modulus of {bits:.0f} bits in a ring of dimension {ring_dim} gives less than {security} "
                         f"bits of security, which allow {limit}; use a larger ring or a smaller depth")


def special_primes(data: list[int], count: int, ring_dim: int, used: set[int]) -> list[int]:
    """Primes P of the key switch, whose product exceeds that of any ``count`` consecutive data primes."""
    group = max(modulus_bits(data[i:i + count]) for i in range(0, len(data), count))
    bits = min(61, math.ceil(group / count) + 1)
    return [prime_below(bits, ring_dim, used) for _ in range(count)]


def choose(data_primes: Callable[[int, set[int]], list[int]], rings: Iterable[int],
           security: int | None) -> tuple[int, list[int], list[int]]:
    """The smallest ring where the data primes, given by a function of the ring, and the special primes are secure,
    with the most special primes that fit: the more there are, the faster the key switch."""
    reason: ValueError | None = None
    for ring_dim in rings:
        try:
            used: set[int] = set()
            data = data_primes(ring_dim, used)
            for count in range(max(1, math.ceil(len(data) / 3)), 0, -1):
                special = special_primes(data, count, ring_dim, set(used))
                try:
                    check_security(data + special, ring_dim, security)
                except ValueError as error:
                    reason = error
                    continue
                return ring_dim, data, special
        except ValueError as error:
            reason = error
    raise reason or ValueError("no ring satisfies these parameters")


def candidate_rings(ring_dim: int | None, slots: int, slots_of: Callable[[int], int],
                    security: int | None) -> list[int]:
    if security is not None and security not in (128, 192, 256):
        raise ValueError(f"security must be 128, 192, 256 or None, not {security!r}")
    if ring_dim is None:
        rings = [n for n in MAX_MODULUS_BITS if n >= 1 << 12 and slots_of(n) >= slots]
        if not rings:
            raise ValueError(f"no ring has {slots} slots")
        return rings
    if ring_dim not in MAX_MODULUS_BITS:
        raise ValueError(f"ring_dim must be a power of two between 2^10 and 2^17, not {ring_dim}")
    if slots_of(ring_dim) < slots:
        raise ValueError(f"a ring of dimension {ring_dim} has {slots_of(ring_dim)} slots, fewer than {slots}")
    return [ring_dim]
