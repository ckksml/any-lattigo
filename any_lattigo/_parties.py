"""Computations on the data of several parties, under a key that none of them has.

Each party keeps a share of the secret key. A server, which has no secret, computes on ciphertexts of all of them, and
a result is decrypted only if the parties, or as many as an agreed threshold, take part:

    parameters = lattigo.CKKS(depth=3)
    server = lattigo.Server(parameters, parties=3, rotations=[1])
    parties = [lattigo.Party(parameters, i, server.setup) for i in range(3)]

    answer = server.round1([p.round1() for p in parties])
    server.round2([p.round2(answer) for p in parties])

    a, b, c = (server.context.load(p.encrypt(x)) for p, x in zip(parties, vectors))
    result = (a * b + c).to_bytes()
    shares = [p.decryption_share(result, receiver=0) for p in parties]
    parties[0].decrypt(server.combine(result, shares))

Everything that parties and server exchange is bytes. The protocols are those of Lattigo, which protect the parties
from each other and from the server as long as all of them follow the protocol, and all but one may share what they
know. The messages need channels that authenticate their senders; those of ``deal()`` must be secret as well.
"""

from __future__ import annotations

import json
import math
import secrets
from collections.abc import Iterable, Sequence

import numpy as np

from . import _library as c
from ._context import Ciphertext, Context, _restore
from ._library import LattigoError

_SETUP = b"any-lattigo parties 1"
_CONJUGATE = -(1 << 63)  # stands for the conjugation (CKKS) or the exchange of the rows (BGV, BFV) in the lists of keys


class Server:
    """Combines the messages of the parties and computes. ``context`` is ready after round2().

    parameters
        a context, of which only the parameters are used.
    rotations, sums, matrices, swap_rows, conjugate
        the keys the computation needs, as in Context.rotation_keys(). They cannot be added later.
    """

    def __init__(self, parameters: Context, parties: int, rotations: Iterable[int] = (), *, sums: Iterable[int] = (),
                 matrices: Iterable = (), swap_rows: bool = False, conjugate: bool = False):
        if parties < 2:
            raise ValueError("two parties or more are needed")
        self.context, self.parties = _shared(parameters._parameters), int(parties)
        elements = {self.context._rotation(k) for k in rotations}
        for size in sums:
            elements.update(self.context._sum_elements(size))
        for m in matrices:
            elements.update(self.context.matrix(m).elements)
        if swap_rows or conjugate:
            elements.add(self.context._conjugation())
        self._steps = _steps(self.context, elements - {1})
        self._seed = secrets.token_bytes(32)
        #: what every party needs to begin; it is public
        self.setup = c.pack([_SETUP, json.dumps({"parameters": parameters._parameters, "parties": self.parties,
                                                 "steps": self._steps}).encode(), self._seed])
        self._round = 1

    def round1(self, messages: Sequence[bytes]) -> bytes:
        """Takes the first message of every party, in order, and gives the answer to send to all of them."""
        if self._round != 1:
            raise LattigoError("the first round is over")
        data, steps = self._joined(messages), np.array(self._steps, np.int64)
        answer = c.take_bytes("ckl_mp_server_round1", self.context._h, self._seed, len(self._seed), c.integers(steps),
                              len(steps), data, len(data))
        self._round = 2
        return answer

    def round2(self, messages: Sequence[bytes]) -> None:
        """Takes the second message of every party, in order. The context can then compute."""
        if self._round != 2:
            raise LattigoError("round1() comes before round2(), and each of them once")
        data = self._joined(messages)
        c.run("ckl_mp_server_round2", self.context._h, data, len(data))
        self.context._has_public = True
        self.context._read_owned()
        self._round = 3

    def combine(self, ciphertext: bytes, shares: Sequence[bytes]) -> bytes:
        """Joins the decryption shares: a ciphertext that only the receiver can decrypt."""
        x, data = self.context.load(ciphertext), c.pack(shares)
        return self.context._wrap(c.new("ckl_mp_decrypt_combine", self.context._h, x._h, data, len(data)),
                                  x.size).to_bytes()

    def refresh_request(self, ciphertext: bytes) -> bytes:
        """What the parties need to refresh a ciphertext, each with refresh_share(). It is public, and new each time."""
        return c.pack([secrets.token_bytes(32), ciphertext])

    def refresh(self, request: bytes, shares: Sequence[bytes]) -> Ciphertext:
        """The ciphertext of the request with all its levels again, from the shares of the parties."""
        seed, ciphertext = _request(request)
        x, data = self.context.load(ciphertext), c.pack(shares)
        return self.context._wrap(c.new("ckl_mp_refresh_combine", self.context._h, x._h, seed, len(seed), data,
                                        len(data)), x.size)

    def _joined(self, messages: Sequence[bytes]) -> bytes:
        if len(messages) != self.parties:
            raise ValueError(f"{len(messages)} messages for {self.parties} parties")
        return c.pack(messages)


class Party:
    """A party, with its share of the secret key. ``index`` counts from 0, in the order the server uses."""

    def __init__(self, parameters: Context, index: int, setup: bytes):
        parts = c.unpack(setup)
        if len(parts) != 3 or parts[0] != _SETUP:
            raise ValueError("not the setup of a Server")
        values = json.loads(parts[1])
        if values["parameters"] != parameters._parameters:
            # a server must not choose the parameters: weak ones would reveal the data
            raise ValueError("the server uses other parameters than those this party accepts")
        self.parties = int(values["parties"])
        if not 0 <= index < self.parties:
            raise ValueError(f"index must be between 0 and {self.parties - 1}, not {index}")
        self.index, self.context = int(index), _shared(parameters._parameters)
        self._steps, self._seed = np.array(values["steps"], np.int64), parts[2]
        self._active, self._threshold = self.parties, None
        self._refreshed: set[bytes] = set()
        self._round = 1

    def round1(self) -> bytes:
        """Makes the share of the secret key and gives the first message for the server."""
        if self._round != 1:
            raise LattigoError("the first round is over")
        message = c.take_bytes("ckl_mp_party_round1", self.context._h, self._seed, len(self._seed),
                               c.integers(self._steps), len(self._steps))
        self._round = 2
        return message

    def round2(self, answer: bytes) -> bytes:
        """Takes the server's answer and gives the second message. The party can then encrypt."""
        if self._round != 2:
            raise LattigoError("round1() comes before round2(), and each of them once")
        message = c.take_bytes("ckl_mp_party_round2", self.context._h, answer, len(answer))
        self.context._has_public = self.context._has_secret = True
        self._round = 3
        return message

    def _ready(self) -> None:
        if self._round != 3:
            raise LattigoError("the keys are not ready: round1() and round2() come first")

    def encrypt(self, values) -> bytes:
        """Encrypts a vector for the server."""
        self._ready()
        return self.context.encrypt(values).to_bytes()

    def decryption_share(self, ciphertext: bytes, receiver: int, noise_bits: float | None = None) -> bytes:
        """This party's part in the decryption of a ciphertext, whose values only the party ``receiver`` will read.

        Look at what is being decrypted before you agree: the share opens any ciphertext it is made for. A noise
        of ``noise_bits`` bits hides the key in it, better the further it is above the noise of the ciphertext, some 15
        bits. In BFV and BGV it does not change the values, and the default is the largest that the ciphertext allows,
        up to 100 bits. In CKKS it is part of the result: the default leaves errors of about 0.001, so it is only 23 bits
        with ``scale_bits=40``. Use a larger ``scale_bits``, such as 55, to hide the key better.
        """
        self._ready()
        if not 0 <= receiver < self.parties:
            raise ValueError(f"receiver must be between 0 and {self.parties - 1}, not {receiver}")
        x = self.context.load(ciphertext)
        return c.take_bytes("ckl_mp_decrypt_share", self.context._h, x._h, int(receiver),
                            2.0 ** self._noise_bits(x, noise_bits))

    def decrypt(self, ciphertext: bytes, size: int | None = None) -> np.ndarray:
        """Decrypts what Server.combine() made for this party."""
        self._ready()
        return self.context.decrypt(self.context.load(ciphertext), size)

    # ------------------------------------------------------------------------------------------------- threshold

    def deal(self, threshold: int) -> list[bytes]:
        """Splits the share so that any ``threshold`` parties can decrypt without the others. Message i is for party i
        only: whoever reads all the messages has the share."""
        self._ready()
        self._threshold = None
        return c.unpack(c.take_bytes("ckl_mp_threshold_deal", self.context._h, int(threshold), self.parties))

    def collect(self, threshold: int, messages: Sequence[bytes]) -> None:
        """Takes the message for this party of every deal(), its own included, in the order of the parties."""
        self._ready()
        if len(messages) != self.parties:
            raise ValueError(f"{len(messages)} messages for {self.parties} parties")
        data = c.pack(messages)
        c.run("ckl_mp_threshold_collect", self.context._h, int(threshold), self.index, data, len(data))
        self._threshold = int(threshold)

    def choose(self, parties: Sequence[int] | None) -> None:
        """Names the parties of the next shares, as many as the threshold; all of them must choose the same. ``None``
        goes back to all the parties."""
        if self._threshold is None:
            raise LattigoError("the parties have not agreed on a threshold: deal() and collect() come first")
        chosen = np.array([] if parties is None else sorted(parties), np.int64)
        if parties is not None and not len(chosen):
            raise ValueError("no parties were chosen")
        c.run("ckl_mp_threshold_choose", self.context._h, c.integers(chosen), len(chosen))
        self._active = len(chosen) or self.parties

    # --------------------------------------------------------------------------------------------------- refresh

    def refresh_share(self, request: bytes, noise_bits: float | None = None) -> bytes:
        """This party's part in renewing the levels of a ciphertext. It reveals nothing about the values."""
        self._ready()
        seed, ciphertext = _request(request)
        if seed in self._refreshed:
            raise LattigoError("a share was already made for this request; a second one could reveal the key")
        x = self.context.load(ciphertext)
        share = c.take_bytes("ckl_mp_refresh_share", self.context._h, x._h, seed, len(seed), self._active,
                             2.0 ** self._noise_bits(x, noise_bits))
        self._refreshed.add(seed)
        return share

    def _noise_bits(self, x: Ciphertext, noise_bits: float | None) -> float:
        primes = self.context._parameters["q"][:x.level + 1]
        room = sum(math.log2(q) for q in primes) - math.log2(self.parties) - 6
        if self.context.scheme == "CKKS":
            # the errors of the values are about 2^noise_bits sqrt(N parties) / 2^scale_bits
            spread = math.log2(self.context.ring_dim * self.parties) / 2
            largest, default = room - spread, self.context.scale_bits - 10 - spread
        else:
            largest = room - math.log2(self.context.plain_modulus)
            default = min(100.0, largest - 6)
        bits = float(default if noise_bits is None else noise_bits)
        if not 4 <= bits <= largest:
            raise ValueError(f"noise_bits must be between 4 and {largest:.0f} for this ciphertext, not {bits:.0f}")
        return bits


def _shared(parameters: dict) -> Context:
    if parameters.get("bootstrapping"):
        raise ValueError("bootstrapping keys cannot be made by several parties; use refresh_request() instead")
    context = _restore(parameters)
    context._is_party = True
    return context


def _steps(context: Context, elements: Iterable[int]) -> list[int]:
    conjugation, steps = context._conjugation(), []
    for element in sorted(elements):
        if element == conjugation:
            steps.append(_CONJUGATE)
            continue
        step = np.empty(1, np.int64)
        c.run("ckl_galois_step", context._h, element, c.integers(step))
        steps.append(int(step[0]))
    return steps


def _request(request: bytes) -> tuple[bytes, bytes]:
    parts = c.unpack(request)
    if len(parts) != 2 or len(parts[0]) != 32:
        raise ValueError("not a request of Server.refresh_request()")
    return parts[0], parts[1]
