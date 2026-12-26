"""The Python interface: BFV, BGV and CKKS, their circuits, lookup tables and computations of several parties."""

import subprocess
import sys

import numpy as np
import pytest

import any_lattigo as lattigo

SMALL = {"ring_dim": 1 << 11, "security": None}  # fast, and not secure: only for tests


@pytest.fixture(scope="module", params=["BFV", "BGV"])
def integers(request):
    context = getattr(lattigo, request.param)(depth=3)
    context.keygen()
    return context


@pytest.fixture(scope="module")
def ckks():
    context = lattigo.CKKS(depth=5)
    context.keygen()
    return context


@pytest.fixture(scope="module")
def deep():
    context = lattigo.CKKS(depth=64, scale_bits=45, ring_dim=1 << 10, security=None)
    context.keygen()
    return context


def close(got, want, tolerance=1e-5):
    np.testing.assert_allclose(got, want, rtol=0, atol=tolerance)


# ------------------------------------------------------------------------------------------------------------ integers


def test_integer_arithmetic_is_exact(integers):
    x, y = np.array([1, 2, -3]), np.array([4, -5, 6])
    a, b, decrypt = integers.encrypt(x), integers.encrypt(y), integers.decrypt
    np.testing.assert_array_equal(decrypt(a + b), x + y)
    np.testing.assert_array_equal(decrypt(2 * a * b - a + 10), 2 * x * y - x + 10)
    np.testing.assert_array_equal(decrypt(1 - a), 1 - x)
    np.testing.assert_array_equal(decrypt(np.array([1, 0, 2]) * a), [1, 0, -6])
    np.testing.assert_array_equal(decrypt(a**3), x**3)
    np.testing.assert_array_equal(decrypt(a.polynomial([7, -1, 2])), 7 - x + 2 * x**2)


def test_full_depth_in_every_slot(integers):
    t, x = integers.plain_modulus, np.random.default_rng(0).integers(-30000, 30000, integers.slots)
    a = integers.encrypt(x)
    product, want = a, x.astype(object)
    for _ in range(3):
        product, want = product * a, want * x
    np.testing.assert_array_equal(integers.decrypt(product) % t, (want % t).astype(np.int64))


@pytest.mark.parametrize("half", [32768, -32768, 65536])
def test_values_at_the_edge_of_the_modulus(integers, half):
    got = integers.decrypt(integers.encrypt([half]))[0]
    assert (got - half) % 65537 == 0 and -32768 <= got <= 32768


def test_integer_rotations_sums_and_matrices(integers):
    x, y, m = np.array([1, 2, 3]), np.array([4, 5, 6]), np.array([[1, 2, 3], [-1, 0, 1], [0, 0, 5], [1, 1, 1]])
    a, b, decrypt = integers.encrypt(x), integers.encrypt(y), integers.decrypt
    np.testing.assert_array_equal(decrypt(a.rotate(1), 3), [2, 3, 0])
    np.testing.assert_array_equal(decrypt(a.rotate(-1), 5), [0, 1, 2, 3, 0])
    np.testing.assert_array_equal(decrypt(a.swap_rows())[integers.row:][:3], x)
    np.testing.assert_array_equal(decrypt(m @ a), m @ x)
    assert decrypt(integers.dot(a, b)) == x @ y
    assert decrypt(a.polynomial([7, 0, 1]).sum()) == (7 + x**2).sum()  # the constant is not in the empty slots
    full = np.random.default_rng(1).integers(-3, 3, integers.slots)
    assert decrypt(integers.encrypt(full).sum()) == full.sum()


def test_selector_chooses_without_revealing(integers):
    a, b = integers.encrypt([1, 2]), integers.encrypt([3, 4])
    for value, want in ((1, [1, 2]), (0, [3, 4])):
        np.testing.assert_array_equal(integers.decrypt(integers.select(integers.selector(value), a, b)), want)


def test_a_server_computes_without_the_secret_key(integers):
    integers.rotation_keys([1])
    server = lattigo.load(integers.to_bytes())
    a, b = (server.load(integers.encrypt(v).to_bytes()) for v in ([1, 2, 3], [4, 5, 6]))
    np.testing.assert_array_equal(integers.decrypt(integers.load((a * b + 1).to_bytes())), [5, 11, 19])
    selector = server.load(integers.selector(0).to_bytes())
    np.testing.assert_array_equal(integers.decrypt(integers.load(server.select(selector, a, b).to_bytes())), [4, 5, 6])
    with pytest.raises(lattigo.LattigoError, match="no secret key"):
        server.decrypt(a)
    with pytest.raises(lattigo.LattigoError, match="no key for the rotation by 9"):
        a.rotate(9)
    owner = lattigo.load(integers.to_bytes(secret_key=True))
    np.testing.assert_array_equal(owner.decrypt(owner.load(a.to_bytes())), [1, 2, 3])


def test_integer_mistakes_are_explained(integers):
    a = integers.encrypt([1])
    with pytest.raises(TypeError, match="CKKS takes"):
        integers.encrypt([1.5])
    with pytest.raises(ValueError, match="outside the plaintext modulus"):
        integers.encrypt([70000])
    with pytest.raises(ValueError, match="another context"):
        a + lattigo.load(integers.to_bytes()).load(a.to_bytes())
    with pytest.raises(lattigo.LattigoError, match="larger depth"):
        integers.decrypt(a**256)
    with pytest.raises(ValueError, match="not 1 modulo twice"):
        type(integers)(plain_modulus=257)


# ---------------------------------------------------------------------------------------------------------------- CKKS

RNG = np.random.default_rng(2)
U, V = RNG.uniform(-1, 1, (2, 100))


def test_ckks_arithmetic(ckks):
    a, b, decrypt = ckks.encrypt(U), ckks.encrypt(V), ckks.decrypt
    close(decrypt(2 * a * b - a + 0.5), 2 * U * V - U + 0.5)
    close(decrypt(a * a * a + b * a + V), U**3 + U * V + V)  # operands of different levels
    close(decrypt((a * b * a) * b * a), U**3 * V**2)
    close(decrypt(a.rotate(5), 95), U[5:])
    close(decrypt(a.sum()), U.sum())
    close(decrypt(ckks.dot(a, b)), U @ V)
    matrix = RNG.uniform(-1, 1, (40, 100))
    close(decrypt(matrix @ a), matrix @ U)


def test_ckks_complex_numbers(ckks):
    z = U + 1j * V
    a = ckks.encrypt(z)
    close(ckks.decrypt_complex(a * a), z**2)
    close(ckks.decrypt_complex(ckks.conjugate(a)), z.conj())
    close(ckks.decrypt_complex(ckks.encrypt(U) * 1j), 1j * U)


@pytest.mark.parametrize("function, interval", [(np.tanh, (-1, 1)), (np.log, (1, 3)), (np.exp, (-2, 1))])
def test_ckks_polynomials(ckks, function, interval):
    low, high = interval
    x = low + (U + 1) / 2 * (high - low)
    coefficients = np.polynomial.Chebyshev.interpolate(function, 15, interval).coef
    y = ckks.chebyshev(ckks.encrypt(x), coefficients, interval)
    close(ckks.decrypt(y), function(x))
    close(ckks.decrypt(y.sum()), function(x).sum(), 1e-3)
    close(ckks.decrypt(ckks.encrypt(U).polynomial([0.7, 1, 0, 2])), 0.7 + U + 2 * U**3)


@pytest.mark.parametrize("depth", [1, 3, 8])  # with one special prime and with more
def test_ckks_selector_at_every_level(depth):
    context = lattigo.CKKS(depth, **SMALL)
    context.keygen()
    a = context.encrypt(U)
    for level in range(depth + 1):
        close(context.decrypt(context.selector(1, level) * a), U, 1e-4)
        close(context.decrypt(context.selector(0, level) * a), 0 * U, 1e-4)


SIGNED = np.concatenate([np.linspace(-0.9, -0.05, 20), np.linspace(0.05, 0.9, 21)])


def test_ckks_comparisons(deep):
    a, b = deep.encrypt(SIGNED), deep.encrypt(SIGNED[::-1] / 10)
    sign = deep.sign(a)
    close(deep.decrypt(sign), np.sign(SIGNED))
    close(deep.decrypt(sign.sum()), 1)
    close(deep.decrypt(deep.step(a) * a * 2), 2 * np.maximum(SIGNED, 0))
    close(deep.decrypt(deep.maximum(a, b)), np.maximum(SIGNED, SIGNED[::-1] / 10))
    close(deep.decrypt(deep.minimum(a, b)), np.minimum(SIGNED, SIGNED[::-1] / 10))


def test_ckks_inverse(deep):
    x = np.linspace(0.1, 3, 30)
    close(deep.decrypt(deep.inverse(deep.encrypt(x), 0.1, 3)), 1 / x)
    close(deep.decrypt(deep.inverse(deep.encrypt(-x), 0.1, 3, "negative")), -1 / x)
    signed = np.concatenate([-x, x])
    close(deep.decrypt(deep.inverse(deep.encrypt(signed), 0.1, 3, "both")), 1 / signed)


def test_ckks_bootstrapping():
    context = lattigo.CKKS(depth=8, bootstrapping=True, **SMALL)
    context.keygen()
    a = context.encrypt(SIGNED)
    used = a
    while used.level > 1:
        used = used * 1.0
    fresh = context.refresh(used)
    assert fresh.level > used.level
    close(context.decrypt(fresh), SIGNED, 1e-4)
    close(context.decrypt(context.refresh(context.encrypt(20 * SIGNED), bound=20)), 20 * SIGNED, 1e-3)
    server = lattigo.load(context.to_bytes())
    refreshed = server.refresh(server.load(used.to_bytes()))
    close(context.decrypt(context.load(refreshed.to_bytes())), SIGNED, 1e-4)


def test_ckks_mistakes_are_explained(ckks):
    a = ckks.encrypt(U)
    for values in ([np.nan], [np.inf], [1e9]):
        with pytest.raises(ValueError, match="finite and below"):
            ckks.encrypt(values)
    with pytest.raises(lattigo.LattigoError, match="larger depth"):
        a**64
    with pytest.raises(lattigo.LattigoError, match="without bootstrapping"):
        ckks.refresh(a)
    with pytest.raises(lattigo.LattigoError, match="not enough levels"):
        ckks.sign(a)


# ------------------------------------------------------------------------------------------------------------ security


def test_parameters_have_128_bits_of_security_unless_told_otherwise():
    limits = {1 << 12: 109, 1 << 13: 218, 1 << 14: 438, 1 << 15: 881, 1 << 16: 1747}  # Homomorphic Encryption Standard
    for scheme in (lattigo.BFV, lattigo.BGV, lattigo.CKKS):
        for depth in (0, 1, 4, 9):
            parameters = scheme(depth)._parameters
            bits = sum(np.log2(float(q)) for q in parameters["q"] + parameters["p"])
            assert bits <= limits[parameters["ring_dim"]]
    with pytest.raises(ValueError, match="bits of security"):
        lattigo.CKKS(20, ring_dim=1 << 13)
    assert lattigo.CKKS(4, security=256).ring_dim > lattigo.CKKS(4).ring_dim


def test_malformed_data_is_refused(integers):
    data = integers.to_bytes()
    ciphertext = integers.encrypt([1]).to_bytes()
    for bad in (b"", b"x", data[:100], data[:-1], data + b"x", ciphertext):
        with pytest.raises(ValueError):
            lattigo.load(bad)
    for bad in (b"", ciphertext[:-1], ciphertext + b"x", data):
        with pytest.raises((ValueError, lattigo.LattigoError)):
            integers.load(bad)


# ------------------------------------------------------------------------------------------------------- lookup tables


def test_lookup_tables():
    tables = lattigo.LookupTables()
    tables.keygen()
    x = np.array([-0.8, -0.3, 0.3, 0.8])
    encrypted = tables.encrypt(x)
    close(tables.decrypt(tables.apply(np.sign, encrypted)), np.sign(x), 0.15)
    server = lattigo.LookupTables.from_bytes(tables.to_bytes())
    result = server.apply(np.abs, server.load(encrypted.to_bytes()))
    close(tables.decrypt(tables.load(result.to_bytes())), np.abs(x), 0.2)
    with pytest.raises(lattigo.LattigoError, match="no secret key"):
        server.decrypt(result)
    with pytest.raises(ValueError, match="between -1 and 1"):
        tables.apply(lambda points: 2 * points, encrypted)


# ------------------------------------------------------------------------------------------------------------- parties


@pytest.mark.parametrize("scheme, tolerance", [("BFV", 0), ("BGV", 0), ("CKKS", 0.02)])
def test_parties(scheme, tolerance):
    parameters = getattr(lattigo, scheme)(depth=5 if scheme == "CKKS" else 2)
    vectors = [np.array(v) for v in ([1, 2, -3, 0], [2, -1, 1, 3], [0, 1, 2, -2])]
    matrix = np.array([[1, 0, 2, 1], [0, 1, 1, -1]])
    server = lattigo.Server(parameters, 3, rotations=[1], sums=[4], matrices=[matrix])
    parties = [lattigo.Party(parameters, i, server.setup) for i in range(3)]
    answer = server.round1([p.round1() for p in parties])
    server.round2([p.round2(answer) for p in parties])

    def reveal(x, receiver, chosen=(0, 1, 2)):
        data = x.to_bytes()
        shares = [parties[i].decryption_share(data, receiver) for i in chosen]
        return parties[receiver].decrypt(server.combine(data, shares))

    x, y, z = vectors
    a, b, c = (server.context.load(p.encrypt(v)) for p, v in zip(parties, vectors))
    result, want = a * b + c, x * y + z
    close(reveal(result, 0), want, tolerance)
    close(reveal(result.sum(), 1), want.sum(), tolerance)
    close(reveal(matrix @ a, 2), matrix @ x, tolerance)
    close(reveal(a.rotate(1), 0)[:3], x[1:], tolerance)

    request = server.refresh_request(result.to_bytes())
    fresh = server.refresh(request, [p.refresh_share(request) for p in parties])
    assert fresh.level == server.context.levels
    close(reveal(fresh * a, 1), want * x, 3 * tolerance)
    with pytest.raises(lattigo.LattigoError, match="already made"):
        parties[0].refresh_share(request)

    # from now on, two of the three are enough
    messages = [p.deal(2) for p in parties]
    for i, p in enumerate(parties):
        p.collect(2, [m[i] for m in messages])
    for i in (0, 2):
        parties[i].choose([0, 2])
    close(reveal(result, 2, chosen=(0, 2)), want, tolerance)

    if scheme != "CKKS":
        parties[0].choose(None)
        with pytest.raises(lattigo.LattigoError, match="does not decrypt"):  # one share is missing
            reveal(result, 0, chosen=(0, 1))
    with pytest.raises(ValueError, match="other parameters"):
        lattigo.Party(lattigo.BFV(1, ring_dim=1 << 13), 0, server.setup)


# ------------------------------------------------------------------------------------------------------------- package


def test_the_path_of_the_library_needs_neither_numpy_nor_go():
    code = ("import sys, any_lattigo; any_lattigo.library_path(); "
            "assert 'numpy' not in sys.modules and 'any_lattigo._library' not in sys.modules")
    subprocess.run([sys.executable, "-c", code], check=True)


def test_every_public_name_exists():
    for name in lattigo.__all__:
        assert getattr(lattigo, name)
    with pytest.raises(AttributeError):
        lattigo.nothing  # noqa: B018
