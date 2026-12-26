package main

// The circuits of Lattigo over the schemes: keys for any automorphism, inner sums, plaintext matrices, polynomials
// and, for CKKS, complex vectors, comparisons and inverses.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"unsafe"

	bgvlintrans "github.com/tuneinsight/lattigo/v6/circuits/bgv/lintrans"
	bgvpoly "github.com/tuneinsight/lattigo/v6/circuits/bgv/polynomial"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/comparison"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/inverse"
	ckkslintrans "github.com/tuneinsight/lattigo/v6/circuits/ckks/lintrans"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/minimax"
	"github.com/tuneinsight/lattigo/v6/circuits/ckks/polynomial"
	"github.com/tuneinsight/lattigo/v6/circuits/common/lintrans"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
	"github.com/tuneinsight/lattigo/v6/utils/bignum"
)

// ------------------------------------------------------------------------------------------- keys of automorphisms
//
// A rotation, the conjugation of CKKS and the exchange of the rows of BGV are automorphisms of the ring, each named by
// its Galois element. The functions below say which elements an operation needs, and ckl_keygen_galois makes the keys.

// giveUint64s copies values to a buffer of the caller with room for capacity entries, and sets n to their number.
// Called with capacity 0, it only gives the number.
func giveUint64s(values []uint64, buf *C.uint64_t, capacity C.int, n *C.int) C.int {
	*n = C.int(len(values))
	if capacity == 0 {
		return 0
	}
	if int(capacity) < len(values) {
		return fail(fmt.Errorf("%d values do not fit in a buffer of %d", len(values), int(capacity)))
	}
	copy(unsafe.Slice((*uint64)(unsafe.Pointer(buf)), int(capacity)), values)
	return 0
}

//export ckl_galois_rotation
func ckl_galois_rotation(h C.uint64_t, k C.longlong, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	*out = C.uint64_t(ctx.rp.GaloisElement(int(k)))
	return 0
}

// ckl_galois_conjugate gives the element of the conjugation (CKKS) and of the exchange of the rows (BGV, BFV).
//
//export ckl_galois_conjugate
func ckl_galois_conjugate(h C.uint64_t, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	*out = C.uint64_t(ctx.rp.GaloisElementOrderTwoOrthogonalSubgroup())
	return 0
}

// ckl_galois_step gives the rotation of a Galois element, for the functions that take rotations.
//
//export ckl_galois_step
func ckl_galois_step(h, element C.uint64_t, k *C.int64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if uint64(element) == ctx.rp.GaloisElementOrderTwoOrthogonalSubgroup() {
		*k = conjugateStep
		return 0
	}
	*k = C.int64_t(ctx.rp.SolveDiscreteLogGaloisElement(uint64(element)))
	return 0
}

//export ckl_galois_inner_sum
func ckl_galois_inner_sum(h C.uint64_t, batch, n C.int, buf *C.uint64_t, capacity C.int, count *C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if err = checkInnerSum(ctx, int(batch), int(n)); err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return giveUint64s(ctx.ints.params.GaloisElementsForInnerSum(int(batch), int(n)), buf, capacity, count)
	}
	return giveUint64s(ctx.params.GaloisElementsForInnerSum(int(batch), int(n)), buf, capacity, count)
}

// ckl_galois_keys lists the elements whose keys the context has.
//
//export ckl_galois_keys
func ckl_galois_keys(h C.uint64_t, buf *C.uint64_t, capacity C.int, count *C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	ctx.mu.Lock()
	evk := ctx.evk
	ctx.mu.Unlock()
	if evk == nil {
		return giveUint64s(nil, buf, capacity, count)
	}
	return giveUint64s(evk.GetGaloisKeysList(), buf, capacity, count)
}

// ckl_keygen_galois adds the keys of the given Galois elements to the evaluation keys of the context. It needs the
// secret key.
//
//export ckl_keygen_galois
func ckl_keygen_galois(h C.uint64_t, elements *C.uint64_t, n C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	ctx.mu.Lock()
	sk := ctx.sk
	ctx.mu.Unlock()
	if sk == nil {
		return fail(errors.New("no secret key"))
	}
	els := uint64s(elements, n)
	for _, el := range els {
		if el&1 == 0 || el >= ctx.rp.RingQ().NthRoot() {
			return fail(fmt.Errorf("%d is not a Galois element of the ring", el))
		}
	}
	keys := rlwe.NewKeyGenerator(ctx.rp).GenGaloisKeysNew(els, sk)
	ctx.keyMu.Lock()
	defer ctx.keyMu.Unlock()
	ctx.mu.Lock()
	old := ctx.evk
	ctx.mu.Unlock()
	// evaluators read the current set without a lock, so the keys go into a new one
	evk := rlwe.NewMemEvaluationKeySet(nil)
	if old != nil {
		evk.RelinearizationKey = old.RelinearizationKey
		for el, k := range old.GaloisKeys {
			evk.GaloisKeys[el] = k
		}
	}
	for _, k := range keys {
		evk.GaloisKeys[k.GaloisElement] = k
	}
	ctx.setKeys(evk)
	return 0
}

// ------------------------------------------------------------------------------------------------------ inner sums

func checkInnerSum(ctx *context, batch, n int) error {
	slots := 1 << (ctx.dims.Rows + ctx.dims.Cols)
	if batch <= 0 || n <= 0 || n > slots/batch {
		return fmt.Errorf("cannot add %d groups of %d slots in a vector of %d", n, batch, slots)
	}
	if l := batch * n; l&(l-1) != 0 {
		return fmt.Errorf("the size of the sum, %d groups of %d slots, is not a power of two", n, batch)
	}
	return nil
}

// ckl_inner_sum adds n consecutive groups of batch slots: slot i of the first group becomes the sum of slot i of
// every group. The other slots are not meaningful.
//
//export ckl_inner_sum
func ckl_inner_sum(h, a C.uint64_t, batch, n C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	b, k := int(batch), int(n)
	if err = checkInnerSum(ctx, b, k); err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
			res := x.CopyNew()
			return res, e.InnerSum(x, b, k, res)
		})
	}
	return unary(h, a, out, func(e *ckks.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		res := x.CopyNew()
		return res, e.InnerSum(x, b, k, res)
	})
}

// ------------------------------------------------------------------------------------------------ plaintext matrices

// matrix is a plaintext matrix encoded by diagonals, for ckl_matrix_mul.
type matrix struct{ lt lintrans.LinearTransformation }

// matrixParameters are the parameters of a matrix with the given diagonals (0 <= index < columns).
func matrixParameters(ctx *context, indices []int64, level int) (lintrans.Parameters, error) {
	cols := 1 << ctx.dims.Cols
	p := lintrans.Parameters{LevelQ: level, LevelP: ctx.rp.MaxLevelP(), LogDimensions: ctx.dims}
	if level < 0 || level > ctx.rp.MaxLevel() {
		return p, fmt.Errorf("level %d outside 0..%d", level, ctx.rp.MaxLevel())
	}
	if len(indices) == 0 {
		return p, errors.New("a matrix without diagonals")
	}
	seen := map[int64]bool{}
	for _, i := range indices {
		if i < 0 || i >= int64(cols) || seen[i] {
			return p, fmt.Errorf("diagonal %d repeated or outside 0..%d", i, cols-1)
		}
		seen[i] = true
		p.DiagonalsIndexList = append(p.DiagonalsIndexList, int(i))
	}
	return p, nil
}

// ckl_galois_matrix gives the elements that a product by a matrix with these diagonals needs.
//
//export ckl_galois_matrix
func ckl_galois_matrix(h C.uint64_t, diagonals *C.int64_t, nd C.int, buf *C.uint64_t, capacity C.int, count *C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	p, err := matrixParameters(ctx, int64s(diagonals, nd), 0)
	if err != nil {
		return fail(err)
	}
	els := lintrans.GaloisElements(ctx.rp, p.DiagonalsIndexList, 1<<ctx.dims.Cols, 0)
	return giveUint64s(els, buf, capacity, count)
}

func diagonalsOf[T any](indices []int64, values []T, slots int) map[int][]T {
	out := make(map[int][]T, len(indices))
	for k, i := range indices {
		out[int(i)] = values[k*slots : (k+1)*slots]
	}
	return out
}

// ckl_matrix_new encodes a CKKS matrix at a level and scale. Diagonal d holds, for each row i, the entry of column
// (i + d) modulo the slots; values has the diagonals one after the other, all the slots of each.
//
//export ckl_matrix_new
func ckl_matrix_new(h C.uint64_t, diagonals *C.int64_t, nd C.int, values *C.double, level C.int, scale C.double,
	out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return fail(errNotCKKS)
	}
	indices, slots := int64s(diagonals, nd), ctx.params.MaxSlots()
	p, err := matrixParameters(ctx, indices, int(level))
	if err != nil {
		return fail(err)
	}
	if !(float64(scale) >= 1) || math.IsInf(float64(scale), 0) {
		return fail(fmt.Errorf("scale %g", float64(scale)))
	}
	p.Scale = rlwe.NewScale(float64(scale))
	vals := append([]float64{}, unsafe.Slice((*float64)(unsafe.Pointer(values)), len(indices)*slots)...)
	return launch(out, nil, func([]any) (any, error) {
		lt := ckkslintrans.NewTransformation(ctx.params, ckkslintrans.Parameters(p))
		err := ckkslintrans.Encode(ckks.NewEncoder(ctx.params), ckkslintrans.Diagonals[float64](diagonalsOf(indices, vals, slots)), lt)
		return &matrix{lintrans.LinearTransformation(lt)}, err
	})
}

// ckl_int_matrix_new encodes a BGV or BFV matrix, which acts on each of the two rows of N/2 slots: diagonal d holds,
// for each position i of each row, the entry of column (i + d) modulo N/2.
//
//export ckl_int_matrix_new
func ckl_int_matrix_new(h C.uint64_t, diagonals *C.int64_t, nd C.int, values *C.int64_t, level C.int,
	out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	params := ctx.ints.params
	indices, slots := int64s(diagonals, nd), params.MaxSlots()
	p, err := matrixParameters(ctx, indices, int(level))
	if err != nil {
		return fail(err)
	}
	p.Scale = params.NewScale(1)
	vals := append([]int64{}, unsafe.Slice((*int64)(unsafe.Pointer(values)), len(indices)*slots)...)
	return launch(out, nil, func([]any) (any, error) {
		lt := bgvlintrans.NewLinearTransformation(params, bgvlintrans.Parameters(p))
		err := bgvlintrans.Encode(bgv.NewEncoder(params), bgvlintrans.Diagonals[int64](diagonalsOf(indices, vals, slots)), lt)
		return &matrix{lintrans.LinearTransformation(lt)}, err
	})
}

func asMatrix(in []any) (*rlwe.Ciphertext, *matrix, error) {
	ct, ok := in[0].(*rlwe.Ciphertext)
	if !ok {
		return nil, nil, fmt.Errorf("operand 0 is a %T, not a ciphertext", in[0])
	}
	m, ok := in[1].(*matrix)
	if !ok {
		return nil, nil, fmt.Errorf("operand 1 is a %T, not a matrix", in[1])
	}
	return ct, m, nil
}

// ckl_matrix_mul multiplies an encrypted vector by a matrix. The caller rescales the result (not in BFV).
//
//export ckl_matrix_mul
func ckl_matrix_mul(h, a, m C.uint64_t, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return spawnInt(h, out, []C.uint64_t{a, m}, func(e *bgv.Evaluator, in []any) (any, error) {
			ct, m, err := asMatrix(in)
			if err != nil {
				return nil, err
			}
			return bgvlintrans.NewEvaluator(e).EvaluateNew(ct, bgvlintrans.LinearTransformation(m.lt))
		})
	}
	return spawn(h, out, []C.uint64_t{a, m}, func(e *ckks.Evaluator, in []any) (any, error) {
		ct, m, err := asMatrix(in)
		if err != nil {
			return nil, err
		}
		return ckkslintrans.NewEvaluator(e).EvaluateNew(ct, ckkslintrans.LinearTransformation(m.lt))
	})
}

// ----------------------------------------------------------------------------------------------------- polynomials

// ckl_int_poly evaluates a polynomial with integer coefficients (coeffs[k] multiplies x^k) modulo the plaintext
// modulus. In BGV it takes ceil(log2(degree + 1)) levels.
//
//export ckl_int_poly
func ckl_int_poly(h, a C.uint64_t, coeffs *C.int64_t, n C.int, out *C.uint64_t) C.int {
	cs := int64s(coeffs, n)
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		if len(cs) < 2 {
			return nil, errors.New("a polynomial of degree 1 or more is needed")
		}
		params := *e.GetParameters()
		// Lattigo takes only unsigned coefficients
		residues, m := make([]uint64, len(cs)), int64(params.PlaintextModulus())
		for i, c := range cs {
			residues[i] = uint64((c%m + m) % m)
		}
		p := bgvpoly.NewPolynomial(residues)
		return bgvpoly.NewEvaluator(params, e).Evaluate(x, p, params.DefaultScale())
	})
}

// ckl_poly evaluates a polynomial with real coefficients. With chebyshev not 0, coeffs[k] multiplies the Chebyshev
// polynomial T_k, and the values must be in [-1, 1]. The result has the given scale.
//
//export ckl_poly
func ckl_poly(h, a C.uint64_t, coeffs *C.double, n C.int, chebyshev C.int, scale C.double, out *C.uint64_t) C.int {
	cs, basis, target := float64s(coeffs, n), bignum.Monomial, float64(scale)
	if chebyshev != 0 {
		basis = bignum.Chebyshev
	}
	return unary(h, a, out, func(e *ckks.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		if len(cs) < 2 {
			return nil, errors.New("a polynomial of degree 1 or more is needed")
		}
		p := bignum.NewPolynomial(basis, cs, [2]float64{-1, 1})
		return polynomial.NewEvaluator(*e.GetParameters(), e).Evaluate(x, p, rlwe.NewScale(target))
	})
}

// -------------------------------------------------------------------------------------- comparisons and inverses

// refresher bootstraps inside the comparison and inverse circuits, when they run out of levels.
type refresher struct {
	ctx   *context
	e     *ckks.Evaluator
	shift int // the values are below 2^shift
}

func (r refresher) MinimumInputLevel() int {
	if r.ctx.canBootstrap() {
		return 1 // see ckl_bootstrap
	}
	return 0
}

func (r refresher) Bootstrap(ct *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
	if !r.ctx.canBootstrap() {
		return nil, errors.New("not enough levels left, and the context has no bootstrapping")
	}
	return r.ctx.bootstrap(r.e, ct, r.shift)
}

func (r refresher) BootstrapMany(cts []rlwe.Ciphertext) ([]rlwe.Ciphertext, error) {
	for i := range cts {
		ct, err := r.Bootstrap(&cts[i])
		if err != nil {
			return nil, err
		}
		cts[i] = *ct
	}
	return cts, nil
}

func (r refresher) OutputLevel() int { return r.ctx.params.MaxLevel() }
func (r refresher) Depth() int       { return 0 }

const (
	compareSign = 0
	compareStep = 1
	compareMax  = 2
	compareMin  = 3
)

// ckl_compare gives sign(a), step(a) (1 if a > 0, 0 if a < 0), max(a, b) or min(a, b), approximated by the composite
// polynomials of Lattigo, for a (or a - b) in [-1, 1] and at least 2^-30 away from 0. b is not read for sign and step.
// The context needs the key of the conjugation.
//
//export ckl_compare
func ckl_compare(h, a, b C.uint64_t, kind C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	k, inputs := int(kind), []C.uint64_t{a}
	if k < compareSign || k > compareMin {
		return fail(fmt.Errorf("unknown comparison %d", k))
	}
	if k >= compareMax {
		inputs = append(inputs, b)
	}
	return spawn(h, out, inputs, func(e *ckks.Evaluator, in []any) (any, error) {
		cts, err := asCiphertexts(in)
		if err != nil {
			return nil, err
		}
		cmp := comparison.NewEvaluator(ctx.params, minimax.NewEvaluator(ctx.params, e, refresher{ctx, e, 0}))
		switch k {
		case compareSign, compareStep:
			f := cmp.Sign
			if k == compareStep {
				f = cmp.Step
			}
			res, err := f(cts[0])
			if err == nil {
				res.Scale = ctx.params.DefaultScale() // the exact scale; Lattigo records the scale of the input
			}
			return res, err
		case compareMax:
			return cmp.Max(cts[0], cts[1])
		}
		return cmp.Min(cts[0], cts[1])
	})
}

const (
	inversePositive = 0
	inverseNegative = 1
	inverseBoth     = 2
)

// ckl_inverse gives 1/a for 2^log2min <= |a| <= 2^log2max, with a > 0, a < 0 or either sign, by domain. The key of the
// conjugation is needed for either sign.
//
//export ckl_inverse
func ckl_inverse(h, a C.uint64_t, log2min, log2max C.double, domain C.int, out *C.uint64_t) C.int {
	lo, hi, d := float64(log2min), float64(log2max), int(domain)
	return unary(h, a, out, func(e *ckks.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		if !(lo < hi) || lo > 0 {
			return nil, fmt.Errorf("cannot invert values between 2^%g and 2^%g: the smallest must be 1 or less", lo, hi)
		}
		ctx, err := get[*context](h)
		if err != nil {
			return nil, err
		}
		shift := int(math.Ceil(math.Max(hi, -lo)))
		inv := inverse.NewEvaluator(ctx.params, minimax.NewEvaluator(ctx.params, e, refresher{ctx, e, shift}))
		switch d {
		case inversePositive:
			return inv.EvaluatePositiveDomainNew(x, lo, hi)
		case inverseNegative:
			return inv.EvaluateNegativeDomainNew(x, lo, hi)
		case inverseBoth:
			return inv.EvaluateFullDomainNew(x, lo, hi)
		}
		return nil, fmt.Errorf("unknown domain %d", d)
	})
}

// ------------------------------------------------------------------------------------------------- complex vectors

// complexes pairs the real and imaginary parts, n of each.
func complexes(re, im *C.double, n C.int) []complex128 {
	r, i := float64s(re, n), float64s(im, n)
	out := make([]complex128, len(r))
	for k := range out {
		out[k] = complex(r[k], i[k])
	}
	return out
}

func encodeComplex(ctx *context, ecd *ckks.Encoder, values []complex128, level int, scale float64) (*rlwe.Plaintext, error) {
	if level < 0 || level > ctx.params.MaxLevel() {
		return nil, fmt.Errorf("level %d outside 0..%d", level, ctx.params.MaxLevel())
	}
	if len(values) > ctx.params.MaxSlots() {
		return nil, fmt.Errorf("%d values do not fit in %d slots", len(values), ctx.params.MaxSlots())
	}
	pt := ckks.NewPlaintext(ctx.params, level)
	pt.Scale = rlwe.NewScale(scale)
	return pt, ecd.Encode(values, pt)
}

//export ckl_plaintext_complex
func ckl_plaintext_complex(h C.uint64_t, re, im *C.double, n C.int, level C.int, scale C.double, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	values, lvl, s := complexes(re, im, n), int(level), float64(scale)
	return spawn(h, out, nil, func(e *ckks.Evaluator, _ []any) (any, error) {
		return encodeComplex(ctx, e.Encoder, values, lvl, s)
	})
}

//export ckl_encrypt_complex
func ckl_encrypt_complex(h C.uint64_t, re, im *C.double, n C.int, level C.int, scale C.double, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return fail(errNotCKKS)
	}
	ctx.mu.Lock()
	pk, sealers := ctx.pk, ctx.sealers
	ctx.mu.Unlock()
	if pk == nil {
		return fail(errors.New("no public key"))
	}
	values, lvl, s := complexes(re, im, n), int(level), float64(scale)
	return launch(out, nil, func([]any) (any, error) {
		return ctx.seal(pk, sealers, func(w *sealer) (any, error) {
			pt, err := encodeComplex(ctx, w.ecd, values, lvl, s)
			if err != nil {
				return nil, err
			}
			return w.enc.EncryptNew(pt)
		})
	})
}

//export ckl_decrypt_complex
func ckl_decrypt_complex(h, hct C.uint64_t, re, im *C.double, n C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.ints != nil {
		return fail(errNotCKKS)
	}
	ct, err := get[*rlwe.Ciphertext](hct)
	if err != nil {
		return fail(err)
	}
	values := make([]complex128, ctx.params.MaxSlots())
	if n < 0 || int(n) > len(values) {
		return fail(fmt.Errorf("asked for %d values, the ciphertext has %d", int(n), len(values)))
	}
	err = ctx.open(func(w *opener) error { return w.ecd.Decode(w.dec.DecryptNew(ct), values) })
	if err != nil || n == 0 {
		return failIf(err)
	}
	r := unsafe.Slice((*float64)(unsafe.Pointer(re)), int(n))
	i := unsafe.Slice((*float64)(unsafe.Pointer(im)), int(n))
	for k := range r {
		r[k], i[k] = real(values[k]), imag(values[k])
	}
	return 0
}

func failIf(err error) C.int {
	if err != nil {
		return fail(err)
	}
	return 0
}

// ckl_conjugate gives the complex conjugate of every slot.
//
//export ckl_conjugate
func ckl_conjugate(h, a C.uint64_t, out *C.uint64_t) C.int {
	return unary(h, a, out, func(e *ckks.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		return e.ConjugateNew(x)
	})
}

// canBootstrap says whether the context has bootstrapping keys.
func (ctx *context) canBootstrap() bool {
	ctx.mu.Lock()
	defer ctx.mu.Unlock()
	return ctx.btp != nil && ctx.btpEvk != nil
}

// bootstrap refreshes a ciphertext whose values are below 2^shift (see ckl_bootstrap).
func (ctx *context) bootstrap(e *ckks.Evaluator, x *rlwe.Ciphertext, shift int) (*rlwe.Ciphertext, error) {
	b, release, err := ctx.bootstrapper()
	if err != nil {
		return nil, err
	}
	defer release()
	in := x.CopyNew()
	factor := new(big.Int).Lsh(big.NewInt(1), uint(shift))
	in.Scale = in.Scale.Mul(rlwe.NewScale(factor))
	res, err := b.Bootstrap(in)
	if err != nil {
		return nil, err
	}
	if shift > 0 {
		s := res.Scale
		if err = e.Mul(res, factor, res); err != nil {
			return nil, err
		}
		res.Scale = s
	}
	return res, nil
}
