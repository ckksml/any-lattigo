package main

// BGV and BFV: exact arithmetic on vectors of integers modulo the plaintext modulus. Lattigo implements both in one
// package; they differ in the multiplication. BGV divides by a prime after each product (ckl_int_rescale) and so uses
// one level, while the products of BFV keep the level and need no rescale.
//
// Each ciphertext records its own scale modulo the plaintext modulus, and Lattigo matches the scales of the operands,
// so the caller only follows the levels.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"math/big"
	"unsafe"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
)

// integers is what a BGV or BFV context has beyond the keys.
type integers struct {
	params    bgv.Parameters
	invariant bool // BFV
	workers   chan *bgv.Evaluator
}

var errNotIntegers = errors.New("this is a CKKS context; the function needs a BGV or BFV context")

// ckl_int_context_new makes a BGV context, or a BFV one when bfv is not 0, with plaintext modulus t. All the slots of
// the ring are used when t = 1 modulo 2N.
//
//export ckl_int_context_new
func ckl_int_context_new(logN C.int, q *C.uint64_t, nq C.int, p *C.uint64_t, np C.int, t C.uint64_t, bfv C.int,
	out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	params, err := bgv.NewParametersFromLiteral(bgv.ParametersLiteral{
		LogN:             int(logN),
		Q:                uint64s(q, nq),
		P:                uint64s(p, np),
		Xs:               rlwe.DefaultXs,
		Xe:               rlwe.DefaultXe,
		PlaintextModulus: uint64(t),
	})
	if err != nil {
		return fail(err)
	}
	ctx := &context{rp: *params.GetRLWEParameters(), dims: params.LogMaxDimensions(),
		ints: &integers{params: params, invariant: bfv != 0}}
	ctx.setKeys(nil)
	return output(out, ctx)
}

// intEvaluator takes an evaluator of the context, or makes one; release gives it back.
func (ctx *context) intEvaluator() (*bgv.Evaluator, func()) {
	ctx.mu.Lock()
	pool, evk := ctx.ints.workers, ctx.evk
	ctx.mu.Unlock()
	var e *bgv.Evaluator
	select {
	case e = <-pool:
	default:
		e = bgv.NewEvaluator(ctx.ints.params, keySet(evk), ctx.ints.invariant)
	}
	return e, func() {
		select {
		case pool <- e:
		default:
		}
	}
}

// intContext is the BGV or BFV context of a handle.
func intContext(h C.uint64_t) (*context, error) {
	ctx, err := get[*context](h)
	if err == nil && ctx.ints == nil {
		err = errNotIntegers
	}
	return ctx, err
}

// spawnInt is spawn for BGV and BFV contexts.
func spawnInt(h C.uint64_t, out *C.uint64_t, inputs []C.uint64_t, f func(e *bgv.Evaluator, in []any) (any, error)) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	return launch(out, inputs, func(in []any) (any, error) {
		e, release := ctx.intEvaluator()
		defer release()
		return f(e, in)
	})
}

func int64s(p *C.int64_t, n C.int) []int64 {
	out := make([]int64, int(n))
	if n > 0 {
		copy(out, unsafe.Slice((*int64)(unsafe.Pointer(p)), int(n)))
	}
	return out
}

func encodeInts(ctx *context, ecd *bgv.Encoder, values []int64, level int) (*rlwe.Plaintext, error) {
	params := ctx.ints.params
	if level < 0 || level > params.MaxLevel() {
		return nil, fmt.Errorf("level %d outside 0..%d", level, params.MaxLevel())
	}
	if len(values) > params.MaxSlots() {
		return nil, fmt.Errorf("%d values do not fit in %d slots", len(values), params.MaxSlots())
	}
	pt := bgv.NewPlaintext(params, level)
	if err := ecd.Encode(values, pt); err != nil {
		return nil, err
	}
	return pt, nil
}

// ckl_int_plaintext encodes a vector of integers, reduced modulo the plaintext modulus.
//
//export ckl_int_plaintext
func ckl_int_plaintext(h C.uint64_t, vals *C.int64_t, n C.int, level C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	values, lvl := int64s(vals, n), int(level)
	return spawnInt(h, out, nil, func(e *bgv.Evaluator, _ []any) (any, error) {
		return encodeInts(ctx, e.Encoder, values, lvl)
	})
}

// ckl_int_encrypt encrypts a vector of integers, reduced modulo the plaintext modulus.
//
//export ckl_int_encrypt
func ckl_int_encrypt(h C.uint64_t, vals *C.int64_t, n C.int, level C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	ctx.mu.Lock()
	pk, sealers := ctx.pk, ctx.sealers
	ctx.mu.Unlock()
	if pk == nil {
		return fail(errors.New("no public key"))
	}
	values, lvl := int64s(vals, n), int(level)
	return launch(out, nil, func([]any) (any, error) {
		return ctx.seal(pk, sealers, func(w *sealer) (any, error) {
			pt, err := encodeInts(ctx, w.iecd, values, lvl)
			if err != nil {
				return nil, err
			}
			return w.enc.EncryptNew(pt)
		})
	})
}

// ckl_int_decrypt gives the first n slots, as integers between -t/2 and t/2.
//
//export ckl_int_decrypt
func ckl_int_decrypt(h, hct C.uint64_t, vals *C.int64_t, n C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	ct, err := get[*rlwe.Ciphertext](hct)
	if err != nil {
		return fail(err)
	}
	values := make([]int64, ctx.ints.params.MaxSlots())
	if int(n) > len(values) {
		return fail(fmt.Errorf("asked for %d values, the ciphertext has %d", int(n), len(values)))
	}
	err = ctx.open(func(w *opener) error { return w.iecd.Decode(w.dec.DecryptNew(ct), values) })
	if err != nil {
		return fail(err)
	}
	if n > 0 {
		half := int64(ctx.ints.params.PlaintextModulus() / 2)
		out := unsafe.Slice((*int64)(unsafe.Pointer(vals)), int(n))
		for i := range out {
			if out[i] = values[i]; out[i] < -half { // Lattigo decodes t/2 as t/2 - t
				out[i] += 2*half + 1
			}
		}
	}
	return 0
}

// ckl_int_noise_budget is the number of bits between the noise of a ciphertext and the point where it no longer
// decrypts (0 or less: the values are lost). It needs the secret key.
//
//export ckl_int_noise_budget
func ckl_int_noise_budget(h, hct C.uint64_t, out *C.double) (rc C.int) {
	defer guard(&rc)
	ctx, err := intContext(h)
	if err != nil {
		return fail(err)
	}
	ct, err := get[*rlwe.Ciphertext](hct)
	if err != nil {
		return fail(err)
	}
	// Lattigo's plaintexts are m/t mod Q: t times the decryption is m + t*e, which must stay below Q/2
	ringQ := ctx.rp.RingQ().AtLevel(ct.Level())
	var largest int
	err = ctx.open(func(w *opener) error {
		pt := w.dec.DecryptNew(ct)
		if pt.IsNTT {
			ringQ.INTT(pt.Value, pt.Value)
		}
		ringQ.MulScalar(pt.Value, ctx.ints.params.PlaintextModulus(), pt.Value)
		coeffs := make([]*big.Int, ringQ.N())
		for i := range coeffs {
			coeffs[i] = new(big.Int)
		}
		ringQ.PolyToBigintCentered(pt.Value, 1, coeffs)
		for _, c := range coeffs {
			largest = max(largest, c.BitLen())
		}
		return nil
	})
	if err != nil {
		return fail(err)
	}
	*out = C.double(ringQ.ModulusAtLevel[ct.Level()].BitLen() - 1 - largest)
	return 0
}

// ----------------------------------------------------------------------------------------------------- arithmetic

func intUnary(h, a C.uint64_t, out *C.uint64_t, op func(*bgv.Evaluator, *rlwe.Ciphertext) (*rlwe.Ciphertext, error)) C.int {
	return spawnInt(h, out, []C.uint64_t{a}, func(e *bgv.Evaluator, in []any) (any, error) {
		cts, err := asCiphertexts(in)
		if err != nil {
			return nil, err
		}
		return op(e, cts[0])
	})
}

// intBinary applies an operation to a ciphertext and a ciphertext or plaintext. The result has the lower level of
// the two.
func intBinary(h, a, b C.uint64_t, out *C.uint64_t, op func(*bgv.Evaluator, *rlwe.Ciphertext, rlwe.Operand) (*rlwe.Ciphertext, error)) C.int {
	return spawnInt(h, out, []C.uint64_t{a, b}, func(e *bgv.Evaluator, in []any) (any, error) {
		ct, ok := in[0].(*rlwe.Ciphertext)
		if !ok {
			return nil, fmt.Errorf("operand 0 is a %T, not a ciphertext", in[0])
		}
		switch in[1].(type) {
		case *rlwe.Ciphertext, *rlwe.Plaintext:
			return op(e, ct, in[1])
		}
		return nil, fmt.Errorf("operand 1 is a %T, not a ciphertext or a plaintext", in[1])
	})
}

//export ckl_int_add
func ckl_int_add(h, a, b C.uint64_t, out *C.uint64_t) C.int {
	return intBinary(h, a, b, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext, y rlwe.Operand) (*rlwe.Ciphertext, error) {
		return e.AddNew(x, y)
	})
}

//export ckl_int_sub
func ckl_int_sub(h, a, b C.uint64_t, out *C.uint64_t) C.int {
	return intBinary(h, a, b, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext, y rlwe.Operand) (*rlwe.Ciphertext, error) {
		return e.SubNew(x, y)
	})
}

// ckl_int_mul multiplies; b is a ciphertext (the product is relinearized) or a plaintext.
//
//export ckl_int_mul
func ckl_int_mul(h, a, b C.uint64_t, out *C.uint64_t) C.int {
	return intBinary(h, a, b, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext, y rlwe.Operand) (*rlwe.Ciphertext, error) {
		if _, ok := y.(*rlwe.Plaintext); ok {
			return e.MulNew(x, y)
		}
		return e.MulRelinNew(x, y)
	})
}

//export ckl_int_add_const
func ckl_int_add_const(h, a C.uint64_t, c C.int64_t, out *C.uint64_t) C.int {
	value := int64(c)
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		res := x.CopyNew()
		return res, e.Add(x, value, res)
	})
}

//export ckl_int_mul_const
func ckl_int_mul_const(h, a C.uint64_t, c C.int64_t, out *C.uint64_t) C.int {
	value := int64(c)
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		res := x.CopyNew()
		return res, e.Mul(x, value, res)
	})
}

// ckl_int_rescale divides by the last prime of the level, which removes the noise of a BGV product.
//
//export ckl_int_rescale
func ckl_int_rescale(h, a C.uint64_t, out *C.uint64_t) C.int {
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		if e.ScaleInvariant {
			return nil, errors.New("BFV ciphertexts are not rescaled")
		}
		if x.Level() == 0 {
			return nil, errors.New("the ciphertext has no level left")
		}
		res := bgv.NewCiphertext(*e.GetParameters(), x.Degree(), x.Level()-1)
		return res, e.Rescale(x, res)
	})
}

//export ckl_int_drop_level
func ckl_int_drop_level(h, a C.uint64_t, levels C.int, out *C.uint64_t) C.int {
	k := int(levels)
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		if k < 0 || k > x.Level() {
			return nil, fmt.Errorf("cannot drop %d levels from level %d", k, x.Level())
		}
		res := x.CopyNew()
		e.DropLevel(res, k)
		return res, nil
	})
}

// ckl_int_rotate rotates each of the two rows of N/2 slots by k positions to the left.
//
//export ckl_int_rotate
func ckl_int_rotate(h, a C.uint64_t, k C.longlong, out *C.uint64_t) C.int {
	step := int(k)
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		return e.RotateColumnsNew(x, step)
	})
}

// ckl_int_swap_rows exchanges the two rows. It needs the key made by ckl_keygen_more with swap.
//
//export ckl_int_swap_rows
func ckl_int_swap_rows(h, a C.uint64_t, out *C.uint64_t) C.int {
	return intUnary(h, a, out, func(e *bgv.Evaluator, x *rlwe.Ciphertext) (*rlwe.Ciphertext, error) {
		return e.RotateRowsNew(x)
	})
}
