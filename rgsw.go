package main

// RGSW: selectors, which multiply an encrypted vector by an encrypted small integer with little noise and without
// using a level, and lookup tables, which apply any function of one variable by blind rotation (the programmable
// bootstrapping of the TFHE family).

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"math"
	"sync"
	"unsafe"

	"github.com/tuneinsight/lattigo/v6/core/rgsw"
	"github.com/tuneinsight/lattigo/v6/core/rgsw/blindrot"
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/ring"
)

// ------------------------------------------------------------------------------------------------------- selectors

// ckl_selector_encrypt encrypts a small integer (usually 0 or 1) with the secret key, for ciphertexts at a level.
//
//export ckl_selector_encrypt
func ckl_selector_encrypt(h C.uint64_t, value C.int64_t, level C.int, out *C.uint64_t) (rc C.int) {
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
	lvl, v := int(level), int64(value)
	if lvl < 0 || lvl > ctx.rp.MaxLevel() {
		return fail(fmt.Errorf("level %d outside 0..%d", lvl, ctx.rp.MaxLevel()))
	}
	return launch(out, nil, func([]any) (any, error) {
		pt := rlwe.NewPlaintext(ctx.rp, lvl)
		pt.IsNTT = true
		for i, q := range ctx.rp.Q()[:lvl+1] { // a constant: the same value at every point of the NTT
			c := uint64(v)
			if v < 0 {
				c = q - uint64(-v)%q
			}
			for j := range pt.Value.Coeffs[i] {
				pt.Value.Coeffs[i][j] = c % q
			}
		}
		ct := rgsw.NewCiphertext(ctx.rp, lvl, ctx.rp.MaxLevelP(), 0)
		return ct, rgsw.NewEncryptor(ctx.rp, sk).Encrypt(pt, ct)
	})
}

// ckl_selector_mul multiplies a ciphertext by a selector of the same level.
//
//export ckl_selector_mul
func ckl_selector_mul(h, a, s C.uint64_t, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	return launch(out, []C.uint64_t{a, s}, func(in []any) (any, error) {
		ct, ok := in[0].(*rlwe.Ciphertext)
		if !ok {
			return nil, fmt.Errorf("operand 0 is a %T, not a ciphertext", in[0])
		}
		sel, ok := in[1].(*rgsw.Ciphertext)
		if !ok {
			return nil, fmt.Errorf("operand 1 is a %T, not a selector", in[1])
		}
		if ct.Degree() != 1 || ct.Level() != sel.LevelQ() {
			return nil, fmt.Errorf("a ciphertext at level %d and a selector made for level %d", ct.Level(), sel.LevelQ())
		}
		// in place: with two or more special primes, Lattigo 6.3 gives a wrong result in another ciphertext
		res := ct.CopyNew()
		rgsw.NewEvaluator(ctx.rp, nil).ExternalProduct(res, sel, res)
		return res, nil
	})
}

//export ckl_selector_save
func ckl_selector_save(s C.uint64_t, outp **C.uchar, outn *C.size_t) (rc C.int) {
	defer guard(&rc)
	sel, err := get[*rgsw.Ciphertext](s)
	if err != nil {
		return fail(err)
	}
	return serialize(sel, outp, outn)
}

//export ckl_selector_load
func ckl_selector_load(h C.uint64_t, level C.int, buf *C.uchar, n C.size_t, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if int(level) < 0 || int(level) > ctx.rp.MaxLevel() {
		return fail(fmt.Errorf("level %d outside 0..%d", int(level), ctx.rp.MaxLevel()))
	}
	sel, err := decodeRGSW(goBytes(buf, n), ctx.rp, int(level), 0)
	if err != nil {
		return fail(err)
	}
	return output(out, sel)
}

// decodeRGSW reads an RGSW ciphertext with the dimensions of the parameters.
func decodeRGSW(data []byte, params rlwe.Parameters, level, base2 int) (*rgsw.Ciphertext, error) {
	want := rgsw.NewCiphertext(params, level, params.MaxLevelP(), base2)
	if len(data) != want.BinarySize() {
		return nil, fmt.Errorf("malformed data: %d bytes, not %d", len(data), want.BinarySize())
	}
	ct := new(rgsw.Ciphertext)
	if err := decode(ct, data, params); err != nil {
		return nil, err
	}
	for i := range want.Value {
		if err := sameGadget(&ct.Value[i], &want.Value[i]); err != nil {
			return nil, err
		}
	}
	return ct, nil
}

// sameGadget checks that a decoded gadget ciphertext has the dimensions of another.
func sameGadget(got, want *rlwe.GadgetCiphertext) error {
	err := errors.New("malformed data: a key for other parameters")
	if got.BaseTwoDecomposition != want.BaseTwoDecomposition || len(got.Value) != len(want.Value) {
		return err
	}
	for i := range want.Value {
		if len(got.Value[i]) != len(want.Value[i]) {
			return err
		}
		for j := range want.Value[i] {
			g, w := got.Value[i][j], want.Value[i][j]
			if len(g) != len(w) {
				return err
			}
			for k := range w {
				if len(g[k].Q.Coeffs) != len(w[k].Q.Coeffs) || len(g[k].P.Coeffs) != len(w[k].P.Coeffs) {
					return err
				}
			}
		}
	}
	return nil
}

// --------------------------------------------------------------------------------------------------- lookup tables

// lookupContext evaluates functions on encrypted numbers in [-1, 1]. A sample of the small ring (in) holds up to
// N numbers, one per coefficient; each result is the constant coefficient of a sample of the ring of the results
// (acc).
type lookupContext struct {
	in, acc     rlwe.Parameters
	base2       int
	mu          sync.Mutex // guards the keys
	skIn, skAcc *rlwe.SecretKey
	brk         *blindrot.MemBlindRotationEvaluationKeySet
}

func (l *lookupContext) keyParameters() rlwe.EvaluationKeyParameters {
	base2 := l.base2
	return rlwe.EvaluationKeyParameters{BaseTwoDecomposition: &base2}
}

// lookupScale is the integer that encodes 1, a quarter of the modulus.
func lookupScale(p rlwe.Parameters) float64 { return float64(p.Q()[0]) / 4 }

// ckl_lookup_new makes a context for lookup tables: the ring and modulus of the inputs, those of the results, and
// the bits of the digits of the keys.
//
//export ckl_lookup_new
func ckl_lookup_new(logNIn C.int, qIn C.uint64_t, logNOut C.int, qOut C.uint64_t, base2 C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	if base2 < 1 || base2 > 60 {
		return fail(fmt.Errorf("digits of %d bits", int(base2)))
	}
	if logNIn >= logNOut {
		return fail(errors.New("the ring of the results must be larger than the ring of the inputs"))
	}
	l := &lookupContext{base2: int(base2)}
	var err error
	if l.in, err = rlwe.NewParametersFromLiteral(rlwe.ParametersLiteral{LogN: int(logNIn), Q: []uint64{uint64(qIn)}, NTTFlag: true}); err != nil {
		return fail(err)
	}
	if l.acc, err = rlwe.NewParametersFromLiteral(rlwe.ParametersLiteral{LogN: int(logNOut), Q: []uint64{uint64(qOut)}, NTTFlag: true}); err != nil {
		return fail(err)
	}
	return output(out, l)
}

//export ckl_lookup_keygen
func ckl_lookup_keygen(h C.uint64_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	skIn, skAcc := rlwe.NewKeyGenerator(l.in).GenSecretKeyNew(), rlwe.NewKeyGenerator(l.acc).GenSecretKeyNew()
	brk := blindrot.GenEvaluationKeyNew(l.acc, skAcc, l.in, skIn, l.keyParameters())
	l.mu.Lock()
	l.skIn, l.skAcc, l.brk = skIn, skAcc, &brk
	l.mu.Unlock()
	return 0
}

// ckl_lookup_encrypt encrypts numbers in [-1, 1] with the secret key.
//
//export ckl_lookup_encrypt
func ckl_lookup_encrypt(h C.uint64_t, vals *C.double, n C.int, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	l.mu.Lock()
	sk := l.skIn
	l.mu.Unlock()
	if sk == nil {
		return fail(errors.New("no secret key"))
	}
	values := float64s(vals, n)
	if len(values) > l.in.N() {
		return fail(fmt.Errorf("%d values do not fit in a sample of %d", len(values), l.in.N()))
	}
	pt, q := rlwe.NewPlaintext(l.in, l.in.MaxLevel()), l.in.Q()[0]
	for i, v := range values {
		if !(v >= -1 && v <= 1) {
			return fail(fmt.Errorf("value %g outside [-1, 1]", v))
		}
		c := int64(math.Round(v * lookupScale(l.in)))
		if c < 0 {
			c += int64(q)
		}
		pt.Value.Coeffs[0][i] = uint64(c)
	}
	l.in.RingQ().NTT(pt.Value, pt.Value)
	pt.IsNTT = true
	ct, err := rlwe.NewEncryptor(l.in, sk).EncryptNew(pt)
	if err != nil {
		return fail(err)
	}
	return output(out, ct)
}

// ckl_lookup_apply applies a function to the first n numbers of a sample. The function is given by its values,
// between -1 and 1, at the points -1 + 2k/N, for the N of the ring of the results. outs receives n handles, one
// for each result.
//
//export ckl_lookup_apply
func ckl_lookup_apply(h, a C.uint64_t, table *C.double, nt, n C.int, outs *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	ct, err := get[*rlwe.Ciphertext](a)
	if err != nil {
		return fail(err)
	}
	l.mu.Lock()
	brk := l.brk
	l.mu.Unlock()
	if brk == nil {
		return fail(errors.New("no evaluation keys"))
	}
	if ct.Degree() != 1 || len(ct.Value[0].Coeffs) != 1 || len(ct.Value[0].Coeffs[0]) != l.in.N() {
		return fail(errors.New("not an input of this context"))
	}
	g, size, count := float64s(table, nt), l.acc.N(), int(n)
	if len(g) != size {
		return fail(fmt.Errorf("a table of %d values, not %d", len(g), size))
	}
	for _, v := range g {
		if !(v >= -1 && v <= 1) {
			return fail(fmt.Errorf("the function gives %g, outside [-1, 1]", v))
		}
	}
	if count < 1 || count > l.in.N() {
		return fail(fmt.Errorf("asked for %d results, the sample has %d numbers", count, l.in.N()))
	}
	poly := blindrot.InitTestPolynomial(func(x float64) float64 {
		return g[min(max(int(math.Round((x+1)*float64(size)/2)), 0), size-1)]
	}, rlwe.NewScale(lookupScale(l.acc)), l.acc.RingQ(), -1, 1)

	workers := min(cap(current.Load().running), count)
	results, errs := make([]*rlwe.Ciphertext, count), make([]error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					errs[w] = fmt.Errorf("lattigo: %v", r)
				}
			}()
			polys := map[int]*ring.Poly{}
			for i := w; i < count; i += workers {
				polys[i] = &poly
			}
			res, err := blindrot.NewEvaluator(l.acc, l.in).Evaluate(ct, polys, brk)
			errs[w] = err
			for i, r := range res {
				results[i] = r
			}
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return fail(err)
	}
	handles := unsafe.Slice(outs, count)
	for i, r := range results {
		handles[i] = C.uint64_t(put(r))
	}
	return 0
}

//export ckl_lookup_decrypt
func ckl_lookup_decrypt(h, a C.uint64_t, out *C.double) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	ct, err := get[*rlwe.Ciphertext](a)
	if err != nil {
		return fail(err)
	}
	l.mu.Lock()
	sk := l.skAcc
	l.mu.Unlock()
	if sk == nil {
		return fail(errors.New("no secret key"))
	}
	if ct.Degree() != 1 || len(ct.Value[0].Coeffs) != 1 || len(ct.Value[0].Coeffs[0]) != l.acc.N() {
		return fail(errors.New("not a result of this context"))
	}
	pt := rlwe.NewDecryptor(l.acc, sk).DecryptNew(ct)
	if pt.IsNTT {
		l.acc.RingQ().INTT(pt.Value, pt.Value)
	}
	c, q := pt.Value.Coeffs[0][0], l.acc.Q()[0]
	v := float64(c)
	if c >= q/2 {
		v -= float64(q)
	}
	*out = C.double(v / lookupScale(l.acc))
	return 0
}

// ckl_lookup_save gives the evaluation keys (which = 0), for a server, or the secret keys (which = 1).
//
//export ckl_lookup_save
func ckl_lookup_save(h C.uint64_t, which C.int, outp **C.uchar, outn *C.size_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var objs []marshaler
	switch {
	case which == 0 && l.brk != nil:
		for _, k := range l.brk.BlindRotationKeys {
			objs = append(objs, k)
		}
		for _, k := range l.brk.AutomorphismKeys {
			objs = append(objs, k)
		}
	case which == 1 && l.skIn != nil:
		objs = []marshaler{l.skIn, l.skAcc}
	default:
		return fail(errors.New("the context does not have these keys"))
	}
	parts, err := marshalAll(objs...)
	if err != nil {
		return fail(err)
	}
	return toBuffer(packMessages(parts), outp, outn)
}

//export ckl_lookup_load
func ckl_lookup_load(h C.uint64_t, which C.int, buf *C.uchar, n C.size_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	parts, err := unpackMessages(goBytes(buf, n))
	if err != nil {
		return fail(err)
	}
	if which == 1 {
		if len(parts) != 2 {
			return fail(errors.New("malformed data: two secret keys expected"))
		}
		skIn, skAcc := new(rlwe.SecretKey), new(rlwe.SecretKey)
		if err = decode(skIn, parts[0], l.in); err == nil {
			err = decode(skAcc, parts[1], l.acc)
		}
		if err != nil {
			return fail(err)
		}
		if len(skIn.Value.Q.Coeffs) != 1 || len(skAcc.Value.Q.Coeffs) != 1 {
			return fail(errors.New("malformed data: secret keys for other parameters"))
		}
		l.mu.Lock()
		l.skIn, l.skAcc = skIn, skAcc
		l.mu.Unlock()
		return 0
	}
	if len(parts) <= l.in.N() || len(parts) > l.in.N()+l.acc.N() {
		return fail(fmt.Errorf("malformed data: %d evaluation keys", len(parts)))
	}
	brk, want := new(blindrot.MemBlindRotationEvaluationKeySet), rlwe.NewGaloisKey(l.acc, l.keyParameters())
	for i, b := range parts {
		if i < l.in.N() {
			k, err := decodeRGSW(b, l.acc, l.acc.MaxLevel(), l.base2)
			if err != nil {
				return fail(err)
			}
			brk.BlindRotationKeys = append(brk.BlindRotationKeys, k)
			continue
		}
		k := new(rlwe.GaloisKey)
		if err := decode(k, b, l.acc); err != nil {
			return fail(err)
		}
		if err := sameGadget(&k.GadgetCiphertext, &want.GadgetCiphertext); err != nil {
			return fail(err)
		}
		brk.AutomorphismKeys = append(brk.AutomorphismKeys, k)
	}
	l.mu.Lock()
	l.brk = brk
	l.mu.Unlock()
	return 0
}

// ckl_lookup_ciphertext_load reads an input (which = 0) or a result (which = 1); ckl_ciphertext_save writes them.
//
//export ckl_lookup_ciphertext_load
func ckl_lookup_ciphertext_load(h C.uint64_t, which C.int, buf *C.uchar, n C.size_t, out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	l, err := get[*lookupContext](h)
	if err != nil {
		return fail(err)
	}
	params := l.in
	if which == 1 {
		params = l.acc
	}
	ct := new(rlwe.Ciphertext)
	if err := decode(ct, goBytes(buf, n), params); err != nil {
		return fail(err)
	}
	if ct.MetaData == nil || !ct.IsNTT || len(ct.Value) != 2 || len(ct.Value[0].Coeffs) != 1 || len(ct.Value[1].Coeffs) != 1 {
		return fail(errors.New("malformed ciphertext: not of this context"))
	}
	return output(out, ct)
}
