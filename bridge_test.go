//go:build bridgetest

package main

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

// newTestContext makes a small context (insecure ring, fast) with a rotation key for step 1.
func newTestContext(t *testing.T) (uint64, ckks.Parameters) {
	t.Helper()
	p, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN: 12, LogQ: []int{55, 40, 40}, LogP: []int{55}, LogDefaultScale: 40})
	if err != nil {
		t.Fatal(err)
	}
	h, err := tNewContext(p.LogN(), p.Q(), p.P())
	if err != nil {
		t.Fatal(err)
	}
	if err = tKeygen(h, []int64{1}); err != nil {
		t.Fatal(err)
	}
	return h, p
}

// TestConcurrentClientsAndOperations runs encryption, additions, multiplications, rescales, rotations and
// decryptions of the same context on many goroutines, as a server and a client on several threads do. Under the
// race detector it fails on any shared state used without synchronization.
func TestConcurrentClientsAndOperations(t *testing.T) {
	h, p := newTestContext(t)
	defer tFree(h)
	slots := p.MaxSlots()
	scale := math.Exp2(40)
	top := p.MaxLevel()
	rescaled := scale * scale / float64(p.Q()[top])
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			x := make([]float64, slots)
			for i := range x {
				x[i] = float64((i+g)%7) / 7
			}
			run := func() error {
				a, err := tEncrypt(h, x, top, scale)
				if err != nil {
					return err
				}
				defer tFree(a)
				s, err := tAdd(h, a, a)
				if err != nil {
					return err
				}
				defer tFree(s)
				m, err := tMul(h, a, a)
				if err != nil {
					return err
				}
				defer tFree(m)
				r, err := tRescale(h, m, rescaled)
				if err != nil {
					return err
				}
				defer tFree(r)
				rot, err := tRotate(h, s, 1)
				if err != nil {
					return err
				}
				defer tFree(rot)
				want := map[uint64]func(i int) float64{
					s:   func(i int) float64 { return 2 * x[i] },
					r:   func(i int) float64 { return x[i] * x[i] },
					rot: func(i int) float64 { return 2 * x[(i+1)%slots] },
				}
				for ct, f := range want {
					got, err := tDecrypt(h, ct, slots)
					if err != nil {
						return err
					}
					for i := range got {
						if math.Abs(got[i]-f(i)) > 1e-4 {
							return fmt.Errorf("goroutine %d: slot %d is %g, not %g", g, i, got[i], f(i))
						}
					}
				}
				return nil
			}
			for k := 0; k < 3; k++ {
				if err := run(); err != nil {
					errs <- err
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestConcurrentErrorsKeepTheirMessages: failures on several goroutines at once each read their own message.
func TestConcurrentErrorsKeepTheirMessages(t *testing.T) {
	h, _ := newTestContext(t)
	defer tFree(h)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for k := 0; k < 20; k++ {
				var err error
				want := ""
				if g%2 == 0 {
					_, err = tDecrypt(h, 1<<40+uint64(g), 4)
					want = fmt.Sprintf("unknown handle %d", 1<<40+uint64(g))
				} else {
					err = tLoadCiphertext(h, []byte{1, 2, 3})
					want = "malformed"
				}
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("goroutine %d: error %v, expected one containing %q", g, err, want)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestConcurrentDecryption: a client decrypting on many goroutines at once gets the right values (each decryption
// uses its own decryptor and encoder).
func TestConcurrentDecryption(t *testing.T) {
	h, p := newTestContext(t)
	defer tFree(h)
	slots := p.MaxSlots()
	x := make([]float64, slots)
	for i := range x {
		x[i] = float64(i%11) / 11
	}
	ct, err := tEncrypt(h, x, p.MaxLevel(), math.Exp2(40))
	if err != nil {
		t.Fatal(err)
	}
	defer tFree(ct)
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for k := 0; k < 25; k++ {
				got, err := tDecrypt(h, ct, slots)
				if err != nil {
					t.Error(err)
					return
				}
				for i := range got {
					if math.Abs(got[i]-x[i]) > 1e-6 {
						t.Errorf("goroutine %d: slot %d is %g, not %g", g, i, got[i], x[i])
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestConcurrentIntegersAndNewKeys computes on integers on many goroutines while each of them adds the key of its own
// rotation to the context.
func TestConcurrentIntegersAndNewKeys(t *testing.T) {
	const T, slots = 65537, 1 << 12
	p, err := ckks.NewParametersFromLiteral(ckks.ParametersLiteral{
		LogN: 12, LogQ: []int{55, 45, 45}, LogP: []int{55, 55}, LogDefaultScale: 40})
	if err != nil {
		t.Fatal(err)
	}
	for _, bfv := range []bool{false, true} {
		h, err := tNewIntContext(p.LogN(), p.Q(), p.P(), T, bfv)
		if err != nil {
			t.Fatal(err)
		}
		if err = tKeygen(h, nil); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				x := make([]int64, slots)
				for i := range x {
					x[i] = int64((i*7+g)%100 - 50)
				}
				run := func() ([]int64, error) {
					top, k := p.MaxLevel(), int64(g+1)
					a, err := tIntEncrypt(h, x, top)
					if err != nil {
						return nil, err
					}
					defer tFree(a)
					if err = tRotationKey(h, k); err != nil {
						return nil, err
					}
					r, err := tIntRotate(h, a, k)
					if err != nil {
						return nil, err
					}
					defer tFree(r)
					s, err := tSelector(h, 1, top)
					if err != nil {
						return nil, err
					}
					defer tFree(s)
					c, err := tSelect(h, r, s)
					if err != nil {
						return nil, err
					}
					defer tFree(c)
					m, err := tIntMul(h, c, a)
					if err != nil {
						return nil, err
					}
					defer tFree(m)
					return tIntDecrypt(h, m, slots/2)
				}
				got, err := run()
				if err != nil {
					t.Errorf("goroutine %d: %v", g, err)
					return
				}
				for i, v := range got {
					if want := x[i] * x[(i+g+1)%(slots/2)]; v != want {
						t.Errorf("goroutine %d, slot %d: %d instead of %d", g, i, v, want)
						return
					}
				}
			}(g)
		}
		wg.Wait()
		tFree(h)
	}
}
