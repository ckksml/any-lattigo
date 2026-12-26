package main

// Two more protocols of several parties (see multiparty.go): thresholds, after which any t of the n parties can
// decrypt, and the interactive refresh, which returns a ciphertext to the top level without bootstrapping.

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"

	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/multiparty"
	"github.com/tuneinsight/lattigo/v6/multiparty/mpbgv"
	"github.com/tuneinsight/lattigo/v6/multiparty/mpckks"
	"github.com/tuneinsight/lattigo/v6/ring"
	"github.com/tuneinsight/lattigo/v6/schemes/bgv"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

// thresholdState is a party's part in a threshold: party k has the point k + 1 of the polynomials.
type thresholdState struct {
	threshold, parties, own int
	share                   multiparty.ShamirSecretShare
	active                  *rlwe.SecretKey // the party's additive share among the parties chosen last
}

// partySecret is the additive share of the secret key that a party uses to decrypt and refresh.
func (ctx *context) partySecret() (*rlwe.SecretKey, error) {
	if ctx.sk == nil || ctx.mp == nil {
		return nil, errors.New("the multiparty keys are not ready")
	}
	if t := ctx.mp.threshold; t != nil && t.active != nil {
		return t.active, nil
	}
	return ctx.sk, nil
}

// ckl_mp_threshold_deal splits the party's secret so that any threshold of the parties can stand for all. It
// returns one message for each party, which must reach that party, and no one else, privately.
//
//export ckl_mp_threshold_deal
func ckl_mp_threshold_deal(h C.uint64_t, threshold, parties C.int, outp **C.uchar, outn *C.size_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	t, n := int(threshold), int(parties)
	if ctx.sk == nil || ctx.mp == nil {
		return fail(errors.New("the first round of the multiparty keys has not been run"))
	}
	if t < 2 || t > n {
		return fail(fmt.Errorf("a threshold of %d among %d parties", t, n))
	}
	thr := multiparty.NewThresholdizer(ctx.rp)
	poly, err := thr.GenShamirPolynomial(t, ctx.sk)
	if err != nil {
		return fail(err)
	}
	objs := make([]marshaler, n)
	for k := range objs {
		share := thr.AllocateThresholdSecretShare()
		thr.GenShamirSecretShare(multiparty.ShamirPublicPoint(k+1), poly, &share)
		objs[k] = share
	}
	parts, err := marshalAll(objs...)
	if err != nil {
		return fail(err)
	}
	return toBuffer(packMessages(parts), outp, outn)
}

// ckl_mp_threshold_collect adds up the messages that party own received, one from each party (itself included).
//
//export ckl_mp_threshold_collect
func ckl_mp_threshold_collect(h C.uint64_t, threshold, own C.int, msg *C.uchar, msgn C.size_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.sk == nil || ctx.mp == nil {
		return fail(errors.New("the first round of the multiparty keys has not been run"))
	}
	messages, err := unpackMessages(goBytes(msg, msgn))
	if err != nil {
		return fail(err)
	}
	t, k := int(threshold), int(own)
	if t < 2 || t > len(messages) || k < 0 || k >= len(messages) {
		return fail(fmt.Errorf("party %d and a threshold of %d with %d messages", k, t, len(messages)))
	}
	thr := multiparty.NewThresholdizer(ctx.rp)
	sum := thr.AllocateThresholdSecretShare()
	for i, m := range messages {
		var share multiparty.ShamirSecretShare
		if err := decode(&share, m, ctx.rp); err != nil {
			return fail(fmt.Errorf("party %d: %w", i, err))
		}
		if err := thr.AggregateShares(sum, share, &sum); err != nil {
			return fail(fmt.Errorf("party %d: %w", i, err))
		}
	}
	ctx.mp.threshold = &thresholdState{threshold: t, parties: len(messages), own: k, share: sum}
	return 0
}

// ckl_mp_threshold_choose names the parties, exactly the threshold, that take part in the next decryptions and
// refreshes. Every one of them calls it with the same parties. With n = 0 all the parties take part again.
//
//export ckl_mp_threshold_choose
func ckl_mp_threshold_choose(h C.uint64_t, parties *C.int64_t, n C.int) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	if ctx.mp == nil || ctx.mp.threshold == nil {
		return fail(errors.New("the parties have not agreed on a threshold"))
	}
	t := ctx.mp.threshold
	if n == 0 {
		t.active = nil
		return 0
	}
	points, seen := []multiparty.ShamirPublicPoint{}, map[int64]bool{}
	for _, k := range int64s(parties, n) {
		if k < 0 || k >= int64(t.parties) || seen[k] {
			return fail(fmt.Errorf("party %d repeated or not among the %d parties", k, t.parties))
		}
		seen[k] = true
		points = append(points, multiparty.ShamirPublicPoint(k+1))
	}
	if len(points) != t.threshold {
		return fail(fmt.Errorf("%d parties chosen for a threshold of %d", len(points), t.threshold))
	}
	if !seen[int64(t.own)] {
		return fail(fmt.Errorf("party %d is not among those chosen", t.own))
	}
	own, sk := multiparty.ShamirPublicPoint(t.own+1), rlwe.NewSecretKey(ctx.rp)
	if err := multiparty.NewCombiner(ctx.rp, own, points, t.threshold).GenAdditiveShare(points, own, t.share, sk); err != nil {
		return fail(err)
	}
	t.active = sk
	return 0
}

// --------------------------------------------------------------------------------------------- interactive refresh

// refreshSecurity is the statistical security, in bits, of the masks of the CKKS refresh.
const refreshSecurity = 128

// refreshProtocol makes the common polynomial of one refresh from its seed, and gives the functions of the scheme.
type refreshProtocol struct {
	share     func(sk *rlwe.SecretKey, ct *rlwe.Ciphertext) (multiparty.RefreshShare, error)
	aggregate func(a, b multiparty.RefreshShare, out *multiparty.RefreshShare) error
	finish    func(ct *rlwe.Ciphertext, share multiparty.RefreshShare) (*rlwe.Ciphertext, error)
}

func newRefresh(ctx *context, ct *rlwe.Ciphertext, seed []byte, parties int, sigma float64) (*refreshProtocol, error) {
	if len(seed) < 16 {
		return nil, errors.New("the seed of a refresh needs at least 16 random bytes")
	}
	if parties < 2 || !(sigma > 0) {
		return nil, errors.New("a refresh needs at least two parties and a positive noise")
	}
	prng, err := crs(seed, "refresh", 0)
	if err != nil {
		return nil, err
	}
	noise := ring.DiscreteGaussian{Sigma: sigma, Bound: 6 * sigma}
	top := ctx.rp.MaxLevel()
	if ctx.ints != nil {
		p, err := mpbgv.NewRefreshProtocol(ctx.ints.params, noise)
		if err != nil {
			return nil, err
		}
		// The noise hides the secret key in the masked decryption only. RefreshProtocol.GenShare would also add it to
		// the new encryption, which needs no more than the usual noise, and leave no room for the next products.
		e2s, err := mpbgv.NewEncToShareProtocol(ctx.ints.params, noise)
		if err != nil {
			return nil, err
		}
		s2e, err := mpbgv.NewShareToEncProtocol(ctx.ints.params, ctx.rp.Xe())
		if err != nil {
			return nil, err
		}
		crp := p.SampleCRP(top, prng)
		return &refreshProtocol{
			share: func(sk *rlwe.SecretKey, ct *rlwe.Ciphertext) (multiparty.RefreshShare, error) {
				s, mask := p.AllocateShare(ct.Level(), top), mpbgv.NewAdditiveShare(ctx.ints.params)
				s.MetaData = *ct.MetaData
				e2s.GenShare(sk, ct, &mask, &s.EncToShareShare)
				return s, s2e.GenShare(sk, crp, mask, &s.ShareToEncShare)
			},
			aggregate: func(a, b multiparty.RefreshShare, out *multiparty.RefreshShare) error {
				return p.AggregateShares(a, b, out)
			},
			finish: func(ct *rlwe.Ciphertext, s multiparty.RefreshShare) (*rlwe.Ciphertext, error) {
				res := bgv.NewCiphertext(ctx.ints.params, 1, top)
				*res.MetaData = *ct.MetaData // the values keep the scale they had, which Finalize does not record
				return res, p.Finalize(ct, crp, s, res)
			},
		}, nil
	}
	lowest, logBound, ok := mpckks.GetMinimumLevelForRefresh(refreshSecurity, ct.Scale, parties, ctx.params.Q())
	if !ok || ct.Level() < lowest {
		return nil, fmt.Errorf("a ciphertext at level %d is too low for the masks of the refresh, which need level %d", ct.Level(), lowest)
	}
	p, err := mpckks.NewRefreshProtocol(ctx.params, logBound, noise)
	if err != nil {
		return nil, err
	}
	crp := p.SampleCRP(top, prng)
	return &refreshProtocol{
		share: func(sk *rlwe.SecretKey, ct *rlwe.Ciphertext) (multiparty.RefreshShare, error) {
			s := p.AllocateShare(ct.Level(), top)
			return s, p.GenShare(sk, logBound, ct, crp, &s)
		},
		aggregate: func(a, b multiparty.RefreshShare, out *multiparty.RefreshShare) error {
			return p.AggregateShares(&a, &b, out)
		},
		finish: func(ct *rlwe.Ciphertext, s multiparty.RefreshShare) (*rlwe.Ciphertext, error) {
			res := ckks.NewCiphertext(ctx.params, 1, top)
			return res, p.Finalize(ct, crp, s, res)
		},
	}, nil
}

// refreshInput is the ciphertext of a handle, which must be of degree 1.
func refreshInput(a C.uint64_t) (*rlwe.Ciphertext, error) {
	ct, err := get[*rlwe.Ciphertext](a)
	if err == nil && ct.Degree() != 1 {
		err = errors.New("not a ciphertext of degree 1")
	}
	return ct, err
}

// ckl_mp_refresh_share gives a party's share of the refresh of a ciphertext. seed is public, random, the same for the
// parties and the server, and new for each refresh; sigma is the noise that hides the party's secret.
//
//export ckl_mp_refresh_share
func ckl_mp_refresh_share(h, a C.uint64_t, seed *C.uchar, seedn C.size_t, parties C.int, sigma C.double,
	outp **C.uchar, outn *C.size_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	ct, err := refreshInput(a)
	if err != nil {
		return fail(err)
	}
	sk, err := ctx.partySecret()
	if err != nil {
		return fail(err)
	}
	p, err := newRefresh(ctx, ct, goBytes(seed, seedn), int(parties), float64(sigma))
	if err != nil {
		return fail(err)
	}
	share, err := p.share(sk, ct)
	if err != nil {
		return fail(err)
	}
	return serialize(share, outp, outn)
}

// ckl_mp_refresh_combine makes the refreshed ciphertext, at the top level, from the shares of the parties.
//
//export ckl_mp_refresh_combine
func ckl_mp_refresh_combine(h, a C.uint64_t, seed *C.uchar, seedn C.size_t, msg *C.uchar, msgn C.size_t,
	out *C.uint64_t) (rc C.int) {
	defer guard(&rc)
	ctx, err := get[*context](h)
	if err != nil {
		return fail(err)
	}
	ct, err := refreshInput(a)
	if err != nil {
		return fail(err)
	}
	messages, err := unpackMessages(goBytes(msg, msgn))
	if err != nil {
		return fail(err)
	}
	p, err := newRefresh(ctx, ct, goBytes(seed, seedn), len(messages), 1) // the noise matters only in the shares
	if err != nil {
		return fail(err)
	}
	var sum multiparty.RefreshShare
	for k, m := range messages {
		var share multiparty.RefreshShare
		if err := decode(&share, m, ctx.rp); err != nil {
			return fail(fmt.Errorf("party %d: %w", k, err))
		}
		if len(share.EncToShareShare.Value.Coeffs) != ct.Level()+1 ||
			len(share.ShareToEncShare.Value.Coeffs) != ctx.rp.MaxLevel()+1 {
			return fail(fmt.Errorf("party %d: a share of the refresh of another ciphertext", k))
		}
		if k == 0 {
			sum = share
		} else if err := p.aggregate(sum, share, &sum); err != nil {
			return fail(fmt.Errorf("party %d: %w", k, err))
		}
	}
	res, err := p.finish(ct, sum)
	if err != nil {
		return fail(err)
	}
	return output(out, res)
}
