// SPDX-License-Identifier: MIT
//
// Portions of this file are adapted from github.com/dromara/dongle
// (crypto/internal/sm2/field.go), Copyright (c) 2023 gouguoyin.
// Licensed under the MIT License. See THIRD_PARTY_NOTICES.md.
//
// The modular multiplication in this file uses Montgomery reduction so that
// field operations stay in 4x64-bit limbs without converting to math/big on
// every multiplication.

package gm

import (
	"encoding/binary"
	"math/big"
	"math/bits"
)

// prime is the SM2 field prime: p = 2^256 - 2^224 - 2^96 + 2^64 - 1
// Stored as 4 limbs in little-endian order (limbs[0] is LSB).
var prime = field{
	limbs: [4]uint64{0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFEFFFFFFFF},
}

// field represents an element in the SM2 finite field, stored in Montgomery form.
type field struct {
	limbs [4]uint64
}

// montR2 is R^2 mod p (R = 2^256) in normal (non-Montgomery) limbs.
var montR2 = func() field {
	pBig := rawToBig(&prime)
	r2 := new(big.Int).Lsh(big.NewInt(1), 512)
	r2.Mod(r2, pBig)
	return rawFromBig(r2)
}()

// montOne is the normal integer 1, used to convert out of Montgomery form.
var montOne = field{limbs: [4]uint64{1, 0, 0, 0}}

func (f *field) isZero() bool {
	return f.limbs[0]|f.limbs[1]|f.limbs[2]|f.limbs[3] == 0
}

// add computes f = (a + b) mod p.
func (f *field) add(a, b *field) {
	var carry uint64
	f.limbs[0], carry = bits.Add64(a.limbs[0], b.limbs[0], 0)
	f.limbs[1], carry = bits.Add64(a.limbs[1], b.limbs[1], carry)
	f.limbs[2], carry = bits.Add64(a.limbs[2], b.limbs[2], carry)
	f.limbs[3], carry = bits.Add64(a.limbs[3], b.limbs[3], carry)

	if carry != 0 {
		var borrow uint64
		f.limbs[0], borrow = bits.Sub64(f.limbs[0], prime.limbs[0], 0)
		f.limbs[1], borrow = bits.Sub64(f.limbs[1], prime.limbs[1], borrow)
		f.limbs[2], borrow = bits.Sub64(f.limbs[2], prime.limbs[2], borrow)
		f.limbs[3], _ = bits.Sub64(f.limbs[3], prime.limbs[3], borrow)
	}
	f.reduce256()
}

// sub computes f = (a - b) mod p.
func (f *field) sub(a, b *field) {
	var borrow uint64
	f.limbs[0], borrow = bits.Sub64(a.limbs[0], b.limbs[0], 0)
	f.limbs[1], borrow = bits.Sub64(a.limbs[1], b.limbs[1], borrow)
	f.limbs[2], borrow = bits.Sub64(a.limbs[2], b.limbs[2], borrow)
	f.limbs[3], borrow = bits.Sub64(a.limbs[3], b.limbs[3], borrow)

	if borrow != 0 {
		var carry uint64
		f.limbs[0], carry = bits.Add64(f.limbs[0], prime.limbs[0], 0)
		f.limbs[1], carry = bits.Add64(f.limbs[1], prime.limbs[1], carry)
		f.limbs[2], carry = bits.Add64(f.limbs[2], prime.limbs[2], carry)
		f.limbs[3], _ = bits.Add64(f.limbs[3], prime.limbs[3], carry)
	}
}

// addMul64 adds a*b*2^(64*k) into the 9-limb accumulator t.
func addMul64(t *[9]uint64, k int, a, b uint64) {
	hi, lo := bits.Mul64(a, b)
	var carry uint64
	t[k], carry = bits.Add64(t[k], lo, 0)
	var c uint64
	t[k+1], c = bits.Add64(t[k+1], hi, carry)
	for idx := k + 2; c != 0 && idx < len(t); idx++ {
		t[idx], c = bits.Add64(t[idx], 0, c)
	}
}

// montMul computes a*b*R^-1 mod p where R = 2^256.
// Because p ≡ -1 (mod 2^64), the Montgomery constant n0 = -p^-1 mod 2^64 is 1.
func montMul(a, b *field) field {
	var t [9]uint64
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			addMul64(&t, i+j, a.limbs[i], b.limbs[j])
		}
	}

	// Montgomery reduction: for i=0..3, m = t[i] * n0 = t[i].
	for i := 0; i < 4; i++ {
		m := t[i]
		if m == 0 {
			continue
		}
		for j := 0; j < 4; j++ {
			addMul64(&t, i+j, m, prime.limbs[j])
		}
	}

	// Result is in t[4..8]. It is less than 2p, so at most one conditional subtraction.
	res := field{limbs: [4]uint64{t[4], t[5], t[6], t[7]}}
	if t[8] != 0 || fieldGE(&res, &prime) {
		var borrow uint64
		res.limbs[0], borrow = bits.Sub64(res.limbs[0], prime.limbs[0], 0)
		res.limbs[1], borrow = bits.Sub64(res.limbs[1], prime.limbs[1], borrow)
		res.limbs[2], borrow = bits.Sub64(res.limbs[2], prime.limbs[2], borrow)
		res.limbs[3], _ = bits.Sub64(res.limbs[3], prime.limbs[3], borrow)
	}
	return res
}

func fieldGE(a, b *field) bool {
	for i := 3; i >= 0; i-- {
		if a.limbs[i] != b.limbs[i] {
			return a.limbs[i] > b.limbs[i]
		}
	}
	return true
}

// mul computes f = a * b mod p in Montgomery form.
func (f *field) mul(a, b *field) {
	*f = montMul(a, b)
}

// neg computes f = (-a) mod p.
func (f *field) neg(a *field) {
	if a.isZero() {
		*f = field{}
		return
	}
	f.sub(&prime, a)
}

// inv computes f = a^(-1) mod p.
// Uses big.Int.ModInverse (not constant-time); only used once per scalar multiplication.
func (f *field) inv(a *field) {
	aBig := toBigInt(a)
	if aBig.Sign() == 0 {
		*f = field{}
		return
	}
	inv := new(big.Int).ModInverse(aBig, rawToBig(&prime))
	*f = *fromBigInt(inv)
}

// reduce256 conditionally subtracts p if f >= p (constant-time).
func (f *field) reduce256() {
	var tmp field
	var borrow uint64
	tmp.limbs[0], borrow = bits.Sub64(f.limbs[0], prime.limbs[0], 0)
	tmp.limbs[1], borrow = bits.Sub64(f.limbs[1], prime.limbs[1], borrow)
	tmp.limbs[2], borrow = bits.Sub64(f.limbs[2], prime.limbs[2], borrow)
	tmp.limbs[3], borrow = bits.Sub64(f.limbs[3], prime.limbs[3], borrow)

	mask := uint64(0) - (1 - borrow)
	f.limbs[0] = (tmp.limbs[0] & mask) | (f.limbs[0] & ^mask)
	f.limbs[1] = (tmp.limbs[1] & mask) | (f.limbs[1] & ^mask)
	f.limbs[2] = (tmp.limbs[2] & mask) | (f.limbs[2] & ^mask)
	f.limbs[3] = (tmp.limbs[3] & mask) | (f.limbs[3] & ^mask)
}

// rawFromBig converts a non-negative big.Int < p directly to limbs without
// changing representation.
func rawFromBig(i *big.Int) field {
	var out field
	if i == nil || i.Sign() < 0 {
		return out
	}
	var buf [32]byte
	b := i.Bytes()
	if len(b) > 32 {
		b = b[len(b)-32:]
	}
	copy(buf[32-len(b):], b)
	out.limbs[0] = binary.BigEndian.Uint64(buf[24:32])
	out.limbs[1] = binary.BigEndian.Uint64(buf[16:24])
	out.limbs[2] = binary.BigEndian.Uint64(buf[8:16])
	out.limbs[3] = binary.BigEndian.Uint64(buf[0:8])
	return out
}

// rawToBig converts limbs directly to a non-negative big.Int.
func rawToBig(f *field) *big.Int {
	var buf [32]byte
	binary.BigEndian.PutUint64(buf[24:32], f.limbs[0])
	binary.BigEndian.PutUint64(buf[16:24], f.limbs[1])
	binary.BigEndian.PutUint64(buf[8:16], f.limbs[2])
	binary.BigEndian.PutUint64(buf[0:8], f.limbs[3])
	return new(big.Int).SetBytes(buf[:])
}

// fromBigInt converts a *big.Int to a field element in Montgomery form.
// Returns zero for nil or negative inputs.
func fromBigInt(i *big.Int) *field {
	out := new(field)
	if i == nil || i.Sign() < 0 {
		return out
	}
	pBig := rawToBig(&prime)
	tmp := i
	if i.Cmp(pBig) >= 0 {
		tmp = new(big.Int).Mod(i, pBig)
	}
	raw := rawFromBig(tmp)
	res := montMul(&raw, &montR2)
	return &res
}

// toBigInt converts a Montgomery-form field element back to *big.Int.
func toBigInt(f *field) *big.Int {
	normal := montMul(f, &montOne)
	return rawToBig(&normal)
}
