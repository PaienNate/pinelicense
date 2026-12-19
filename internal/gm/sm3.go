// SPDX-License-Identifier: MIT
//
// Portions of this file are adapted from github.com/dromara/dongle
// (hash/sm3/sm3.go), Copyright (c) 2023 gouguoyin.
// Licensed under the MIT License. See THIRD_PARTY_NOTICES.md.

package gm

import (
	"encoding/binary"
	"hash"
	"math/bits"
)

const (
	// SM3Size 为 SM3 摘要长度（字节）。
	SM3Size = 32
	// SM3BlockSize 为 SM3 分组长度（字节）。
	SM3BlockSize = 64
)

var (
	sm3InitialHash = [8]uint32{
		0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
		0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
	}
	sm3Tj0 = uint32(0x79cc4519)
	sm3Tj1 = uint32(0x7a879d8a)
)

type sm3Digest struct {
	h      [8]uint32
	length uint64
	nx     uint8
	x      [SM3BlockSize]byte
}

// NewSM3 返回符合国标 GM/T 0004-2012 的 SM3 hash.Hash 实例。
func NewSM3() hash.Hash {
	d := &sm3Digest{}
	d.Reset()
	return d
}

// SumSM3 计算数据的 32 字节 SM3 摘要。
func SumSM3(data []byte) [SM3Size]byte {
	h := NewSM3()
	_, _ = h.Write(data)
	var out [SM3Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (d *sm3Digest) Reset() {
	d.h = sm3InitialHash
	d.length = 0
	d.nx = 0
	d.x = [SM3BlockSize]byte{}
}

func (d *sm3Digest) Size() int      { return SM3Size }
func (d *sm3Digest) BlockSize() int { return SM3BlockSize }

func (d *sm3Digest) Write(p []byte) (n int, err error) {
	toWrite := len(p)
	d.length += uint64(len(p) * 8)

	if d.nx > 0 {
		copied := copy(d.x[d.nx:], p)
		d.nx += uint8(copied)
		p = p[copied:]
		if d.nx == SM3BlockSize {
			d.block(d.x[:])
			d.nx = 0
		}
	}

	m := len(p) / SM3BlockSize
	for i := 0; i < m; i++ {
		d.block(p[:SM3BlockSize])
		p = p[SM3BlockSize:]
	}

	if len(p) > 0 {
		d.nx = uint8(copy(d.x[:], p))
	}
	return toWrite, nil
}

func (d *sm3Digest) Sum(in []byte) []byte {
	d2 := *d
	var buf [2 * SM3BlockSize]byte
	n := int(d2.nx)
	copy(buf[:n], d2.x[:n])
	buf[n] = 0x80
	n++
	for n%SM3BlockSize != 56 {
		buf[n] = 0x00
		n++
	}
	binary.BigEndian.PutUint64(buf[n:n+8], d2.length)
	n += 8
	data := d2.processBlocks(buf[:n], true)

	needed := d.Size()
	if cap(in)-len(in) < needed {
		newIn := make([]byte, len(in), len(in)+needed)
		copy(newIn, in)
		in = newIn
	}
	out := in[len(in) : len(in)+needed]
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(out[i*4:], data[i])
	}
	return out
}

func (d *sm3Digest) pad() []byte {
	d2 := *d

	estimatedSize := int(d2.nx) + 1 + 8
	if int(d2.nx)%SM3BlockSize >= 56 {
		estimatedSize += SM3BlockSize - (int(d2.nx) % SM3BlockSize)
	}

	data := make([]byte, 0, estimatedSize)
	if d2.nx > 0 {
		data = append(data, d2.x[:d2.nx]...)
	}
	data = append(data, 0x80)
	for len(data)%SM3BlockSize != 56 {
		data = append(data, 0x00)
	}
	lengthBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(lengthBytes, d2.length)
	data = append(data, lengthBytes...)
	return data
}

func (d *sm3Digest) update2(msg []byte) [8]uint32 {
	return d.processBlocks(msg, true)
}

func (d *sm3Digest) processBlocks(msg []byte, returnFinal bool) [8]uint32 {
	var w [68]uint32
	var w1 [64]uint32

	a, b, c, dVal, e, f, g, h := d.h[0], d.h[1], d.h[2], d.h[3], d.h[4], d.h[5], d.h[6], d.h[7]

	for len(msg) >= SM3BlockSize {
		for i := 0; i < 16; i++ {
			w[i] = binary.BigEndian.Uint32(msg[4*i : 4*(i+1)])
		}
		for i := 16; i < 68; i++ {
			w[i] = sm3P1(w[i-16]^w[i-9]^sm3LeftRotate(w[i-3], 15)) ^ sm3LeftRotate(w[i-13], 7) ^ w[i-6]
		}
		for i := 0; i < 64; i++ {
			w1[i] = w[i] ^ w[i+4]
		}

		A, B, C, D, E, F, G, H := a, b, c, dVal, e, f, g, h
		for i := 0; i < 16; i++ {
			SS1 := sm3LeftRotate(sm3LeftRotate(A, 12)+E+sm3LeftRotate(sm3Tj0, uint32(i)), 7)
			SS2 := SS1 ^ sm3LeftRotate(A, 12)
			TT1 := sm3FF0(A, B, C) + D + SS2 + w1[i]
			TT2 := sm3GG0(E, F, G) + H + SS1 + w[i]
			D = C
			C = sm3LeftRotate(B, 9)
			B = A
			A = TT1
			H = G
			G = sm3LeftRotate(F, 19)
			F = E
			E = sm3P0(TT2)
		}
		for i := 16; i < 64; i++ {
			SS1 := sm3LeftRotate(sm3LeftRotate(A, 12)+E+sm3LeftRotate(sm3Tj1, uint32(i)), 7)
			SS2 := SS1 ^ sm3LeftRotate(A, 12)
			TT1 := sm3FF1(A, B, C) + D + SS2 + w1[i]
			TT2 := sm3GG1(E, F, G) + H + SS1 + w[i]
			D = C
			C = sm3LeftRotate(B, 9)
			B = A
			A = TT1
			H = G
			G = sm3LeftRotate(F, 19)
			F = E
			E = sm3P0(TT2)
		}

		a ^= A
		b ^= B
		c ^= C
		dVal ^= D
		e ^= E
		f ^= F
		g ^= G
		h ^= H

		msg = msg[SM3BlockSize:]
	}

	if returnFinal {
		return [8]uint32{a, b, c, dVal, e, f, g, h}
	}
	d.h[0], d.h[1], d.h[2], d.h[3], d.h[4], d.h[5], d.h[6], d.h[7] = a, b, c, dVal, e, f, g, h
	return [8]uint32{}
}

func sm3LeftRotate(x uint32, i uint32) uint32 {
	return bits.RotateLeft32(x, int(i))
}

func sm3FF0(x, y, z uint32) uint32 { return x ^ y ^ z }
func sm3FF1(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
func sm3GG0(x, y, z uint32) uint32 { return x ^ y ^ z }
func sm3GG1(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
func sm3P0(x uint32) uint32        { return x ^ sm3LeftRotate(x, 9) ^ sm3LeftRotate(x, 17) }
func sm3P1(x uint32) uint32        { return x ^ sm3LeftRotate(x, 15) ^ sm3LeftRotate(x, 23) }

func (d *sm3Digest) block(p []byte) {
	d.processBlocks(p[:SM3BlockSize], false)
}
