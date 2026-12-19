// SPDX-License-Identifier: MIT
//
// Portions of this file are adapted from github.com/dromara/dongle
// (crypto/internal/sm2/sm2.go), Copyright (c) 2023 gouguoyin.
// The curve arithmetic is backed by the wNAF/field implementation in curve.go
// and field.go adapted from the same MIT-licensed project.
// See THIRD_PARTY_NOTICES.md.

package gm

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"
)

const (
	// SM2PrivateKeySize 为 SM2 私钥标量长度（32 字节大端）。
	SM2PrivateKeySize = 32
	// SM2CompressedPublicKeySize 为 SEC1 压缩公钥长度（0x02/0x03 + 32 字节 X）。
	SM2CompressedPublicKeySize = 33
	// SM2UncompressedPublicKeySize 为非压缩公钥长度（0x04 + 32 字节 X + 32 字节 Y）。
	SM2UncompressedPublicKeySize = 65
	// SM2SignatureSize 为 SM2 固定长度原始签名（r 32 字节 || s 32 字节）。
	SM2SignatureSize = 64
)

// DefaultSM2UID 为国标 GM/T 0003-2012 推荐默认用户标识。
var DefaultSM2UID = []byte("1234567812345678")

var (
	sm2P  = mustHexBig("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF")
	sm2N  = mustHexBig("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123")
	sm2Gx = mustHexBig("32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7")
	sm2Gy = mustHexBig("BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0")

	sm2A         = mustHexBig("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC")
	sm2B         = mustHexBig("28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93")
	sm2NMinus2   = new(big.Int).Sub(sm2N, big.NewInt(2))
	sm2PPlus1By4 = new(big.Int).Rsh(new(big.Int).Add(sm2P, big.NewInt(1)), 2)

	bigOne     = big.NewInt(1)
	sm2ABytes  = pad32(sm2A)
	sm2BBytes  = pad32(sm2B)
	sm2GxBytes = pad32(sm2Gx)
	sm2GyBytes = pad32(sm2Gy)

	// sm2DefaultCurve 复用 dongle 的 wNAF 预计算基点表实现。
	// wNAF 表在包内只读，曲线实例和 big.Int 池均可安全并发使用。
	sm2DefaultCurve = NewCurve()
)

var (
	ErrInvalidPrivateKey = errors.New("gm: invalid sm2 private key")
	ErrInvalidPublicKey  = errors.New("gm: invalid sm2 public key")
)

// SM2PublicKey 表示 SM2 椭圆曲线上的公钥点 (X, Y)。
type SM2PublicKey struct {
	X, Y *big.Int
}

// SM2PrivateKey 表示 SM2 私钥标量 D 及对应公钥点。
type SM2PrivateKey struct {
	D         *big.Int
	PublicKey SM2PublicKey
}

// GenerateSM2Key 生成随机 SM2 密钥对。
func GenerateSM2Key(r io.Reader) (*SM2PrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	d, err := randScalar(r, sm2NMinus2)
	if err != nil {
		return nil, err
	}
	return NewSM2PrivateKeyFromScalar(d)
}

// NewSM2PrivateKeyFromBytes 从 32 字节大端整数构造 SM2 私钥（要求 1 <= d <= n-2）。
func NewSM2PrivateKeyFromBytes(raw []byte) (*SM2PrivateKey, error) {
	if len(raw) != SM2PrivateKeySize {
		return nil, ErrInvalidPrivateKey
	}
	d := new(big.Int).SetBytes(raw)
	return NewSM2PrivateKeyFromScalar(d)
}

// DeriveSM2PrivateKeyFromSeed 将任意 32 字节种子确定性映射到合法 SM2 私钥范围 [1, n-2]。
func DeriveSM2PrivateKeyFromSeed(seed []byte) (*SM2PrivateKey, error) {
	if len(seed) == 0 {
		return nil, ErrInvalidPrivateKey
	}
	v := new(big.Int).SetBytes(seed)
	v.Mod(v, sm2NMinus2)
	v.Add(v, bigOne)
	return NewSM2PrivateKeyFromScalar(v)
}

// NewSM2PrivateKeyFromScalar 从标量 D 构造 SM2 私钥并计算公钥点 P = D*G。
func NewSM2PrivateKeyFromScalar(d *big.Int) (*SM2PrivateKey, error) {
	if d == nil || d.Cmp(bigOne) < 0 || d.Cmp(sm2NMinus2) > 0 {
		return nil, ErrInvalidPrivateKey
	}
	px, py := scalarBaseMult(d)
	if px == nil || py == nil {
		return nil, ErrInvalidPrivateKey
	}
	return &SM2PrivateKey{
		D: new(big.Int).Set(d),
		PublicKey: SM2PublicKey{
			X: px,
			Y: py,
		},
	}, nil
}

// Bytes 返回 32 字节大端格式的私钥标量。
func (priv *SM2PrivateKey) Bytes() []byte {
	if priv == nil || priv.D == nil {
		return nil
	}
	return pad32(priv.D)
}

// CompressedBytes 返回 33 字节 SEC1 压缩公钥（0x02/0x03 || X）。
func (pub *SM2PublicKey) CompressedBytes() []byte {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil
	}
	out := make([]byte, SM2CompressedPublicKeySize)
	if pub.Y.Bit(0) == 0 {
		out[0] = 0x02
	} else {
		out[0] = 0x03
	}
	copy(out[1:], pad32(pub.X))
	return out
}

// UncompressedBytes 返回 65 字节非压缩公钥（0x04 || X || Y）。
func (pub *SM2PublicKey) UncompressedBytes() []byte {
	if pub == nil || pub.X == nil || pub.Y == nil {
		return nil
	}
	out := make([]byte, SM2UncompressedPublicKeySize)
	out[0] = 0x04
	copy(out[1:33], pad32(pub.X))
	copy(out[33:65], pad32(pub.Y))
	return out
}

// Equal 比较两个 SM2 公钥是否相等。
func (pub *SM2PublicKey) Equal(other *SM2PublicKey) bool {
	if pub == nil || other == nil || pub.X == nil || pub.Y == nil || other.X == nil || other.Y == nil {
		return false
	}
	return pub.X.Cmp(other.X) == 0 && pub.Y.Cmp(other.Y) == 0
}

// ParseSM2PublicKey 解析 33 字节压缩公钥或 65 字节非压缩公钥，并校验点在 SM2 曲线上。
func ParseSM2PublicKey(raw []byte) (*SM2PublicKey, error) {
	switch len(raw) {
	case SM2CompressedPublicKeySize:
		prefix := raw[0]
		if prefix != 0x02 && prefix != 0x03 {
			return nil, ErrInvalidPublicKey
		}
		x := new(big.Int).SetBytes(raw[1:33])
		if x.Cmp(sm2P) >= 0 {
			return nil, ErrInvalidPublicKey
		}
		// y^2 = x^3 + a*x + b (mod p)，因 p ≡ 3 (mod 4)，平方根为 rhs^((p+1)/4) mod p
		rhs := curveRHS(x)
		y := new(big.Int).Exp(rhs, sm2PPlus1By4, sm2P)
		if new(big.Int).Mod(new(big.Int).Mul(y, y), sm2P).Cmp(rhs) != 0 {
			return nil, ErrInvalidPublicKey
		}
		wantOdd := uint(0)
		if prefix == 0x03 {
			wantOdd = 1
		}
		if y.Bit(0) != wantOdd {
			y.Sub(sm2P, y)
		}
		return &SM2PublicKey{X: x, Y: y}, nil

	case SM2UncompressedPublicKeySize:
		if raw[0] != 0x04 {
			return nil, ErrInvalidPublicKey
		}
		x := new(big.Int).SetBytes(raw[1:33])
		y := new(big.Int).SetBytes(raw[33:65])
		if !isOnCurve(x, y) {
			return nil, ErrInvalidPublicKey
		}
		return &SM2PublicKey{X: x, Y: y}, nil

	default:
		return nil, ErrInvalidPublicKey
	}
}

// SM2ComputeZA 按 GM/T 0003-2012 计算用户预处理值 ZA = SM3(ENTLA || IDA || a || b || Gx || Gy || Px || Py)。
func SM2ComputeZA(pub *SM2PublicKey, uid []byte) [SM3Size]byte {
	if len(uid) == 0 {
		uid = DefaultSM2UID
	}
	bitLen := len(uid) * 8
	h := NewSM3()
	_, _ = h.Write([]byte{byte(bitLen >> 8), byte(bitLen)})
	_, _ = h.Write(uid)
	_, _ = h.Write(sm2ABytes)
	_, _ = h.Write(sm2BBytes)
	_, _ = h.Write(sm2GxBytes)
	_, _ = h.Write(sm2GyBytes)
	_, _ = h.Write(pad32(pub.X))
	_, _ = h.Write(pad32(pub.Y))
	var out [SM3Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func sm2HashMessage(pub *SM2PublicKey, uid, msg []byte) *big.Int {
	za := SM2ComputeZA(pub, uid)
	h := NewSM3()
	_, _ = h.Write(za[:])
	_, _ = h.Write(msg)
	return new(big.Int).SetBytes(h.Sum(nil))
}

// SM2Sign 按国标 GM/T 0003-2012 对消息执行 SM2 签名，返回 64 字节固定长度签名 (r || s)。
func SM2Sign(r io.Reader, priv *SM2PrivateKey, uid, msg []byte) ([]byte, error) {
	if priv == nil || priv.D == nil || priv.D.Cmp(bigOne) < 0 || priv.D.Cmp(sm2NMinus2) > 0 {
		return nil, ErrInvalidPrivateKey
	}
	if r == nil {
		r = rand.Reader
	}
	e := sm2HashMessage(&priv.PublicKey, uid, msg)
	dPlus1Inv := new(big.Int).Add(priv.D, bigOne)
	dPlus1Inv.ModInverse(dPlus1Inv, sm2N)
	if dPlus1Inv == nil {
		return nil, ErrInvalidPrivateKey
	}

	nMinus1 := new(big.Int).Sub(sm2N, bigOne)
	for {
		k, err := randScalar(r, nMinus1)
		if err != nil {
			return nil, err
		}
		sig, ok := sm2SignWithK(priv, dPlus1Inv, e, k)
		if ok {
			return sig, nil
		}
	}
}

func sm2SignWithK(priv *SM2PrivateKey, dPlus1Inv, e, k *big.Int) ([]byte, bool) {
	x1, _ := scalarBaseMult(k)
	if x1 == nil {
		return nil, false
	}
	rVal := new(big.Int).Add(e, x1)
	rVal.Mod(rVal, sm2N)
	if rVal.Sign() == 0 {
		return nil, false
	}
	if new(big.Int).Add(rVal, k).Cmp(sm2N) == 0 {
		return nil, false
	}

	// s = ((1 + d)^-1 * (k - r*d)) mod n
	rd := new(big.Int).Mul(rVal, priv.D)
	sVal := new(big.Int).Sub(k, rd)
	sVal.Mul(sVal, dPlus1Inv)
	sVal.Mod(sVal, sm2N)
	if sVal.Sign() == 0 {
		return nil, false
	}

	sig := make([]byte, SM2SignatureSize)
	copy(sig[0:32], pad32(rVal))
	copy(sig[32:64], pad32(sVal))
	return sig, true
}

// SM2Verify 按国标 GM/T 0003-2012 校验 64 字节 SM2 签名 (r || s)。
func SM2Verify(pub *SM2PublicKey, uid, msg, sig []byte) bool {
	if pub == nil || !isOnCurve(pub.X, pub.Y) || len(sig) != SM2SignatureSize {
		return false
	}
	rVal := new(big.Int).SetBytes(sig[0:32])
	sVal := new(big.Int).SetBytes(sig[32:64])
	if rVal.Cmp(bigOne) < 0 || rVal.Cmp(sm2N) >= 0 {
		return false
	}
	if sVal.Cmp(bigOne) < 0 || sVal.Cmp(sm2N) >= 0 {
		return false
	}

	t := new(big.Int).Add(rVal, sVal)
	t.Mod(t, sm2N)
	if t.Sign() == 0 {
		return false
	}

	e := sm2HashMessage(pub, uid, msg)
	// (x1', y1') = s*G + t*P
	p1x, p1y := scalarBaseMult(sVal)
	if p1x == nil {
		return false
	}
	p2x, p2y := scalarMultPoint(pub.X, pub.Y, t)
	if p2x == nil {
		return false
	}
	x1, y1 := sm2DefaultCurve.Add(p1x, p1y, p2x, p2y)
	_ = y1
	if x1 == nil {
		return false
	}

	R := new(big.Int).Add(e, x1)
	R.Mod(R, sm2N)
	return R.Cmp(rVal) == 0
}

// scalarBaseMult 使用 wNAF 预计算基点表计算 k*G。
func scalarBaseMult(k *big.Int) (*big.Int, *big.Int) {
	if k == nil || k.Sign() <= 0 {
		return nil, nil
	}
	return sm2DefaultCurve.ScalarBaseMult(k.Bytes())
}

// scalarMultPoint 使用 wNAF 计算 k*P。
func scalarMultPoint(px, py, k *big.Int) (*big.Int, *big.Int) {
	if k == nil || k.Sign() <= 0 || px == nil || py == nil {
		return nil, nil
	}
	return sm2DefaultCurve.ScalarMult(px, py, k.Bytes())
}

func curveRHS(x *big.Int) *big.Int {
	x3 := new(big.Int).Mul(x, x)
	x3.Mod(x3, sm2P)
	x3.Mul(x3, x)
	x3.Mod(x3, sm2P)

	ax := new(big.Int).Mul(sm2A, x)
	ax.Mod(ax, sm2P)

	rhs := new(big.Int).Add(x3, ax)
	rhs.Add(rhs, sm2B)
	rhs.Mod(rhs, sm2P)
	return rhs
}

func isOnCurve(x, y *big.Int) bool {
	if x == nil || y == nil {
		return false
	}
	if x.Sign() < 0 || x.Cmp(sm2P) >= 0 || y.Sign() < 0 || y.Cmp(sm2P) >= 0 {
		return false
	}
	y2 := new(big.Int).Mul(y, y)
	y2.Mod(y2, sm2P)
	return y2.Cmp(curveRHS(x)) == 0
}

func randScalar(r io.Reader, maxVal *big.Int) (*big.Int, error) {
	// 返回 [1, maxVal] 范围内的均匀随机整数
	n, err := rand.Int(r, maxVal)
	if err != nil {
		return nil, err
	}
	return n.Add(n, bigOne), nil
}

func pad32(v *big.Int) []byte {
	out := make([]byte, 32)
	b := v.Bytes()
	copy(out[32-len(b):], b)
	return out
}

func mustHexBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("gm: invalid hex constant: " + s)
	}
	return v
}
