package pinelicense

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/PaienNate/pinelicense/internal/gm"
)

// Algorithm 表示授权签名与摘要算法族（本版本统一使用国密 SM2 + SM3）。
type Algorithm string

const (
	// AlgSM2 为国密实现（容器 v1：SM2 + SM3）。
	AlgSM2 Algorithm = "sm2"
)

const (
	publicKeyPrefix  = "PNPUB_"
	privateKeyPrefix = "PNPRV_"

	// KDFDefaultIterations 为助记词派生密钥的默认 PBKDF2 迭代次数。
	KDFDefaultIterations = 100000
)

const (
	signDomain    = "pinelicense:v1:sig:"
	bindDomain    = "pinelicense:v1:bind:"
	kdfDomain     = "pinelicense:v1:pbkdf2-sm3:"
	machineDomain = "pinelicense:machine:v1|"
)

// ParseAlgorithm 解析算法名称，当前版本仅支持 sm2（别名 gm/v1）。
func ParseAlgorithm(s string) (Algorithm, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "sm2", "gm", "v1":
		return AlgSM2, nil
	default:
		return "", fmt.Errorf("%w: %q (only sm2 is supported)", ErrInvalidAlgorithm, s)
	}
}

// PublicKey 表示一把国密 SM2 公钥。
type PublicKey struct {
	sm2 *gm.SM2PublicKey
}

// Algorithm 返回公钥所属算法（固定为 SM2）。
func (p *PublicKey) Algorithm() Algorithm {
	return AlgSM2
}

func (p *PublicKey) valid() bool {
	return p != nil && p.sm2 != nil
}

// Bytes 返回 33 字节 SEC1 压缩公钥。
func (p *PublicKey) Bytes() []byte {
	if !p.valid() {
		return nil
	}
	return p.sm2.CompressedBytes()
}

// CompressedBytes 返回 33 字节 SEC1 压缩公钥。
func (p *PublicKey) CompressedBytes() []byte {
	return p.Bytes()
}

// UncompressedBytes 返回 65 字节非压缩公钥。
func (p *PublicKey) UncompressedBytes() []byte {
	if !p.valid() {
		return nil
	}
	return p.sm2.UncompressedBytes()
}

// Equal 比较两个 SM2 公钥是否相同。
func (p *PublicKey) Equal(other *PublicKey) bool {
	if !p.valid() || !other.valid() {
		return false
	}
	return p.sm2.Equal(other.sm2)
}

// String 返回带前缀的 Base58 公钥字符串（PNPUB_...）。
func (p *PublicKey) String() string {
	return EncodePublicKey(p)
}

// PrivateKey 表示一把国密 SM2 私钥。
type PrivateKey struct {
	sm2 *gm.SM2PrivateKey
}

// Algorithm 返回私钥所属算法（固定为 SM2）。
func (p *PrivateKey) Algorithm() Algorithm {
	return AlgSM2
}

func (p *PrivateKey) valid() bool {
	return p != nil && p.sm2 != nil
}

// Bytes 返回 32 字节大端私钥标量。
func (p *PrivateKey) Bytes() []byte {
	if !p.valid() {
		return nil
	}
	return p.sm2.Bytes()
}

// PublicKey 返回对应的 SM2 公钥。
func (p *PrivateKey) PublicKey() *PublicKey {
	if !p.valid() {
		return nil
	}
	pub := p.sm2.PublicKey
	return &PublicKey{sm2: &pub}
}

// String 返回带前缀的 Base58 私钥字符串（PNPRV_...）。
func (p *PrivateKey) String() string {
	return EncodePrivateKey(p)
}

// KeyPair 表示一套 Base58 编码的国密 SM2 密钥对（私钥放发证端，公钥内置到客户端）。
type KeyPair struct {
	Algorithm     Algorithm
	PublicKey     *PublicKey
	PrivateKey    *PrivateKey
	PublicKeyB58  string
	PrivateKeyB58 string
}

func newKeyPair(priv *PrivateKey) *KeyPair {
	pub := priv.PublicKey()
	return &KeyPair{
		Algorithm:     AlgSM2,
		PublicKey:     pub,
		PrivateKey:    priv,
		PublicKeyB58:  EncodePublicKey(pub),
		PrivateKeyB58: EncodePrivateKey(priv),
	}
}

// GenerateKeyPair 生成一对新的随机 SM2 密钥。
func GenerateKeyPair() (*KeyPair, error) {
	return GenerateKeyPairWithAlgorithm(AlgSM2)
}

// GenerateKeyPairWithAlgorithm 按指定算法生成随机密钥（当前仅支持 SM2）。
func GenerateKeyPairWithAlgorithm(alg Algorithm) (*KeyPair, error) {
	if _, err := parseAlgorithmRequired(alg); err != nil {
		return nil, err
	}
	privRaw, err := gm.GenerateSM2Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newKeyPair(&PrivateKey{sm2: privRaw}), nil
}

// DeriveKeyPairFromPassphrase 根据助记词确定性地派生 SM2 公私钥对（PBKDF2-HMAC-SM3, 100,000 次迭代）。
// 相同助记词在任意平台（Go SDK / licgen CLI / 离线 Web 签发台）都会还原出完全一致的 SM2 密钥对。
func DeriveKeyPairFromPassphrase(passphrase string) (*KeyPair, error) {
	return DeriveKeyPairFromPassphraseWithAlgorithm(AlgSM2, passphrase)
}

// DeriveKeyPairFromPassphraseWithAlgorithm 按指定算法派生密钥（当前仅支持 SM2）。
func DeriveKeyPairFromPassphraseWithAlgorithm(alg Algorithm, passphrase string) (*KeyPair, error) {
	if passphrase == "" {
		return nil, errors.New("pinelicense: passphrase must not be empty")
	}
	if _, err := parseAlgorithmRequired(alg); err != nil {
		return nil, err
	}
	seed := pbkdf2HMACSM3([]byte(passphrase), []byte(kdfDomain), KDFDefaultIterations, gm.SM2PrivateKeySize)
	privRaw, err := gm.DeriveSM2PrivateKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	return newKeyPair(&PrivateKey{sm2: privRaw}), nil
}

func parseAlgorithmRequired(alg Algorithm) (Algorithm, error) {
	if strings.TrimSpace(string(alg)) == "" {
		return "", fmt.Errorf("%w: empty algorithm", ErrInvalidAlgorithm)
	}
	return ParseAlgorithm(string(alg))
}

// pbkdf2HMACSM3 实现标准 RFC 2898 PBKDF2-HMAC-SM3（纯标准库 + 国标 SM3，零外部依赖）。
func pbkdf2HMACSM3(password, salt []byte, iter, keyLen int) []byte {
	hashLen := gm.SM3Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var blockIdx [4]byte

	prf := hmac.New(gm.NewSM3, password)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		prf.Write(blockIdx[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// EncodePublicKey 将 SM2 公钥（33 字节压缩格式）编码为带前缀的 Base58 字符串（形如 "PNPUB_..."）。
func EncodePublicKey(pub *PublicKey) string {
	if !pub.valid() {
		return ""
	}
	return publicKeyPrefix + Base58Encode(pub.sm2.CompressedBytes())
}

// ParsePublicKey 解析 Base58 格式的 SM2 公钥（兼容 33 字节压缩与 65 字节非压缩格式，带或不带 PNPUB_ 前缀）。
func ParsePublicKey(s string) (*PublicKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, publicKeyPrefix)
	raw, err := Base58Decode(s)
	if err != nil {
		return nil, ErrInvalidKey
	}
	sm2Pub, err := gm.ParseSM2PublicKey(raw)
	if err != nil {
		return nil, ErrInvalidKey
	}
	return &PublicKey{sm2: sm2Pub}, nil
}

// EncodePrivateKey 将 SM2 私钥（32 字节大端标量）编码为带前缀的 Base58 字符串（形如 "PNPRV_..."）。
func EncodePrivateKey(priv *PrivateKey) string {
	if !priv.valid() {
		return ""
	}
	return privateKeyPrefix + Base58Encode(priv.sm2.Bytes())
}

// ParsePrivateKey 解析 Base58 格式的 SM2 私钥（32 字节标量，带或不带 PNPRV_ 前缀）。
func ParsePrivateKey(s string) (*PrivateKey, error) {
	return ParsePrivateKeyWithAlgorithm(s, AlgSM2)
}

// ParsePrivateKeyWithAlgorithm 按指定算法解析私钥（当前仅支持 SM2）。
func ParsePrivateKeyWithAlgorithm(s string, alg Algorithm) (*PrivateKey, error) {
	if _, err := parseAlgorithmRequired(alg); err != nil {
		return nil, err
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, privateKeyPrefix)
	raw, err := Base58Decode(s)
	if err != nil {
		return nil, ErrInvalidKey
	}
	privRaw, err := gm.NewSM2PrivateKeyFromBytes(raw)
	if err != nil {
		return nil, ErrInvalidKey
	}
	return &PrivateKey{sm2: privRaw}, nil
}
