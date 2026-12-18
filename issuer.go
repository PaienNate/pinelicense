package pinelicense

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	kdfDomainPrefix = "pinelicense:v1:pbkdf2-sha256:"
	// KDFDefaultIterations 为助记词/口令派生密钥的 PBKDF2-HMAC-SHA256 默认迭代次数。
	KDFDefaultIterations = 100000
)

// KeyPair 表示一套 Base58 编码的 Ed25519 密钥对（私钥放发证端，公钥内置到客户端）。
type KeyPair struct {
	PublicKey     ed25519.PublicKey
	PrivateKey    ed25519.PrivateKey
	PublicKeyB58  string
	PrivateKeyB58 string
}

// GenerateKeyPair 生成一对新的随机 Ed25519 密钥。
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PublicKey:     pub,
		PrivateKey:    priv,
		PublicKeyB58:  EncodePublicKey(pub),
		PrivateKeyB58: EncodePrivateKey(priv),
	}, nil
}

// DeriveKeyPairFromPassphrase 根据助记词确定性地派生 Ed25519 公私钥对（PBKDF2-HMAC-SHA256, 100,000 次迭代）。
// 相同助记词在任意平台（Go SDK / licgen CLI / 离线 Web 签发台）都会还原出完全一致的公私钥对。
func DeriveKeyPairFromPassphrase(passphrase string) (*KeyPair, error) {
	if passphrase == "" {
		return nil, errors.New("pinelicense: passphrase must not be empty")
	}
	seed := pbkdf2HMACSHA256([]byte(passphrase), []byte(kdfDomainPrefix), KDFDefaultIterations, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{
		PublicKey:     pub,
		PrivateKey:    priv,
		PublicKeyB58:  EncodePublicKey(pub),
		PrivateKeyB58: EncodePrivateKey(priv),
	}, nil
}

// pbkdf2HMACSHA256 实现标准 RFC 2898 PBKDF2-HMAC-SHA256（纯标准库，零外部依赖）。
func pbkdf2HMACSHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var blockIdx [4]byte

	prf := hmac.New(sha256.New, password)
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

// EncodePublicKey 将 Ed25519 公钥编码为带前缀的 Base58 字符串（形如 "PNPUB_..."）。
func EncodePublicKey(pub ed25519.PublicKey) string {
	return "PNPUB_" + Base58Encode(pub)
}

// ParsePublicKey 解析 Base58 格式的 Ed25519 公钥（兼容带/不带 PNPUB_ 前缀）。
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "PNPUB_")
	raw, err := Base58Decode(s)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInvalidKey
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePrivateKey 将 Ed25519 私钥（32 字节 seed）编码为带前缀的 Base58 字符串（形如 "PNPRV_..."）。
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return "PNPRV_" + Base58Encode(priv.Seed())
}

// ParsePrivateKey 解析 Base58 格式的 Ed25519 私钥（支持 32 字节 seed 或 64 字节完整私钥）。
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "PNPRV_")
	raw, err := Base58Decode(s)
	if err != nil {
		return nil, ErrInvalidKey
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, ErrInvalidKey
	}
}

// IssueRequest 定义签发离线授权码的参数。
type IssueRequest struct {
	// TargetID 绑定的设备指纹或业务自定义 ID（例如 clusterId）。
	// 留空表示签发不绑定设备的通用授权码。
	TargetID  string
	LicenseID string // 留空则自动生成
	Product   string // 产品标识，防止跨产品混用
	Subject   string // 客户/组织名称
	Edition   string // 版本名称，例如 "enterprise" / "pro" / "trial"
	Official  bool   // true=正式版，false=试用版
	IssuedAt  time.Time
	NotBefore time.Time     // 零值表示立即生效
	ExpiresAt time.Time     // 零值且 Permanent=false 时使用 ValidFor
	ValidFor  time.Duration // 例如 30 * 24 * time.Hour
	Permanent bool          // true=永久授权 (ExpiresAt = -1)
	Features  []string      // 授权功能项，["*"] 表示全功能
	Limits    map[string]int64
	Metadata  map[string]string
}

// Issue 使用 Ed25519 私钥签发紧凑的 Base58 离线授权码（ActiveCode）。
func Issue(privKey ed25519.PrivateKey, req IssueRequest) (string, *License, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return "", nil, ErrInvalidKey
	}

	now := req.IssuedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}

	licenseID := strings.TrimSpace(req.LicenseID)
	if licenseID == "" {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		licenseID = fmt.Sprintf("LIC-%s-%s", now.UTC().Format("20060102"), strings.ToUpper(hex.EncodeToString(rnd[:])))
	}

	var expiresAt int64
	switch {
	case req.Permanent:
		expiresAt = Unlimited
	case !req.ExpiresAt.IsZero():
		expiresAt = req.ExpiresAt.UTC().Unix()
	case req.ValidFor > 0:
		expiresAt = now.Add(req.ValidFor).UTC().Unix()
	default:
		return "", nil, fmt.Errorf("pinelicense: either Permanent, ExpiresAt, or ValidFor must be specified")
	}

	var notBefore int64
	if !req.NotBefore.IsZero() {
		notBefore = req.NotBefore.UTC().Unix()
	}

	targetID := NormalizeTargetID(req.TargetID)
	bound := targetID != ""
	tag := computeBindingTag(targetID)

	var flags byte
	if bound {
		flags |= flagBound
	}
	if req.Official {
		flags |= flagOfficial
	}
	if req.Permanent {
		flags |= flagPermanent
	}

	edition := strings.TrimSpace(req.Edition)
	if edition == "" {
		if req.Official {
			edition = "official"
		} else {
			edition = "trial"
		}
	}

	lic := &License{
		Version:    containerVersion1,
		LicenseID:  licenseID,
		Product:    strings.TrimSpace(req.Product),
		Subject:    strings.TrimSpace(req.Subject),
		Edition:    edition,
		Official:   req.Official,
		Bound:      bound,
		BindingTag: hex.EncodeToString(tag[:]),
		IssuedAt:   now.UTC().Unix(),
		NotBefore:  notBefore,
		ExpiresAt:  expiresAt,
		Features:   append([]string(nil), req.Features...),
		Limits:     cloneLimits(req.Limits),
		Metadata:   cloneMetadata(req.Metadata),
	}

	header := make([]byte, headerLen)
	header[0] = containerMagic0
	header[1] = containerMagic1
	header[2] = containerVersion1
	header[3] = flags
	copy(header[4:10], tag[:])

	payload := encodePayload(lic)
	msg := buildSignMessage(targetID, header, payload)
	sig := ed25519.Sign(privKey, msg)

	raw := make([]byte, 0, len(header)+len(payload)+len(sig))
	raw = append(raw, header...)
	raw = append(raw, payload...)
	raw = append(raw, sig...)

	code := Base58Encode(raw)
	if len(code) > maxCodeLen {
		return "", nil, fmt.Errorf("pinelicense: generated active code too large (%d > %d)", len(code), maxCodeLen)
	}
	return code, lic, nil
}

func cloneLimits(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneMetadata(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
