package pinelicense

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/PaienNate/pinelicense/internal/gm"
)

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

// Issue 使用 SM2 私钥签发紧凑的 Base58 离线授权码（ActiveCode）。
func Issue(privKey *PrivateKey, req IssueRequest) (string, *License, error) {
	if !privKey.valid() {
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
		Algorithm:  AlgSM2,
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
	sig, err := gm.SM2Sign(rand.Reader, privKey.sm2, gm.DefaultSM2UID, msg)
	if err != nil {
		return "", nil, err
	}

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
