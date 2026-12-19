package pinelicense

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/PaienNate/pinelicense/internal/gm"
)

const (
	containerMagic0   byte = 'P'
	containerMagic1   byte = 'N'
	containerVersion1 byte = 1

	headerLen  = 10 // 2B magic + 1B version + 1B flags + 6B bindingTag
	sigLen     = gm.SM2SignatureSize
	minRawLen  = headerLen + 1 + sigLen
	maxCodeLen = 4096

	flagBound     byte = 1 << 0
	flagOfficial  byte = 1 << 1
	flagPermanent byte = 1 << 2
)

// NormalizeTargetID 规范化设备码或自定义实例 ID（去除首尾空白）。
func NormalizeTargetID(id string) string {
	return strings.TrimSpace(id)
}

// CleanCode 去除授权码中的空白字符（方便从文件或换行文本中读取）。
func CleanCode(code string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, code)
}

func computeBindingTag(targetID string) [6]byte {
	var tag [6]byte
	if targetID == "" {
		return tag
	}
	h := gm.SumSM3([]byte(bindDomain + targetID))
	copy(tag[:], h[:6])
	return tag
}

func buildSignMessage(targetID string, header, payload []byte) []byte {
	msg := make([]byte, 0, len(signDomain)+4+len(targetID)+len(header)+len(payload))
	msg = append(msg, signDomain...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(targetID)))
	msg = append(msg, lenBuf[:]...)
	msg = append(msg, targetID...)
	msg = append(msg, header...)
	msg = append(msg, payload...)
	return msg
}

func encodePayload(lic *License) []byte {
	body := make([]byte, 0, 128)
	body = appendString(body, lic.LicenseID)
	body = appendString(body, lic.Product)
	body = appendString(body, lic.Subject)
	body = appendString(body, lic.Edition)
	body = appendSvarint(body, lic.IssuedAt)
	body = appendSvarint(body, lic.NotBefore)
	body = appendSvarint(body, lic.ExpiresAt)

	body = appendUvarint(body, uint64(len(lic.Features)))
	for _, f := range lic.Features {
		body = appendString(body, f)
	}

	limitKeys := make([]string, 0, len(lic.Limits))
	for k := range lic.Limits {
		limitKeys = append(limitKeys, k)
	}
	sort.Strings(limitKeys)
	body = appendUvarint(body, uint64(len(limitKeys)))
	for _, k := range limitKeys {
		body = appendString(body, k)
		body = appendSvarint(body, lic.Limits[k])
	}

	metaKeys := make([]string, 0, len(lic.Metadata))
	for k := range lic.Metadata {
		metaKeys = append(metaKeys, k)
	}
	sort.Strings(metaKeys)
	body = appendUvarint(body, uint64(len(metaKeys)))
	for _, k := range metaKeys {
		body = appendString(body, k)
		body = appendString(body, lic.Metadata[k])
	}

	return body
}

func decodePayload(version uint8, flags byte, tag [6]byte, data []byte) (*License, error) {
	if version != containerVersion1 {
		return nil, fmt.Errorf("%w: unsupported container version %d", ErrInvalidFormat, version)
	}
	r := &payloadReader{buf: data}

	licenseID, err := r.readString()
	if err != nil {
		return nil, fmt.Errorf("%w: license_id: %v", ErrInvalidFormat, err)
	}
	product, err := r.readString()
	if err != nil {
		return nil, fmt.Errorf("%w: product: %v", ErrInvalidFormat, err)
	}
	subject, err := r.readString()
	if err != nil {
		return nil, fmt.Errorf("%w: subject: %v", ErrInvalidFormat, err)
	}
	edition, err := r.readString()
	if err != nil {
		return nil, fmt.Errorf("%w: edition: %v", ErrInvalidFormat, err)
	}
	issuedAt, err := r.readSvarint()
	if err != nil {
		return nil, fmt.Errorf("%w: issued_at: %v", ErrInvalidFormat, err)
	}
	notBefore, err := r.readSvarint()
	if err != nil {
		return nil, fmt.Errorf("%w: not_before: %v", ErrInvalidFormat, err)
	}
	expiresAt, err := r.readSvarint()
	if err != nil {
		return nil, fmt.Errorf("%w: expires_at: %v", ErrInvalidFormat, err)
	}

	featCount, err := r.readUvarint()
	if err != nil || featCount > 1024 {
		return nil, fmt.Errorf("%w: features count", ErrInvalidFormat)
	}
	var features []string
	if featCount > 0 {
		features = make([]string, 0, featCount)
		for i := uint64(0); i < featCount; i++ {
			f, err := r.readString()
			if err != nil {
				return nil, fmt.Errorf("%w: feature[%d]: %v", ErrInvalidFormat, i, err)
			}
			features = append(features, f)
		}
	}

	limitCount, err := r.readUvarint()
	if err != nil || limitCount > 1024 {
		return nil, fmt.Errorf("%w: limits count", ErrInvalidFormat)
	}
	var limits map[string]int64
	if limitCount > 0 {
		limits = make(map[string]int64, limitCount)
		for i := uint64(0); i < limitCount; i++ {
			k, err := r.readString()
			if err != nil {
				return nil, fmt.Errorf("%w: limit key[%d]: %v", ErrInvalidFormat, i, err)
			}
			v, err := r.readSvarint()
			if err != nil {
				return nil, fmt.Errorf("%w: limit val[%d]: %v", ErrInvalidFormat, i, err)
			}
			limits[k] = v
		}
	}

	metaCount, err := r.readUvarint()
	if err != nil || metaCount > 1024 {
		return nil, fmt.Errorf("%w: metadata count", ErrInvalidFormat)
	}
	var metadata map[string]string
	if metaCount > 0 {
		metadata = make(map[string]string, metaCount)
		for i := uint64(0); i < metaCount; i++ {
			k, err := r.readString()
			if err != nil {
				return nil, fmt.Errorf("%w: meta key[%d]: %v", ErrInvalidFormat, i, err)
			}
			v, err := r.readString()
			if err != nil {
				return nil, fmt.Errorf("%w: meta val[%d]: %v", ErrInvalidFormat, i, err)
			}
			metadata[k] = v
		}
	}

	if r.pos != len(r.buf) {
		return nil, fmt.Errorf("%w: trailing bytes (%d)", ErrInvalidFormat, len(r.buf)-r.pos)
	}

	lic := &License{
		Version:    version,
		Algorithm:  AlgSM2,
		LicenseID:  licenseID,
		Product:    product,
		Subject:    subject,
		Edition:    edition,
		Official:   flags&flagOfficial != 0,
		Bound:      flags&flagBound != 0,
		BindingTag: hex.EncodeToString(tag[:]),
		IssuedAt:   issuedAt,
		NotBefore:  notBefore,
		ExpiresAt:  expiresAt,
		Features:   features,
		Limits:     limits,
		Metadata:   metadata,
	}
	if flags&flagPermanent != 0 && lic.ExpiresAt != Unlimited {
		return nil, fmt.Errorf("%w: inconsistent permanent flag", ErrInvalidFormat)
	}
	return lic, nil
}

type rawContainer struct {
	version    uint8
	flags      byte
	bindingTag [6]byte
	header     []byte
	payload    []byte
	signature  []byte
}

func unpackContainer(code string) (*rawContainer, error) {
	cleaned := CleanCode(code)
	if len(cleaned) == 0 {
		return nil, ErrNoLicense
	}
	if len(cleaned) > maxCodeLen {
		return nil, fmt.Errorf("%w: code exceeds max length", ErrInvalidFormat)
	}

	raw, err := Base58Decode(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFormat, err)
	}
	if len(raw) < minRawLen {
		return nil, fmt.Errorf("%w: container too short (%d bytes)", ErrInvalidFormat, len(raw))
	}
	if raw[0] != containerMagic0 || raw[1] != containerMagic1 {
		return nil, fmt.Errorf("%w: bad magic header", ErrInvalidFormat)
	}
	ver := raw[2]
	if ver != containerVersion1 {
		return nil, fmt.Errorf("%w: unsupported container version %d", ErrInvalidFormat, ver)
	}

	var tag [6]byte
	copy(tag[:], raw[4:10])
	payloadEnd := len(raw) - sigLen

	return &rawContainer{
		version:    ver,
		flags:      raw[3],
		bindingTag: tag,
		header:     raw[:headerLen],
		payload:    raw[headerLen:payloadEnd],
		signature:  raw[payloadEnd:],
	}, nil
}

// InspectCode 仅解析授权码中的载荷字段，不校验签名与时间（用于排查与 CLI parse）。
func InspectCode(code string) (*License, error) {
	c, err := unpackContainer(code)
	if err != nil {
		return nil, err
	}
	return decodePayload(c.version, c.flags, c.bindingTag, c.payload)
}

// VerifyCode 使用国密 SM2 公钥完整校验授权码（SM2 签名、SM3 抽头设备绑定、产品匹配），不检查当前时间。
// 若需同时校验时间与有效期，请使用 VerifyCodeAt 或 Guard。
func VerifyCode(pubKey *PublicKey, targetID, expectedProduct, code string) (*License, error) {
	if !pubKey.valid() {
		return nil, ErrInvalidKey
	}
	c, err := unpackContainer(code)
	if err != nil {
		return nil, err
	}

	bound := c.flags&flagBound != 0
	var verifyTarget string
	if bound {
		verifyTarget = NormalizeTargetID(targetID)
		if verifyTarget == "" {
			return nil, fmt.Errorf("%w: license requires target/machine id", ErrTargetMismatch)
		}
		if computeBindingTag(verifyTarget) != c.bindingTag {
			return nil, ErrTargetMismatch
		}
	}

	msg := buildSignMessage(verifyTarget, c.header, c.payload)
	if !gm.SM2Verify(pubKey.sm2, gm.DefaultSM2UID, msg, c.signature) {
		return nil, ErrInvalidSignature
	}

	lic, err := decodePayload(c.version, c.flags, c.bindingTag, c.payload)
	if err != nil {
		return nil, err
	}

	if expectedProduct != "" && lic.Product != "" && lic.Product != expectedProduct {
		return nil, fmt.Errorf("%w: expected %q got %q", ErrProductMismatch, expectedProduct, lic.Product)
	}
	return lic, nil
}

// VerifyCodeAt 执行完整的国密 SM2 验签与指定时刻的有效期校验。
func VerifyCodeAt(pubKey *PublicKey, targetID, expectedProduct, code string, now time.Time) (*License, error) {
	lic, err := VerifyCode(pubKey, targetID, expectedProduct, code)
	if err != nil {
		return nil, err
	}
	if err := CheckTimeValidity(lic, now); err != nil {
		return lic, err
	}
	return lic, nil
}

// CheckTimeValidity 检查授权在指定时刻是否生效及是否过期。
func CheckTimeValidity(lic *License, now time.Time) error {
	if lic == nil {
		return ErrNoLicense
	}
	nowUnix := now.Unix()
	if lic.NotBefore > 0 && nowUnix < lic.NotBefore {
		return ErrNotYetValid
	}
	if !lic.IsPermanent() && lic.ExpiresAt > 0 && nowUnix >= lic.ExpiresAt {
		return ErrLicenseExpired
	}
	if !lic.IsPermanent() && lic.ExpiresAt == 0 {
		return errors.New("pinelicense: invalid zero expires_at")
	}
	return nil
}
