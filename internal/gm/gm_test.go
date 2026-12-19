package gm

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

func TestSM3StandardVectors(t *testing.T) {
	// 国标 GM/T 0004-2012 附录 A 示例 1: "abc"
	got1 := SumSM3([]byte("abc"))
	want1 := "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
	if hex.EncodeToString(got1[:]) != want1 {
		t.Fatalf("SM3('abc') mismatch:\nwant %s\ngot  %s", want1, hex.EncodeToString(got1[:]))
	}

	// 国标 GM/T 0004-2012 附录 A 示例 2: "abcd" * 16 (64 字节)
	got2 := SumSM3([]byte(strings.Repeat("abcd", 16)))
	want2 := "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
	if hex.EncodeToString(got2[:]) != want2 {
		t.Fatalf("SM3('abcd'*16) mismatch:\nwant %s\ngot  %s", want2, hex.EncodeToString(got2[:]))
	}

	// 验证分块流式 Write + Sum 一致性
	h := NewSM3()
	_, _ = h.Write([]byte("a"))
	_, _ = h.Write([]byte("bc"))
	if hex.EncodeToString(h.Sum(nil)) != want1 {
		t.Fatalf("streaming SM3 mismatch")
	}
}

func TestSM2CurveOrderAndProperties(t *testing.T) {
	// 1. G 必须在曲线上
	if !isOnCurve(sm2Gx, sm2Gy) {
		t.Fatal("base point G is not on sm2p256v1")
	}

	// 2. n * G 必须等于无穷远点 O
	infX, infY := scalarBaseMult(sm2N)
	if infX != nil || infY != nil {
		t.Fatalf("n * G != infinity: got (%v, %v)", infX, infY)
	}

	// 3. (n - 1) * G 必须等于 -G = (Gx, p - Gy)
	nMinus1 := new(big.Int).Sub(sm2N, bigOne)
	nx, ny := scalarBaseMult(nMinus1)
	wantNy := new(big.Int).Sub(sm2P, sm2Gy)
	if nx.Cmp(sm2Gx) != 0 || ny.Cmp(wantNy) != 0 {
		t.Fatalf("(n-1)*G mismatch: got (%x, %x)", nx, ny)
	}
}

func TestSM2KeyCompressSignAndVerify(t *testing.T) {
	priv, err := GenerateSM2Key(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateSM2Key: %v", err)
	}

	// 压缩公钥往返
	comp := priv.PublicKey.CompressedBytes()
	pubParsed, err := ParseSM2PublicKey(comp)
	if err != nil {
		t.Fatalf("ParseSM2PublicKey(compressed): %v", err)
	}
	if !pubParsed.Equal(&priv.PublicKey) {
		t.Fatal("compressed public key roundtrip mismatch")
	}

	// 非压缩公钥往返
	uncomp := priv.PublicKey.UncompressedBytes()
	pubParsed2, err := ParseSM2PublicKey(uncomp)
	if err != nil || !pubParsed2.Equal(&priv.PublicKey) {
		t.Fatalf("ParseSM2PublicKey(uncompressed): %v", err)
	}

	// 签名与验签
	msg := []byte("pinelicense:gm:v2:test-payload-全国密")
	sig, err := SM2Sign(rand.Reader, priv, DefaultSM2UID, msg)
	if err != nil {
		t.Fatalf("SM2Sign: %v", err)
	}
	if len(sig) != SM2SignatureSize {
		t.Fatalf("unexpected sig len: %d", len(sig))
	}
	if !SM2Verify(pubParsed, DefaultSM2UID, msg, sig) {
		t.Fatal("SM2Verify failed for valid signature")
	}

	// 篡改消息应失败
	badMsg := append([]byte(nil), msg...)
	badMsg[0] ^= 0x01
	if SM2Verify(pubParsed, DefaultSM2UID, badMsg, sig) {
		t.Fatal("SM2Verify passed for tampered message")
	}

	// 篡改签名应失败
	badSig := append([]byte(nil), sig...)
	badSig[63] ^= 0x01
	if SM2Verify(pubParsed, DefaultSM2UID, msg, badSig) {
		t.Fatal("SM2Verify passed for tampered signature")
	}

	// 换公钥应失败
	otherPriv, _ := GenerateSM2Key(rand.Reader)
	if SM2Verify(&otherPriv.PublicKey, DefaultSM2UID, msg, sig) {
		t.Fatal("SM2Verify passed for wrong public key")
	}
}

func TestSM2OfficialSignatureVector(t *testing.T) {
	// GB/T 32918.2-2016 / GM/T 0003.2-2012 示例：私钥 d、公钥 P 与固定随机数 k 对应的 (r, s)
	dBytes, _ := hex.DecodeString("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8")
	priv, err := NewSM2PrivateKeyFromBytes(dBytes)
	if err != nil {
		t.Fatalf("NewSM2PrivateKeyFromBytes: %v", err)
	}
	wantX := mustHexBig("09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020")
	wantY := mustHexBig("CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13")
	if priv.PublicKey.X.Cmp(wantX) != 0 || priv.PublicKey.Y.Cmp(wantY) != 0 {
		t.Fatalf("public key mismatch: got (%x, %x)", priv.PublicKey.X, priv.PublicKey.Y)
	}
	k := mustHexBig("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21")
	e := sm2HashMessage(&priv.PublicKey, DefaultSM2UID, []byte("message digest"))
	dPlus1Inv := new(big.Int).Add(priv.D, bigOne)
	dPlus1Inv.ModInverse(dPlus1Inv, sm2N)
	sig, ok := sm2SignWithK(priv, dPlus1Inv, e, k)
	if !ok {
		t.Fatal("sm2SignWithK failed")
	}
	const wantR = "f5a03b0648d2c4630eeac513e1bb81a15944da3827d5b74143ac7eaceee720b3"
	const wantS = "b1b6aa29df212fd8763182bc0d421ca1bb9038fd1f7f42d4840b69c485bbc1aa"
	if hex.EncodeToString(sig[:32]) != wantR || hex.EncodeToString(sig[32:]) != wantS {
		t.Fatalf("signature mismatch:\nwant r=%s s=%s\ngot  %x", wantR, wantS, sig)
	}
	if !SM2Verify(&priv.PublicKey, DefaultSM2UID, []byte("message digest"), sig) {
		t.Fatal("official vector signature failed SM2Verify")
	}
}

func TestSM2KnownVectorOnRecommendedCurve(t *testing.T) {
	// 使用 sm2p256v1 确定性向量检验 ZA、e、r、s 计算（可与 OpenSSL / gmsm 交叉对照）
	dHex := "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8"
	dBytes, _ := hex.DecodeString(dHex)
	priv, err := NewSM2PrivateKeyFromBytes(dBytes)
	if err != nil {
		t.Fatalf("NewSM2PrivateKeyFromBytes: %v", err)
	}

	// 校验固定 k 签名可被 SM2Verify 通过，且私钥字节往返一致
	if !bytes.Equal(priv.Bytes(), dBytes) {
		t.Fatal("private key bytes roundtrip mismatch")
	}
	k := mustHexBig("59276e27d506861a16680f3ad9c02dccef3cc1fa3cdbe4ce6d54b80deac1bc21")
	e := sm2HashMessage(&priv.PublicKey, DefaultSM2UID, []byte("message digest"))
	dPlus1Inv := new(big.Int).Add(priv.D, bigOne)
	dPlus1Inv.ModInverse(dPlus1Inv, sm2N)
	sig, ok := sm2SignWithK(priv, dPlus1Inv, e, k)
	if !ok {
		t.Fatal("sm2SignWithK failed")
	}
	if !SM2Verify(&priv.PublicKey, DefaultSM2UID, []byte("message digest"), sig) {
		t.Fatal("deterministic vector failed SM2Verify")
	}
}
