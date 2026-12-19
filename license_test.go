package pinelicense

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBase58RoundTrip(t *testing.T) {
	cases := [][]byte{
		{0x00},
		{0x00, 0x00, 0x01, 0x02, 0xff},
		[]byte("pine-license-sdk-go-1234567890"),
	}
	for _, raw := range cases {
		enc := Base58Encode(raw)
		dec, err := Base58Decode(enc)
		if err != nil {
			t.Fatalf("Base58Decode failed: %v", err)
		}
		if !bytes.Equal(raw, dec) {
			t.Fatalf("roundtrip mismatch: want %x got %x", raw, dec)
		}
	}
	if _, err := Base58Decode("0OIl"); err == nil {
		t.Fatal("expected error for invalid base58 chars")
	}
}

func TestVarintRoundTrip(t *testing.T) {
	values := []int64{Unlimited, 0, 1, -2, 127, -128, 1 << 30, -(1 << 40), 1797500000}
	var buf []byte
	for _, v := range values {
		buf = appendSvarint(buf, v)
	}
	// -1 经 ZigZag 编码必须为单字节 0x01
	if buf[0] != 0x01 {
		t.Fatalf("expected -1 zigzag encoding to be 0x01, got 0x%02x", buf[0])
	}
	r := &payloadReader{buf: buf}
	for i, want := range values {
		got, err := r.readSvarint()
		if err != nil {
			t.Fatalf("readSvarint[%d] err: %v", i, err)
		}
		if got != want {
			t.Fatalf("varint[%d] mismatch: want %d got %d", i, want, got)
		}
	}
}

func TestIssueAndVerify(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	if kp.Algorithm != AlgSM2 {
		t.Fatalf("unexpected keypair algorithm: %s", kp.Algorithm)
	}

	// 验证密钥 Base58 往返与前缀
	pubParsed, err := ParsePublicKey(kp.PublicKeyB58)
	if err != nil || !pubParsed.Equal(kp.PublicKey) || pubParsed.Algorithm() != AlgSM2 {
		t.Fatalf("ParsePublicKey failed: %v", err)
	}
	privParsed, err := ParsePrivateKey(kp.PrivateKeyB58)
	if err != nil || !bytes.Equal(privParsed.Bytes(), kp.PrivateKey.Bytes()) || privParsed.Algorithm() != AlgSM2 {
		t.Fatalf("ParsePrivateKey failed: %v", err)
	}
	privParsedExplicit, err := ParsePrivateKeyWithAlgorithm(kp.PrivateKeyB58, AlgSM2)
	if err != nil || privParsedExplicit.String() != kp.PrivateKeyB58 {
		t.Fatalf("ParsePrivateKeyWithAlgorithm failed: %v", err)
	}

	code, issued, err := Issue(kp.PrivateKey, IssueRequest{
		TargetID: "1667097348859211370",
		Product:  "my-platform",
		Subject:  "ACME",
		Edition:  "enterprise",
		Official: true,
		IssuedAt: now,
		ValidFor: 30 * 24 * time.Hour,
		Features: []string{"cluster", "ai"},
		Limits:   map[string]int64{"nodes": 10, "users": Unlimited},
		Metadata: map[string]string{"region": "cn"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if issued.Algorithm != AlgSM2 || issued.Version != containerVersion1 {
		t.Fatalf("unexpected license algorithm/version: %+v", issued)
	}

	// 正常验签
	got, err := VerifyCodeAt(kp.PublicKey, "1667097348859211370", "my-platform", code, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyCodeAt failed: %v", err)
	}
	if got.LicenseID != issued.LicenseID || !got.Official || !got.Bound || got.Algorithm != AlgSM2 || got.Version != containerVersion1 {
		t.Fatalf("unexpected license: %+v", got)
	}
	if !got.HasFeature("ai") || got.HasFeature("unknown") {
		t.Fatal("feature check failed")
	}
	if err := got.CheckLimit("nodes", 10); err != nil {
		t.Fatalf("nodes limit 10 should pass: %v", err)
	}
	if err := got.CheckLimit("nodes", 11); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("nodes limit 11 should fail, got: %v", err)
	}
	if err := got.CheckLimit("users", 999999); err != nil {
		t.Fatalf("unlimited users should pass: %v", err)
	}

	// 设备不匹配
	if _, err := VerifyCode(kp.PublicKey, "9999999999999999999", "my-platform", code); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("expected ErrTargetMismatch, got %v", err)
	}

	// 产品不匹配
	if _, err := VerifyCode(kp.PublicKey, "1667097348859211370", "other-app", code); !errors.Is(err, ErrProductMismatch) {
		t.Fatalf("expected ErrProductMismatch, got %v", err)
	}

	// 篡改密文 / 签名
	badCode := code[:len(code)-1] + "1"
	if badCode == code {
		badCode = code[:len(code)-1] + "2"
	}
	if _, err := VerifyCode(kp.PublicKey, "1667097348859211370", "my-platform", badCode); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered code, got %v", err)
	}

	// 过期校验
	if _, err := VerifyCodeAt(kp.PublicKey, "1667097348859211370", "my-platform", code, now.Add(31*24*time.Hour)); !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("expected ErrLicenseExpired, got %v", err)
	}
}

func TestAlgorithmValidation(t *testing.T) {
	if _, err := ParseAlgorithm("sm2"); err != nil {
		t.Fatalf("ParseAlgorithm(sm2): %v", err)
	}
	if _, err := ParseAlgorithm("rsa"); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm for unsupported algorithm, got %v", err)
	}
	if _, err := GenerateKeyPairWithAlgorithm("rsa"); !errors.Is(err, ErrInvalidAlgorithm) {
		t.Fatalf("expected ErrInvalidAlgorithm from GenerateKeyPairWithAlgorithm, got %v", err)
	}
}

func TestMachineID(t *testing.T) {
	id1, err := MachineID()
	if err != nil {
		t.Fatalf("MachineID failed: %v", err)
	}
	id2, err := MachineID()
	if err != nil {
		t.Fatalf("MachineID second call failed: %v", err)
	}
	if id1 == "" || id1 != id2 {
		t.Fatalf("MachineID not stable: %q vs %q", id1, id2)
	}
	snap, err := CollectMachineSnapshot()
	if err != nil || snap.Fingerprint != id1 || snap.Algorithm != AlgSM2 {
		t.Fatalf("CollectMachineSnapshot mismatch: %+v err=%v", snap, err)
	}
}

func TestGuardLifecycleAndReadOnlyDegradation(t *testing.T) {
	kp, _ := GenerateKeyPair()
	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var clockMu sync.Mutex
	currentTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}
	setTime := func(tm time.Time) {
		clockMu.Lock()
		currentTime = tm
		clockMu.Unlock()
	}

	code, _, err := Issue(kp.PrivateKey, IssueRequest{
		TargetID: "cluster-001",
		Product:  "svc",
		Official: true,
		IssuedAt: baseTime,
		ValidFor: 10 * 24 * time.Hour,
		Features: []string{"export"},
		Metadata: map[string]string{"env": "prod"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	var expiringCalled, expiredCalled, activatedCalled int32
	g, err := NewGuard(GuardConfig{
		PublicKey:     kp.PublicKeyB58,
		Product:       "svc",
		TargetID:      "cluster-001",
		ActiveCode:    code,
		CheckInterval: 20 * time.Millisecond,
		WarnBefore:    3 * 24 * time.Hour,
		Policy:        PolicyReadOnly,
		NowFunc:       nowFn,
		OnExpiringSoon: func(st Status) {
			atomic.AddInt32(&expiringCalled, 1)
		},
		OnExpired: func(st Status) {
			atomic.AddInt32(&expiredCalled, 1)
		},
		OnActivated: func(st Status) {
			atomic.AddInt32(&activatedCalled, 1)
		},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	if g.pubKey.Algorithm() != AlgSM2 {
		t.Fatalf("guard pubkey alg mismatch")
	}
	if v, ok := g.Meta("env"); !ok || v != "prod" {
		t.Fatalf("expected Meta env=prod, got %q (%v)", v, ok)
	}

	if g.Status().State != StateValid || g.AllowWrite() != nil {
		t.Fatalf("expected initial StateValid, got %+v", g.Status())
	}

	// 推进到第 8 天（剩余 2 天 <= WarnBefore 3 天）-> StateExpiringSoon
	setTime(baseTime.Add(8 * 24 * time.Hour))
	st := g.CheckNow()
	if st.State != StateExpiringSoon || !st.Valid || atomic.LoadInt32(&expiringCalled) != 1 {
		t.Fatalf("expected StateExpiringSoon, got %+v calls=%d", st, atomic.LoadInt32(&expiringCalled))
	}

	// 推进到第 11 天 -> StateExpired + 只读降级
	setTime(baseTime.Add(11 * 24 * time.Hour))
	st = g.CheckNow()
	if st.State != StateExpired || st.Valid || !st.ReadOnly || atomic.LoadInt32(&expiredCalled) != 1 {
		t.Fatalf("expected StateExpired + ReadOnly, got %+v calls=%d", st, atomic.LoadInt32(&expiredCalled))
	}
	if err := g.Allow(); err != nil {
		t.Fatalf("read should still be allowed in PolicyReadOnly, got %v", err)
	}
	if err := g.AllowWrite(); !errors.Is(err, ErrReadOnlyMode) {
		t.Fatalf("write should return ErrReadOnlyMode, got %v", err)
	}

	// 测试 HTTP 中间件在 PolicyReadOnly 下的拦截与白名单行为
	mux := http.NewServeMux()
	mux.HandleFunc("/api/license/status", g.StatusHandler())
	mux.HandleFunc("/api/license/activate", g.ActivateHandler())
	mux.HandleFunc("/api/items", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := g.HTTPMiddleware(MiddlewareConfig{
		AllowPaths: []string{"/api/license/"},
		AddHeaders: true,
	})(mux)

	// GET 业务接口放行
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/items", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-License-Mode") != "read-only" {
		t.Fatalf("expected GET 200 in read-only mode, got %d headers=%v", rec.Code, rec.Header())
	}

	// POST 业务接口被拦截
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/items", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected POST 403 in read-only mode, got %d", rec.Code)
	}

	// 通过白名单 /api/license/activate 热更新永久授权码 -> 自动恢复
	permCode, _, _ := Issue(kp.PrivateKey, IssueRequest{
		TargetID:  "cluster-001",
		Product:   "svc",
		Official:  true,
		Permanent: true,
		Features:  []string{"*"},
	})
	body, _ := json.Marshal(map[string]string{"active_code": permCode})
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/license/activate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate endpoint failed: %d %s", rec.Code, rec.Body.String())
	}
	if !g.IsValid() || g.IsReadOnly() || atomic.LoadInt32(&activatedCalled) != 1 {
		t.Fatalf("expected recovery after hot activate: %+v", g.Status())
	}

	// 恢复后 POST 业务接口放行
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/items", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected POST 200 after renewal, got %d", rec.Code)
	}
}

func TestGuardGracefulExitPolicy(t *testing.T) {
	kp, _ := GenerateKeyPair()
	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

	var clockMu sync.Mutex
	currentTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}

	code, _, _ := Issue(kp.PrivateKey, IssueRequest{
		TargetID: "node-x",
		Official: true,
		IssuedAt: baseTime,
		ValidFor: time.Minute,
	})

	shutdownDone := make(chan struct{}, 1)
	exitCalled := make(chan int, 1)

	g, err := NewGuard(GuardConfig{
		PublicKey:     kp.PublicKeyB58,
		TargetID:      "node-x",
		ActiveCode:    code,
		CheckInterval: 15 * time.Millisecond,
		Policy:        PolicyGracefulExit,
		ExitDelay:     30 * time.Millisecond,
		ExitCode:      42,
		NowFunc:       nowFn,
		OnShutdown: func(ctx context.Context, st Status) error {
			shutdownDone <- struct{}{}
			return nil
		},
		ExitFunc: func(code int) {
			exitCalled <- code
		},
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.Start(ctx)
	defer g.Stop()

	// 推进时钟使其过期，验证自动后台巡检触发 OnShutdown -> ExitFunc(42)
	clockMu.Lock()
	currentTime = baseTime.Add(2 * time.Minute)
	clockMu.Unlock()

	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnShutdown")
	}

	select {
	case code := <-exitCalled:
		if code != 42 {
			t.Fatalf("expected exit code 42, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ExitFunc")
	}
}

func TestGuardWatchFileHotReload(t *testing.T) {
	kp, _ := GenerateKeyPair()
	tmpDir := t.TempDir()
	licPath := filepath.Join(tmpDir, "code.txt")

	now := time.Now()
	expiredCode, _, _ := Issue(kp.PrivateKey, IssueRequest{
		TargetID:  "watch-id",
		Official:  true,
		IssuedAt:  now.Add(-48 * time.Hour),
		ExpiresAt: now.Add(-24 * time.Hour),
	})
	if err := os.WriteFile(licPath, []byte(expiredCode+"\n"), 0o600); err != nil {
		t.Fatalf("write expired file: %v", err)
	}

	g, err := NewGuard(GuardConfig{
		PublicKey:     kp.PublicKeyB58,
		TargetID:      "watch-id",
		LicenseFile:   licPath,
		WatchFile:     true,
		CheckInterval: 20 * time.Millisecond,
		Policy:        PolicyBlockAll,
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	if g.IsValid() {
		t.Fatal("expected initially expired")
	}

	// 替换磁盘上的 code.txt 为有效永久码
	validCode, _, _ := Issue(kp.PrivateKey, IssueRequest{
		TargetID:  "watch-id",
		Official:  true,
		Permanent: true,
	})
	if err := os.WriteFile(licPath, []byte(validCode+"\n"), 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}

	st := g.CheckNow()
	if !st.Valid || !st.Permanent {
		t.Fatalf("expected file watch hot-reload to recover, got %+v", st)
	}
}

func TestDeriveKeyPairFromPassphrase(t *testing.T) {
	// 1. 校验 PBKDF2-HMAC-SM3 确定性输出与长度
	dk := pbkdf2HMACSM3([]byte("password"), []byte("salt"), 2, 32)
	if len(dk) != 32 {
		t.Fatalf("unexpected PBKDF2-HMAC-SM3 len: %d", len(dk))
	}

	// 2. 同助记词必须 100% 确定性还原同一 SM2 公私钥对（支持中文）
	kp1, err := DeriveKeyPairFromPassphrase("山高水长青松不老星河万里")
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPassphrase #1: %v", err)
	}
	kp2, err := DeriveKeyPairFromPassphrase("山高水长青松不老星河万里")
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPassphrase #2: %v", err)
	}
	if kp1.PrivateKeyB58 != kp2.PrivateKeyB58 || kp1.PublicKeyB58 != kp2.PublicKeyB58 {
		t.Fatalf("deterministic derivation mismatch:\n1=%+v\n2=%+v", kp1, kp2)
	}
	if kp1.Algorithm != AlgSM2 {
		t.Fatalf("unexpected alg: %s", kp1.Algorithm)
	}

	// 3. 不同助记词必须派生不同密钥对
	kpOther, err := DeriveKeyPairFromPassphrase("清风徐来水波不兴")
	if err != nil {
		t.Fatalf("DeriveKeyPairFromPassphrase other: %v", err)
	}
	if kp1.PublicKeyB58 == kpOther.PublicKeyB58 {
		t.Fatal("different passphrase must produce different keypair")
	}

	// 4. 空助记词应报错
	if _, err := DeriveKeyPairFromPassphrase(""); err == nil {
		t.Fatal("expected error for empty passphrase")
	}

	// 5. 派生出的 SM2 密钥可正常签发与验签，且 Meta 快捷访问正常
	code, _, err := Issue(kp1.PrivateKey, IssueRequest{
		TargetID:  "seed-test-node",
		Official:  true,
		Permanent: true,
		Metadata:  map[string]string{"env": "prod", "alg": "sm2"},
	})
	if err != nil {
		t.Fatalf("Issue with derived key: %v", err)
	}
	g, err := NewGuard(GuardConfig{
		PublicKeyRaw: kp2.PublicKey,
		TargetID:     "seed-test-node",
		ActiveCode:   code,
	})
	if err != nil || !g.IsValid() {
		t.Fatalf("Guard with re-derived key failed: %v", err)
	}
	if v, ok := g.Meta("alg"); !ok || v != "sm2" {
		t.Fatalf("expected Meta('alg') == 'sm2', got %q (%v)", v, ok)
	}
}

func TestGuardBuiltinCodeAndFileOverride(t *testing.T) {
	kp, _ := GenerateKeyPair()
	tmpDir := t.TempDir()
	licPath := filepath.Join(tmpDir, "code.txt")

	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	nowTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return nowTime
	}

	// 编译期预置一个 90 天通用的兜底授权码
	builtinCode, _, err := Issue(kp.PrivateKey, IssueRequest{
		Product:  "my-app",
		Official: false,
		Edition:  "trial",
		IssuedAt: baseTime,
		ValidFor: 90 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("issue builtin code: %v", err)
	}

	// 1. 没有 code.txt 时，静默使用 BuiltinCode，用户无感知正常使用
	g, err := NewGuard(GuardConfig{
		PublicKey:   kp.PublicKeyB58,
		Product:     "my-app",
		TargetID:    "customer-node-1",
		LicenseFile: licPath,
		BuiltinCode: builtinCode,
		WatchFile:   true,
		Policy:      PolicyBlockAll,
		NowFunc:     nowFn,
	})
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	if st := g.Status(); !st.Valid || st.Source != "builtin" {
		t.Fatalf("expected valid builtin license, got %+v", st)
	}

	// 2. 91 天后仍未提供 code.txt -> BuiltinCode 自动到期触发熔断
	clockMu.Lock()
	nowTime = baseTime.Add(91 * 24 * time.Hour)
	clockMu.Unlock()
	if st := g.CheckNow(); st.Valid || st.State != StateExpired || st.Source != "builtin" {
		t.Fatalf("expected expired builtin license, got %+v", st)
	}

	// 3. 放入正式 code.txt -> 自动覆盖预置码并恢复服务
	formalCode, _, _ := Issue(kp.PrivateKey, IssueRequest{
		TargetID:  "customer-node-1",
		Product:   "my-app",
		Official:  true,
		Permanent: true,
	})
	if err := os.WriteFile(licPath, []byte(formalCode+"\n"), 0o600); err != nil {
		t.Fatalf("write formal code.txt: %v", err)
	}
	if st := g.CheckNow(); !st.Valid || !st.Permanent || st.Source != "file" {
		t.Fatalf("expected formal code.txt to override builtin, got %+v", st)
	}

	// 4. 重启后同样优先加载 code.txt，不会被过期的 BuiltinCode 盖掉
	g2, err := NewGuard(GuardConfig{
		PublicKey:   kp.PublicKeyB58,
		Product:     "my-app",
		TargetID:    "customer-node-1",
		LicenseFile: licPath,
		BuiltinCode: builtinCode,
		Policy:      PolicyBlockAll,
		NowFunc:     nowFn,
	})
	if err != nil {
		t.Fatalf("NewGuard restart: %v", err)
	}
	if st := g2.Status(); !st.Valid || !st.Permanent || st.Source != "file" {
		t.Fatalf("expected restart to prefer code.txt over builtin, got %+v", st)
	}
}

func TestGuardAutoMachineID(t *testing.T) {
	kp, _ := GenerateKeyPair()
	mid, err := MachineID()
	if err != nil {
		t.Fatalf("machine id: %v", err)
	}
	code, _, err := Issue(kp.PrivateKey, IssueRequest{TargetID: mid, Official: true, Permanent: true})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	// TargetID 留空，Guard 自动采集本机机器指纹
	g, err := NewGuard(GuardConfig{
		PublicKey:  kp.PublicKeyB58,
		ActiveCode: code,
	})
	if err != nil || !g.IsValid() {
		t.Fatalf("guard auto machine id failed: %v", err)
	}
}
