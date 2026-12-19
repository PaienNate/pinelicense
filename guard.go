package pinelicense

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GuardConfig 配置授权守护器（Guard）的验证参数、巡检周期、熔断策略与生命周期回调。
type GuardConfig struct {
	// PublicKey 为 Base58 格式的国密 SM2 公钥（如 "PNPUB_..."），推荐硬编码到客户端二进制中。
	PublicKey string
	// PublicKeyRaw 可直接传入已解析的 *PublicKey（与 PublicKey 二选一）。
	PublicKeyRaw *PublicKey

	// Product 可选的产品标识；若设置且授权码中包含 Product，则必须一致。
	Product string
	// TargetID 绑定的自定义实例 ID（如 clusterId）；留空时自动采集本机跨平台指纹。
	TargetID string

	// ActiveCode 显式传入的授权码（如环境变量/启动参数，优先级最高）。
	ActiveCode string
	// LicenseFile 授权码文件路径（如 "./code.txt"）；当文件存在且非空时优先于 BuiltinCode。
	LicenseFile string
	// BuiltinCode 编译期预置的兜底离线授权码（支持常量写死或 go build -ldflags "-X ..." 注入）。
	// 当未传入 ActiveCode 且磁盘上不存在有效 LicenseFile 时自动生效，用户无感知；到期后若仍未提供 code.txt 或热激活则触发熔断策略。
	BuiltinCode string
	// WatchFile 为 true 时，后台巡检会自动检测 LicenseFile 内容变化并热加载新授权码。
	WatchFile bool
	// PersistOnActivate 为 true 且配置了 LicenseFile 时，调用 Activate 热激活成功后自动落盘保存。
	PersistOnActivate bool

	// CheckInterval 后台自动巡检间隔，默认 1 分钟。
	CheckInterval time.Duration
	// WarnBefore 到期前多久进入 StateExpiringSoon 临期预警状态，默认 7 天。
	WarnBefore time.Duration

	// Policy 授权过期或无效时的内置熔断策略，默认 PolicyBlockAll。
	// 可选：PolicyCallbackOnly / PolicyReadOnly / PolicyBlockAll / PolicyGracefulExit。
	Policy ExpirePolicy

	// ExitDelay 配合 PolicyGracefulExit 使用：进入过期状态后延迟多久执行退出（期间若热更新续期成功则自动取消退出），默认 0（立即执行 OnShutdown 后退出）。
	ExitDelay time.Duration
	// ShutdownTimeout 配合 PolicyGracefulExit 使用：执行 OnShutdown 回调的超时上限，默认 15 秒。
	ShutdownTimeout time.Duration
	// ExitCode 配合 PolicyGracefulExit 使用：进程退出码，默认 1。
	ExitCode int
	// ExitFunc 配合 PolicyGracefulExit 使用：退出执行函数，默认 os.Exit（测试中可替换）。
	ExitFunc func(code int)

	// RepeatExpiredCallback 为 true 时，每次巡检处于过期/无效状态都会重复触发 OnExpired；默认 false（每次状态进入仅触发一次）。
	RepeatExpiredCallback bool

	// NowFunc 自定义时钟源，默认 time.Now（测试中可注入模拟时间推进）。
	NowFunc func() time.Time

	// 生命周期回调（均在无锁状态下调用，可安全访问 Guard 方法）。
	OnStateChange  func(prev, curr Status)
	OnExpiringSoon func(status Status)
	OnExpired      func(status Status)
	OnActivated    func(status Status)
	OnShutdown     func(ctx context.Context, status Status) error
}

// Guard 负责持续维护授权状态、后台定时检测、执行到期熔断策略并支持运行时热更新激活。
type Guard struct {
	cfg      GuardConfig
	pubKey   *PublicKey
	targetID string

	mu            sync.RWMutex
	activeCode    string
	codeSource    string
	lastFileRaw   string
	status        Status
	started       bool
	stopCancel    context.CancelFunc
	wg            sync.WaitGroup
	exitPending   bool
	exitCancel    context.CancelFunc
	expiredCalled bool
}

// NewGuard 创建并初始化授权守护器，并立即完成首次授权评估。
// 注意：即使当前授权缺失或已过期，NewGuard 也会正常返回实例（状态为 StateInvalid/StateExpired），
// 以便业务层决定启动时直接退出，或启动服务后进入只读/待激活模式。
func NewGuard(cfg GuardConfig) (*Guard, error) {
	pubKey := cfg.PublicKeyRaw
	if pubKey == nil {
		if cfg.PublicKey == "" {
			return nil, fmt.Errorf("%w: PublicKey is required", ErrInvalidKey)
		}
		var err error
		pubKey, err = ParsePublicKey(cfg.PublicKey)
		if err != nil {
			return nil, err
		}
	} else if !pubKey.valid() {
		return nil, ErrInvalidKey
	}

	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = time.Minute
	}
	if cfg.WarnBefore < 0 {
		cfg.WarnBefore = 0
	} else if cfg.WarnBefore == 0 {
		cfg.WarnBefore = 7 * 24 * time.Hour
	}
	if cfg.Policy == "" {
		cfg.Policy = PolicyBlockAll
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 15 * time.Second
	}
	if cfg.ExitCode == 0 {
		cfg.ExitCode = 1
	}
	if cfg.ExitFunc == nil {
		cfg.ExitFunc = os.Exit
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}

	targetID := NormalizeTargetID(cfg.TargetID)
	if targetID == "" {
		var err error
		targetID, err = MachineIDWithAlgorithm(pubKey.Algorithm())
		if err != nil {
			return nil, err
		}
	}

	code := CleanCode(cfg.ActiveCode)
	source := "none"
	var fileRaw string
	if code != "" {
		source = "active_code"
	} else {
		if cfg.LicenseFile != "" {
			if b, err := os.ReadFile(cfg.LicenseFile); err == nil {
				fileRaw = CleanCode(string(b))
				if fileRaw != "" {
					code = fileRaw
					source = "file"
				}
			}
		}
		if code == "" {
			if builtin := CleanCode(cfg.BuiltinCode); builtin != "" {
				code = builtin
				source = "builtin"
			}
		}
	}

	g := &Guard{
		cfg:         cfg,
		pubKey:      pubKey,
		targetID:    targetID,
		activeCode:  code,
		codeSource:  source,
		lastFileRaw: fileRaw,
	}

	g.status = g.evaluate(code, source, cfg.NowFunc())
	return g, nil
}

// TargetID 返回当前 Guard 使用的设备指纹或自定义实例 ID。
func (g *Guard) TargetID() string {
	return g.targetID
}

// Status 返回当前实时授权状态快照。
func (g *Guard) Status() Status {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return cloneStatus(g.status)
}

// IsValid 返回当前是否处于有效授权状态（StateValid 或 StateExpiringSoon）。
func (g *Guard) IsValid() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.status.Valid
}

// IsReadOnly 返回当前是否因过期策略降级为只读模式。
func (g *Guard) IsReadOnly() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.status.ReadOnly
}

// Allow 检查一般业务操作是否被允许。
// 在 PolicyReadOnly 下允许读操作通过（写操作请调用 AllowWrite）；在 PolicyCallbackOnly 下始终放行。
func (g *Guard) Allow() error {
	g.mu.RLock()
	st := g.status
	policy := g.cfg.Policy
	g.mu.RUnlock()

	if st.Valid {
		return nil
	}
	switch policy {
	case PolicyCallbackOnly, PolicyReadOnly:
		return nil
	default:
		if st.err != nil {
			return st.err
		}
		return ErrLicenseExpired
	}
}

// AllowWrite 检查写操作是否被允许。
// 授权有效时返回 nil；在 PolicyReadOnly 过期降级时返回 ErrReadOnlyMode；在 PolicyBlockAll/PolicyGracefulExit 返回过期/无效错误。
func (g *Guard) AllowWrite() error {
	g.mu.RLock()
	st := g.status
	policy := g.cfg.Policy
	g.mu.RUnlock()

	if st.Valid {
		return nil
	}
	switch policy {
	case PolicyCallbackOnly:
		return nil
	case PolicyReadOnly:
		return ErrReadOnlyMode
	default:
		if st.err != nil {
			return st.err
		}
		return ErrLicenseExpired
	}
}

// RequireFeature 检查授权有效且已授予指定功能模块。
func (g *Guard) RequireFeature(name string) error {
	g.mu.RLock()
	st := g.status
	g.mu.RUnlock()

	if !st.Valid {
		if st.err != nil {
			return st.err
		}
		return ErrLicenseExpired
	}
	if !st.License.HasFeature(name) {
		return fmt.Errorf("%w: %s", ErrFeatureNotFound, name)
	}
	return nil
}

// CheckLimit 检查授权有效且当前用量未超过授权额度。
func (g *Guard) CheckLimit(resource string, current int64) error {
	g.mu.RLock()
	st := g.status
	g.mu.RUnlock()

	if !st.Valid {
		if st.err != nil {
			return st.err
		}
		return ErrLicenseExpired
	}
	return st.License.CheckLimit(resource, current)
}

// Meta 获取当前有效授权中指定 Metadata 键的值；若授权无效或键不存在返回 ("", false)。
func (g *Guard) Meta(key string) (string, bool) {
	g.mu.RLock()
	st := g.status
	g.mu.RUnlock()

	if !st.Valid || st.License == nil {
		return "", false
	}
	return st.License.Meta(key)
}

// Metadata 返回当前有效授权的 Metadata 深拷贝副本；若授权无效返回 nil。
func (g *Guard) Metadata() map[string]string {
	g.mu.RLock()
	st := g.status
	g.mu.RUnlock()

	if !st.Valid || st.License == nil {
		return nil
	}
	return cloneMetadata(st.License.Metadata)
}

// Start 启动后台定时巡检 goroutine；多次调用是幂等的。
// 若启动时已处于临期或过期状态，会立即触发相应回调与熔断策略。
func (g *Guard) Start(ctx context.Context) {
	g.mu.Lock()
	if g.started {
		g.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	g.stopCancel = cancel
	g.started = true
	initial := cloneStatus(g.status)
	shouldTriggerInitialExpired := !initial.Valid
	if shouldTriggerInitialExpired {
		g.expiredCalled = true
	}
	g.mu.Unlock()

	if initial.State == StateExpiringSoon && g.cfg.OnExpiringSoon != nil {
		g.cfg.OnExpiringSoon(initial)
	}
	if shouldTriggerInitialExpired {
		if g.cfg.OnExpired != nil {
			g.cfg.OnExpired(initial)
		}
		if g.cfg.Policy == PolicyGracefulExit {
			g.scheduleGracefulExit(initial)
		}
	}

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		ticker := time.NewTicker(g.cfg.CheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				g.CheckNow()
			}
		}
	}()
}

// Stop 停止后台巡检与挂起的退出任务，并等待后台 goroutine 退出。
func (g *Guard) Stop() {
	g.mu.Lock()
	cancel := g.stopCancel
	exitCancel := g.exitCancel
	g.started = false
	g.stopCancel = nil
	g.exitCancel = nil
	g.exitPending = false
	g.mu.Unlock()

	if exitCancel != nil {
		exitCancel()
	}
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
}

// CheckNow 立即执行一次授权巡检（若启用了 WatchFile 会同步检查文件更新），并按需触发状态回调和到期熔断策略。
func (g *Guard) CheckNow() Status {
	g.maybeReloadFile()

	now := g.cfg.NowFunc()

	g.mu.Lock()
	prev := cloneStatus(g.status)
	curr := g.evaluate(g.activeCode, g.codeSource, now)
	g.status = curr

	stateChanged := prev.State != curr.State
	triggerExpiring := curr.State == StateExpiringSoon && (stateChanged || prev.RemainingDays != curr.RemainingDays)

	var triggerExpired bool
	if !curr.Valid {
		if !g.expiredCalled || g.cfg.RepeatExpiredCallback || stateChanged {
			triggerExpired = true
			g.expiredCalled = true
		}
	} else {
		g.expiredCalled = false
		if g.exitCancel != nil {
			g.exitCancel()
			g.exitCancel = nil
			g.exitPending = false
		}
	}
	shouldScheduleExit := !curr.Valid && g.cfg.Policy == PolicyGracefulExit && !g.exitPending
	currCopy := cloneStatus(curr)
	g.mu.Unlock()

	if stateChanged && g.cfg.OnStateChange != nil {
		g.cfg.OnStateChange(prev, currCopy)
	}
	if triggerExpiring && g.cfg.OnExpiringSoon != nil {
		g.cfg.OnExpiringSoon(currCopy)
	}
	if triggerExpired && g.cfg.OnExpired != nil {
		g.cfg.OnExpired(currCopy)
	}
	if shouldScheduleExit {
		g.scheduleGracefulExit(currCopy)
	}

	return currCopy
}

// Activate 在运行时热加载并验证新的离线授权码（无需重启服务）。
// 仅当新授权码通过完整验签且在有效期内时才会替换当前授权；若正处于倒计时退出中，会自动取消退出并恢复正常服务。
func (g *Guard) Activate(newCode string) (Status, error) {
	cleaned := CleanCode(newCode)
	if cleaned == "" {
		return g.Status(), ErrNoLicense
	}

	now := g.cfg.NowFunc()
	evaluated := g.evaluate(cleaned, "runtime", now)
	if !evaluated.Valid {
		if evaluated.err != nil {
			return evaluated, evaluated.err
		}
		return evaluated, ErrInvalidFormat
	}

	if g.cfg.PersistOnActivate && g.cfg.LicenseFile != "" {
		if err := atomicWriteFile(g.cfg.LicenseFile, []byte(cleaned+"\n")); err != nil {
			return evaluated, fmt.Errorf("pinelicense: persist license file failed: %w", err)
		}
	}

	g.mu.Lock()
	prev := cloneStatus(g.status)
	g.activeCode = cleaned
	g.codeSource = "runtime"
	if g.cfg.PersistOnActivate && g.cfg.LicenseFile != "" {
		g.lastFileRaw = cleaned
	}
	g.status = evaluated
	g.expiredCalled = false
	if g.exitCancel != nil {
		g.exitCancel()
		g.exitCancel = nil
		g.exitPending = false
	}
	currCopy := cloneStatus(evaluated)
	stateChanged := prev.State != currCopy.State
	g.mu.Unlock()

	if stateChanged && g.cfg.OnStateChange != nil {
		g.cfg.OnStateChange(prev, currCopy)
	}
	if g.cfg.OnActivated != nil {
		g.cfg.OnActivated(currCopy)
	}
	if currCopy.State == StateExpiringSoon && g.cfg.OnExpiringSoon != nil {
		g.cfg.OnExpiringSoon(currCopy)
	}
	return currCopy, nil
}

func (g *Guard) maybeReloadFile() {
	if !g.cfg.WatchFile || g.cfg.LicenseFile == "" {
		return
	}
	b, err := os.ReadFile(g.cfg.LicenseFile)
	if err != nil {
		return
	}
	cleaned := CleanCode(string(b))

	g.mu.Lock()
	changed := cleaned != g.lastFileRaw
	if changed {
		g.lastFileRaw = cleaned
		if cleaned != "" {
			g.activeCode = cleaned
			g.codeSource = "file"
		}
	}
	g.mu.Unlock()
}

func (g *Guard) scheduleGracefulExit(st Status) {
	g.mu.Lock()
	if g.exitPending {
		g.mu.Unlock()
		return
	}
	exitCtx, cancel := context.WithCancel(context.Background())
	g.exitPending = true
	g.exitCancel = cancel
	delay := g.cfg.ExitDelay
	timeout := g.cfg.ShutdownTimeout
	exitCode := g.cfg.ExitCode
	exitFn := g.cfg.ExitFunc
	onShutdown := g.cfg.OnShutdown
	g.mu.Unlock()

	go func() {
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-exitCtx.Done():
				return
			case <-timer.C:
			}
		}

		// 执行前再次确认是否已在延迟期间热更新续期
		if g.IsValid() || exitCtx.Err() != nil {
			return
		}

		if onShutdown != nil {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), timeout)
			_ = onShutdown(shutCtx, st)
			shutCancel()
		}

		if g.IsValid() || exitCtx.Err() != nil {
			return
		}
		exitFn(exitCode)
	}()
}

func (g *Guard) evaluate(code, source string, now time.Time) Status {
	st := Status{
		Policy:    g.cfg.Policy,
		Source:    source,
		TargetID:  g.targetID,
		CheckedAt: now,
	}

	if CleanCode(code) == "" {
		st.State = StateInvalid
		st.err = ErrNoLicense
		st.Error = ErrNoLicense.Error()
		st.ReadOnly = g.cfg.Policy == PolicyReadOnly
		return st
	}

	lic, err := VerifyCode(g.pubKey, g.targetID, g.cfg.Product, code)
	if err != nil {
		st.State = StateInvalid
		st.err = err
		st.Error = err.Error()
		st.ReadOnly = g.cfg.Policy == PolicyReadOnly
		return st
	}
	st.License = lic
	st.Permanent = lic.IsPermanent()

	if err := CheckTimeValidity(lic, now); err != nil {
		st.err = err
		st.Error = err.Error()
		if errors.Is(err, ErrNotYetValid) {
			st.State = StateNotYetValid
		} else {
			st.State = StateExpired
		}
		st.ReadOnly = g.cfg.Policy == PolicyReadOnly
		return st
	}

	st.Valid = true
	if lic.IsPermanent() {
		st.State = StateValid
		st.RemainingSeconds = Unlimited
		st.RemainingDays = int(Unlimited)
		return st
	}

	rem := lic.Remaining(now)
	st.RemainingSeconds = int64(rem.Seconds())
	st.RemainingDays = int(math.Ceil(rem.Hours() / 24.0))
	if g.cfg.WarnBefore > 0 && rem <= g.cfg.WarnBefore {
		st.State = StateExpiringSoon
	} else {
		st.State = StateValid
	}
	return st
}

func cloneStatus(s Status) Status {
	out := s
	if s.License != nil {
		cp := *s.License
		cp.Features = append([]string(nil), s.License.Features...)
		cp.Limits = cloneLimits(s.License.Limits)
		cp.Metadata = cloneMetadata(s.License.Metadata)
		out.License = &cp
	}
	return out
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
