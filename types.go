package pinelicense

import (
	"errors"
	"fmt"
	"time"
)

// Unlimited 表示无限制（永久授权或无限额度）。
const Unlimited int64 = -1

// 标准授权错误定义。
var (
	ErrNoLicense        = errors.New("pinelicense: license not configured")
	ErrInvalidFormat    = errors.New("pinelicense: invalid active code format")
	ErrInvalidSignature = errors.New("pinelicense: signature verification failed")
	ErrTargetMismatch   = errors.New("pinelicense: target/machine id mismatch")
	ErrProductMismatch  = errors.New("pinelicense: product mismatch")
	ErrLicenseExpired   = errors.New("pinelicense: license has expired")
	ErrNotYetValid      = errors.New("pinelicense: license is not yet valid")
	ErrReadOnlyMode     = errors.New("pinelicense: system is in read-only mode due to license expiration")
	ErrFeatureNotFound  = errors.New("pinelicense: feature is not licensed")
	ErrLimitExceeded    = errors.New("pinelicense: licensed quota limit exceeded")
	ErrInvalidKey       = errors.New("pinelicense: invalid key")
	ErrInvalidAlgorithm = errors.New("pinelicense: invalid algorithm")
)

// State 表示当前授权生命周期状态。
type State string

const (
	StateValid        State = "valid"
	StateExpiringSoon State = "expiring_soon"
	StateExpired      State = "expired"
	StateNotYetValid  State = "not_yet_valid"
	StateInvalid      State = "invalid"
)

// ExpirePolicy 定义授权过期或无效时的内置熔断策略。
type ExpirePolicy string

const (
	// PolicyCallbackOnly 仅触发回调函数，不自动拦截或退出，由业务代码自行处理。
	PolicyCallbackOnly ExpirePolicy = "callback_only"
	// PolicyReadOnly 只读降级：放行读请求，拦截写操作（AllowWrite 返回 ErrReadOnlyMode，HTTP 中间件拦截非 GET/HEAD/OPTIONS）。
	PolicyReadOnly ExpirePolicy = "read_only"
	// PolicyBlockAll 全面阻断：Allow/AllowWrite 均返回错误，HTTP 中间件拦截所有非白名单请求。
	PolicyBlockAll ExpirePolicy = "block_all"
	// PolicyGracefulExit 优雅退出：触发 OnExpired -> 执行 OnShutdown -> 等待 ExitDelay 后退出进程（期间若热续期成功则自动取消退出）。
	PolicyGracefulExit ExpirePolicy = "graceful_exit"
)

// License 表示解析后的授权凭证内容。
type License struct {
	Version    uint8             `json:"version"`
	Algorithm  Algorithm         `json:"algorithm"`
	LicenseID  string            `json:"license_id"`
	Product    string            `json:"product,omitempty"`
	Subject    string            `json:"subject,omitempty"`
	Edition    string            `json:"edition,omitempty"`
	Official   bool              `json:"official"`
	Bound      bool              `json:"bound"`       // true 表示绑定了机器码或自定义 TargetID
	BindingTag string            `json:"binding_tag"` // 绑定抽头（12 位十六进制），用于快速定位绑定关系
	IssuedAt   int64             `json:"issued_at"`   // Unix 秒
	NotBefore  int64             `json:"not_before"`  // Unix 秒，0 表示签发即生效
	ExpiresAt  int64             `json:"expires_at"`  // Unix 秒，-1 表示永久授权 (Unlimited)
	Features   []string          `json:"features,omitempty"`
	Limits     map[string]int64  `json:"limits,omitempty"`
	Metadata   map[string]string `json:"metadata,omitempty"`
}

// IsPermanent 返回是否为永久授权。
func (l *License) IsPermanent() bool {
	return l != nil && l.ExpiresAt == Unlimited
}

// ExpiresTime 返回到期时间；永久授权返回零值。
func (l *License) ExpiresTime() time.Time {
	if l == nil || l.ExpiresAt <= 0 {
		return time.Time{}
	}
	return time.Unix(l.ExpiresAt, 0)
}

// IssuedTime 返回签发时间。
func (l *License) IssuedTime() time.Time {
	if l == nil || l.IssuedAt <= 0 {
		return time.Time{}
	}
	return time.Unix(l.IssuedAt, 0)
}

// Remaining 返回距离到期的剩余时长；永久授权返回 -1，已过期返回 0。
func (l *License) Remaining(now time.Time) time.Duration {
	if l == nil {
		return 0
	}
	if l.IsPermanent() {
		return -1
	}
	d := time.Unix(l.ExpiresAt, 0).Sub(now)
	if d < 0 {
		return 0
	}
	return d
}

// HasFeature 判断是否包含指定功能模块（支持 "*" 全功能通配）。
func (l *License) HasFeature(name string) bool {
	if l == nil {
		return false
	}
	for _, f := range l.Features {
		if f == "*" || f == name {
			return true
		}
	}
	return false
}

// CheckLimit 检查指定资源配额是否满足要求（未配置默认不允许，-1 表示无限制）。
func (l *License) CheckLimit(resource string, current int64) error {
	if l == nil {
		return ErrNoLicense
	}
	limit, ok := l.Limits[resource]
	if !ok {
		return fmt.Errorf("%w: %s (not granted)", ErrLimitExceeded, resource)
	}
	if limit == Unlimited {
		return nil
	}
	if current > limit {
		return fmt.Errorf("%w: %s current=%d limit=%d", ErrLimitExceeded, resource, current, limit)
	}
	return nil
}

// Meta 返回扩展元数据中指定键的值。
func (l *License) Meta(key string) (string, bool) {
	if l == nil || len(l.Metadata) == 0 {
		return "", false
	}
	v, ok := l.Metadata[key]
	return v, ok
}

// Status 表示 Guard 当前评估出的实时授权状态快照，可直接序列化返回给前端展示。
type Status struct {
	State            State        `json:"state"`
	Valid            bool         `json:"valid"`
	ReadOnly         bool         `json:"read_only"`
	Source           string       `json:"source,omitempty"` // "file" / "builtin" / "active_code" / "runtime" / "none"
	Policy           ExpirePolicy `json:"policy"`
	TargetID         string       `json:"target_id"`
	CheckedAt        time.Time    `json:"checked_at"`
	Permanent        bool         `json:"permanent"`
	RemainingSeconds int64        `json:"remaining_seconds"` // -1 表示永久，0 表示已过期或无效
	RemainingDays    int          `json:"remaining_days"`    // -1 表示永久
	License          *License     `json:"license,omitempty"`
	Error            string       `json:"error,omitempty"`
	err              error
}

// Err 返回导致当前状态异常的底层错误。
func (s Status) Err() error {
	return s.err
}
