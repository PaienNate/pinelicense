# PineLicense

轻量、企业级可用、用户友好的国密离线授权 SDK 解决方案。

## 核心思路描述

使用基于 `dromara/dongle` 提取的国密算法SM2+SM3作为核心授权计算方案，PBKDF2-HMAC-SM3用于基于助记词派生出唯一公钥。

具体实现方式如下描述：
1. 先将用户的助记词按UTF-8编码，而后进行加盐的PBKDF2-HMAC-SM3迭代10W次慢哈希（此举为防范暴力破解，加上助记词建议使用中文，暴力破解成本基本不可控），得到32字节的seed。
2. 将Seed转换为SM2的私钥标量（也即确定性派生），然后获取对应的压缩版本公私钥，加上魔数PNPUB_/PNPRV_作为公私钥区分标记。
3. 签发授权码时，将授权载荷（LicenseID、Product、Subject、Edition、有效期、绑定信息、Features、Limits、Metadata）按固定顺序做紧凑二进制编码（LEB128/SLEB128 变长整数，Map 按 key 排序保证编码结果确定），并在最前面拼上 10 字节 Header（2 字节 `PN` 标识 + 1 字节版本号 + 1 字节标志位 + 6 字节“设备绑定摘要”）。这个“设备绑定摘要”只是把目标机器码（TargetID）做 SM3 后取前 6 字节，用来让客户端快速判断是不是绑定了本机；它本身只是公开的摘要，不负责防伪。为了不让授权码里直接暴露完整机器码，Header 只放这 6 字节，但完整的 TargetID 会参与 SM2 签名原文，所以只改摘要或换机器都没用；不绑机时 TargetID 为空、这 6 字节为全 0。
4. 签名原文按固定格式组织：固定前缀 `pinelicense:v1:sig:` + 长度前缀的 TargetID + Header + Payload；使用 SM2 私钥做标准 ZA 预处理签名，输出 64 字节 `r || s`；最终将 Header + Payload + Signature 拼接后做 Base58 编码，得到可直接复制或落盘的 ActiveCode（超过 4096 字符会直接报错，避免授权码过长）。
5. 客户端只内置 `PNPUB_` 公钥。拿到授权码后先 Base58 解码并检查 `PN` 魔数、版本与长度；如果授权码绑定了设备，就用本机机器码计算 SM3 前 6 字节并与 Header 里的绑定摘要比对，不一致直接提示“不是这台机器的授权码”，不必做较慢的 SM2 验签；比对一致后再用公钥验证 SM2 签名，验签通过后才解码授权内容并检查 Product、NotBefore、ExpiresAt 等字段。
6. 运行时由 `Guard` 负责定时巡检（默认每分钟一次）、临期预警、到期状态切换与熔断策略（只读降级 / 全阻断 / 优雅退出 / 仅回调），并支持磁盘 `code.txt` 热重载和运行时激活接口免重启续期。
7. Go SDK、`licgen` CLI 与离线 `web/keygen.html` 共用同一套助记词派生、SM2/SM3 和容器编码规则，同一中文助记词在任意一端派生出的公私钥与签发出的授权码字节级互通。


国密算法均通过 GM/T 0003-2012、GM/T 0004-2012 官方测试向量校验。

## 性能

基准环境：i7-1185G7 / Go 1.24 / Windows amd64，`go test -benchmem` 实测（不同轮次约 ±30% 波动）：

| 操作 | 单次耗时 | 累计堆分配 | 分配次数 |
| --- | --- | --- | --- |
| 生成密钥对 | ~0.99 ms | ~3.3 KB | ~134 |
| 签发授权码 | ~0.73–1.62 ms | ~6.0 KB | ~175 |
| 验签授权码 | ~1.27–1.83 ms | ~10.5 KB | ~306 |
| 中文助记词派生（10 万轮） | ~283 ms | ~3.9 KB | 141 |

- `Guard` 仅在启动、后台定时巡检与在线激活时验签，HTTP 中间件读取缓存状态，不做每请求验签；
- 单次验签内存分配约 10 KB，GC 压力很小；助记词派生为一次性操作。

## 快速开始

### 1. 生成密钥与签发授权码

**方式 A：离线 Web 签发台（推荐）**  
直接用浏览器双击打开 `web/keygen.html`（零联网、零后端），即可可视化完成助记词派生/导入导出密钥、签发 `code.txt` 与 SM2 验签。在线版：<https://paiennate.github.io/pinelicense/>（由 `.github/workflows/pages.yml` 自动发布 `web/keygen.html`）。

**方式 B：CLI 命令行（`licgen`）**

```bash
# 1) 生成随机 SM2 密钥对（或使用 --passphrase 中文助记词确定性派生）
go run ./cmd/licgen keygen --out-priv priv.key --out-pub pub.key
go run ./cmd/licgen keygen --passphrase "你的中文助记词" --out-priv priv.key --out-pub pub.key

# 2) 查看当前机器指纹
go run ./cmd/licgen machine-id

# 3) 签发授权码（支持 --days / --expire / --permanent）
go run ./cmd/licgen gen --priv priv.key --target auto --product my-app --days 365 --features "*" --limit users=10 --limit ips=50 --out code.txt

# 4) 解析与验签
go run ./cmd/licgen parse --file code.txt
go run ./cmd/licgen verify --pub pub.key --target auto --product my-app --file code.txt
go run ./cmd/licgen selftest
```

### 2. Go 服务接入

```bash
go get github.com/PaienNate/pinelicense
```

```go
import "github.com/PaienNate/pinelicense"

var (
	// 内置到客户端的 SM2 公钥（PNPUB_...）
	embeddedPublicKey = "PNPUB_替换为你的公钥"
	// 可选：编译期预置 90 天通用兜底授权码（支持 -ldflags "-X main.builtinCode=..." 注入）
	// 磁盘无 code.txt 时静默生效，到期前放入 code.txt 或在线激活即自动覆盖
	builtinCode = ""
)

guard, err := pinelicense.NewGuard(pinelicense.GuardConfig{
	PublicKey:         embeddedPublicKey,
	Product:           "my-app",
	LicenseFile:       "./code.txt",
	BuiltinCode:       builtinCode,
	WatchFile:         true,
	PersistOnActivate: true,
	CheckInterval:     time.Minute,
	WarnBefore:        7 * 24 * time.Hour,
	Policy:            pinelicense.PolicyReadOnly,
	OnExpiringSoon:    func(st pinelicense.Status) { log.Printf("授权剩余 %d 天", st.RemainingDays) },
	OnExpired:         func(st pinelicense.Status) { log.Printf("授权已过期: %s", st.Error) },
})
if err != nil {
	log.Fatal(err)
}
guard.Start(ctx)
defer guard.Stop()

mux := http.NewServeMux()
mux.HandleFunc("/api/license/status", guard.StatusHandler())
mux.HandleFunc("/api/license/activate", guard.ActivateHandler())

handler := guard.HTTPMiddleware(pinelicense.MiddlewareConfig{
	AllowPaths: []string{"/api/license/", "/healthz"},
	AddHeaders: true,
})(mux)
```

#### Guard / License 常用方法

| 方法 | 用途 |
| --- | --- |
| `guard.Status()` | 获取当前授权状态快照（`State` / `Valid` / `ReadOnly` / `RemainingDays` / `Permanent` / `Source` / `License` 等） |
| `guard.IsValid()` / `guard.IsReadOnly()` | 快速判断是否有效 / 是否已降级只读 |
| `guard.TargetID()` | 当前绑定使用的机器码或自定义 `TargetID` |
| `guard.Allow()` / `guard.AllowWrite()` | 一般读操作 / 写操作放行判断，内部按当前 `Policy` 返回对应错误 |
| `guard.RequireFeature("feature")` | 判断授权是否有效且包含指定功能（`*` 为全功能通配） |
| `guard.CheckLimit("users", 当前数量)` | 检查某项配额，`-1` 表示无限制；超限返回 `ErrLimitExceeded` |
| `guard.Meta("key")` / `guard.Metadata()` | 读取授权元数据，后者返回深拷贝 `map[string]string` |
| `guard.Activate(code)` | 运行时热加载新的授权码，立即生效并取消即将执行的优雅退出 |
| `guard.StatusHandler()` | 暴露 `GET /api/license/status` 状态查询接口 |
| `guard.ActivateHandler()` | 暴露 `POST /api/license/activate` 在线激活/续期接口 |
| `guard.HTTPMiddleware(cfg)` | 标准 `net/http` 统一拦截中间件，支持白名单与只读降级 |
| `guard.CheckNow()` / `guard.Start(ctx)` / `guard.Stop()` | 手动触发一次巡检 / 启动后台定时巡检 / 停止巡检 |
| `license.IsPermanent()` / `license.ExpiresTime()` / `license.IssuedTime()` / `license.Remaining(now)` | 判断永久授权、读取签发/到期时间、计算剩余时长 |
| `license.HasFeature(name)` / `license.CheckLimit(resource, current)` / `license.Meta(key)` | 从状态快照中的 `License` 直接读取授权内容 |

#### 常见业务场景

**场景 1：限制用户数 / IP 数等配额**

SDK 不统计业务数量，由业务自己查出当前数量后传入 `CheckLimit`。注意新增一个用户时要传“新增后的数量”：

```go
func createUser(ctx context.Context, db *sql.DB, guard *pinelicense.Guard) error {
	var current int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&current); err != nil {
		return err
	}
	// 当前已有 current 个，本次要新增 1 个，所以检查 current+1
	if err := guard.CheckLimit("users", current+1); err != nil {
		if errors.Is(err, pinelicense.ErrLimitExceeded) {
			return fmt.Errorf("用户数已达到授权上限")
		}
		return err // 可能是授权无效/过期
	}
	// 执行业务插入...
	return nil
}
```

同理可检查 `ips` 等任意业务资源；授权配置为 `ips: -1` 时视为无限，不配置则视为未授权该项。

**场景 2：判断功能模块 / App 权限**

```go
// 业务接口前做功能校验
if err := guard.RequireFeature("export"); err != nil {
	if errors.Is(err, pinelicense.ErrFeatureNotFound) {
		http.Error(w, "当前授权未包含导出功能", http.StatusForbidden)
		return
	}
	http.Error(w, err.Error(), http.StatusForbidden)
	return
}

// 也可以从状态里判断多个功能
st := guard.Status()
if st.Valid && st.License.HasFeature("ai") {
	// 启用 AI 模块
}
// 签发时 Features 配置为 ["*"] 代表全部功能；
// 也可以配 ["export","ai"] 等业务自定义模块名。
```

**场景 3：给前端展示授权状态、到期时间和授权类型**

直接挂载内置接口：

```go
mux.HandleFunc("/api/license/status", guard.StatusHandler())
```

返回 JSON 中包含前端需要的信息：

```json
{
  "state": "expiring_soon",
  "valid": true,
  "read_only": false,
  "source": "file",
  "permanent": false,
  "remaining_seconds": 259200,
  "remaining_days": 3,
  "target_id": "XXXX-XXXX-XXXX-XXXX",
  "license": {
    "license_id": "LIC-20261219-XXXX",
    "subject": "XX科技有限公司",
    "product": "my-app",
    "edition": "enterprise",
    "official": true,
    "issued_at": 1797500000,
    "expires_at": 1797759200,
    "features": ["*"],
    "limits": { "users": 100, "ips": -1 },
    "metadata": { "env": "prod", "region": "cn" }
  }
}
```

后端自己拼装页面数据也可以：

```go
st := guard.Status()
frontend := map[string]any{
	"valid":          st.Valid,
	"state":          st.State,
	"read_only":      st.ReadOnly,
	"remaining_days": st.RemainingDays, // 永久授权为 -1
	"permanent":      st.Permanent,
	"target_id":      st.TargetID,
}
if st.License != nil {
	frontend["edition"] = st.License.Edition
	frontend["official"] = st.License.Official
	frontend["subject"] = st.License.Subject
	frontend["issued_at"] = st.License.IssuedTime()
	frontend["expires_at"] = st.License.ExpiresTime()
}
```

`State` 可选值：`valid`、`expiring_soon`、`expired`、`not_yet_valid`、`invalid`。

**场景 4：区分正式商业版 / 试用版**

`Official` 是独立签名标志，`Edition` 是版本名（如 `enterprise` / `pro` / `trial`）：

```go
st := guard.Status()
if st.License != nil {
	if st.License.Official {
		// 正式商业版
	} else {
		// 试用版：例如页面加水印、限制部分操作、提示购买
	}
	switch st.License.Edition {
	case "enterprise":
		// 企业版逻辑
	case "pro":
		// 专业版逻辑
	default:
		// 其他/试用
	}
}
```

**场景 5：读取元数据 Metadata**

```go
// 单个字段
if env, ok := guard.Meta("env"); ok {
	log.Printf("license env = %s", env)
}

// 全部字段（深拷贝，可安全传给其他 goroutine）
meta := guard.Metadata()
region := meta["region"]

// 从状态快照里读
st := guard.Status()
if st.License != nil {
	contractNo, _ := st.License.Meta("contract_no")
	_ = contractNo
}
```

Metadata 只是带签名的扩展信息，SDK 不会用它做自动校验；且它是明文编码，不要放密码等敏感数据。

**场景 6：按到期策略熔断降级与热续期**

```go
guard, _ := pinelicense.NewGuard(pinelicense.GuardConfig{
	PublicKey:   embeddedPublicKey,
	Product:     "my-app",
	LicenseFile: "./code.txt",
	WatchFile:   true,
	Policy:      pinelicense.PolicyReadOnly,
	OnExpiringSoon: func(st pinelicense.Status) {
		log.Printf("授权即将到期，剩余 %d 天", st.RemainingDays)
	},
	OnExpired: func(st pinelicense.Status) {
		log.Printf("授权已过期，当前策略=%s，原因=%s", st.Policy, st.Error)
	},
	OnStateChange: func(prev, curr pinelicense.Status) {
		log.Printf("授权状态变化: %s -> %s", prev.State, curr.State)
	},
	OnActivated: func(st pinelicense.Status) {
		log.Printf("热更新授权成功，版本=%s，到期=%v", st.License.Edition, st.License.ExpiresTime())
	},
})
```

- `PolicyReadOnly`：过期后读接口仍可用，写接口需要业务调用 `guard.AllowWrite()` 或由 `HTTPMiddleware` 自动拦截（放行 `GET/HEAD/OPTIONS`，其他方法 403 `LICENSE_READ_ONLY`）；
- `PolicyBlockAll`：过期后中间件拦截所有非白名单请求；
- `PolicyGracefulExit`：过期后执行 `OnShutdown` 并调用 `ExitFunc` 退出进程，期间如果放入了新的 `code.txt` 或调用 `/api/license/activate` 成功会自动取消退出；
- `PolicyCallbackOnly`：只触发回调，不自动拦截，业务自己根据 `guard.Status()` 处理。

**场景 7：运行时热激活 / 续期与授权文件**

之前聊到的编译期预置码也在这里：

```go
guard, _ := pinelicense.NewGuard(pinelicense.GuardConfig{
	PublicKey:         embeddedPublicKey,
	Product:           "my-app",
	LicenseFile:       "./code.txt",
	BuiltinCode:       builtinCode, // 无 code.txt 时自动生效，到期后触发熔断
	WatchFile:         true,        // 后台巡检自动检测 code.txt 变化
	PersistOnActivate: true,        // 在线激活成功后自动原子写入 code.txt
})

mux.HandleFunc("/api/license/status", guard.StatusHandler())
mux.HandleFunc("/api/license/activate", guard.ActivateHandler())
```

- `ActivateHandler` 接受 `{"active_code":"..."}` 请求体，也支持纯文本授权码；
- 业务代码可直接调用 `guard.Activate(newCode)` 并处理返回错误；
- 授权码优先级：`ActiveCode` > `LicenseFile` 文件 > `BuiltinCode`；
- `Status.Source` 可用来排查当前生效的是 `active_code` / `file` / `builtin` / `runtime` / `none`。

**场景 8：展示本机机器码 / 自定义绑定 ID**

当需要把客户机器码展示给用户、让用户发给你们签发绑机授权码时：

```go
mid, err := pinelicense.MachineID() // 本机跨平台指纹（Windows/Linux/macOS）
if err == nil {
	log.Printf("本机机器码: %s", mid)
}
// 或者直接取 Guard 当前实际使用的 TargetID（优先自定义 TargetID，否则机器码）
log.Printf("当前绑定目标: %s", guard.TargetID())
```

对应接口 `GET /api/license/status` 里的 `target_id` 字段也可以直接给前端展示。

> 注意：`VerifyCode` / `VerifyCodeAt` 适合 CLI、离线工具或测试；在线服务请统一通过 `Guard` 获取状态和做权限/配额校验，避免每个 HTTP 请求重复做 SM2 验签。

生成/派生 SM2 密钥对：

```go
kp, err := pinelicense.GenerateKeyPair()
// 或使用中文助记词确定性派生
kp, err = pinelicense.DeriveKeyPairFromPassphrase("你的中文助记词")
```