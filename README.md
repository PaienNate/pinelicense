# PineLicense

轻量、企业级可用的国密离线授权 SDK 解决方案。

纯 Go 标准库零第三方依赖（`go 1.18+`），全部密码学算法采用 **SM2 + SM3 国密算法**，配套命令行发证工具（`licgen`）与单文件离线 Web 签发台（`web/keygen.html`）。

## 核心能力

- **纯国密算法**：SM2 非对称签名/验签（GM/T 0003 / GB/T 32918）、SM3 摘要与设备绑定抽头（GM/T 0004 / GB/T 32905）、PBKDF2-HMAC-SM3 助记词确定性派生（100,000 次迭代）。
- **非对称防伪**：客户端仅内置 SM2 公钥，无法逆向伪造授权码。
- **密钥防丢**：支持中文助记词确定性派生公私钥，随时在 Go SDK / CLI / 离线 Web 签发台还原同一套密钥。
- **灵活绑定**：跨平台自动采集机器指纹（Windows / Linux / macOS，SM3 摘要），支持自定义 ID（如 `clusterId`）或不绑机通用授权。
- **自动巡检与热续期**：后台定时校验生命周期状态，支持编译期 `BuiltinCode` 兜底、运行时接口热激活与磁盘文件自动热重载，免重启恢复。
- **四种到期熔断策略**：
  - `PolicyCallbackOnly`：仅触发回调，由业务自行处置。
  - `PolicyReadOnly`：自动降级只读，放行读请求、拦截写操作。
  - `PolicyBlockAll`：全面阻断非白名单业务请求。
  - `PolicyGracefulExit`：触发清理回调并优雅退出进程（延迟期内热续期可自动取消）。
- **标准 HTTP 接入**：内置 `HTTPMiddleware`（支持白名单放行）、状态查询 `StatusHandler` 与在线激活 `ActivateHandler`。

## 算法与编码

| 项目 | 实现 |
| --- | --- |
| 非对称签名/验签 | 国密 SM2（64 字节原始 `r \|\| s` 签名） |
| 摘要 / 机器指纹 / 绑定抽头 | 国密 SM3 |
| 助记词密钥派生 | PBKDF2-HMAC-SM3（100,000 次迭代） |
| 授权码编码 | Base58（带 `PN` 魔数头 + 版本 `0x01` + SM2 签名） |
| 公钥 / 私钥前缀 | `PNPUB_...` / `PNPRV_...` |

国密实现位于 `internal/gm`，采用纯 Go 标准库实现，基于 `dromara/dongle`（MIT）的 wNAF 与域运算进行了精简移植和 Montgomery 优化，已通过 GM/T 0003-2012、GM/T 0004-2012 官方测试向量校验；第三方声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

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
直接用浏览器双击打开 `web/keygen.html`（零联网、零后端），即可可视化完成助记词派生/导入导出密钥、签发 `code.txt` 与 SM2 验签。

**方式 B：CLI 命令行（`licgen`）**

```bash
# 1) 生成随机 SM2 密钥对（或使用 --passphrase 中文助记词确定性派生）
go run ./cmd/licgen keygen --out-priv priv.key --out-pub pub.key
go run ./cmd/licgen keygen --passphrase "你的中文助记词" --out-priv priv.key --out-pub pub.key

# 2) 查看当前机器指纹
go run ./cmd/licgen machine-id

# 3) 签发授权码（支持 --days / --expire / --permanent）
go run ./cmd/licgen gen --priv priv.key --target auto --product my-app --days 365 --features "*" --limit nodes=10 --out code.txt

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

生成/派生 SM2 密钥对：

```go
kp, err := pinelicense.GenerateKeyPair()
// 或使用中文助记词确定性派生
kp, err = pinelicense.DeriveKeyPairFromPassphrase("你的中文助记词")
```

## 示例与验证

```bash
# 运行完整单元测试
go test -v ./...

# 启动内置示例服务（演示 15 秒自动过期降级只读 → 在线热续期恢复）
go run ./examples/server
```
