# PineLicense

轻量、企业级可用的离线授权 SDK 解决方案。

纯 Go 标准库零第三方依赖，配套命令行发证工具（`licgen`）与单文件离线 Web 签发台（`web/keygen.html`），开箱即用。

## 核心能力

- **非对称防伪**：Ed25519 签名 + Base58 紧凑离线授权码，客户端仅内置公钥，不可逆向伪造。
- **密钥防丢**：支持通过高强度助记词/口令确定性派生公私钥（PBKDF2-HMAC-SHA256），随时还原。
- **灵活绑定**：跨平台自动采集机器指纹（Windows / Linux / macOS），同时支持自定义 ID（如 `clusterId`）或不绑机通用授权。
- **自动巡检与热续期**：后台定时校验生命周期状态，支持运行时接口热激活与磁盘文件自动热重载，免重启恢复。
- **四种到期熔断策略**：
  - `PolicyCallbackOnly`：仅触发回调，由业务自行处置。
  - `PolicyReadOnly`：自动降级只读，放行读请求、拦截写操作。
  - `PolicyBlockAll`：全面阻断非白名单业务请求。
  - `PolicyGracefulExit`：触发清理回调并优雅退出进程（延迟期内热续期可自动取消）。
- **标准 HTTP 接入**：内置 `HTTPMiddleware`（支持白名单放行）、状态查询 `StatusHandler` 与在线激活 `ActivateHandler`。

## 快速开始

### 1. 生成密钥与签发授权码

**方式 A：离线 Web 签发台（推荐）**  
直接用浏览器双击打开 `web/keygen.html`（零联网、零后端），即可可视化完成助记词派生/导入导出密钥、签发 `code.txt` 与验签。

**方式 B：CLI 命令行（`licgen`）**

```bash
# 1) 生成密钥对（或使用 --passphrase 助记词确定性派生）
go run ./cmd/licgen keygen --out-priv priv.key --out-pub pub.key
go run ./cmd/licgen keygen --passphrase "你的中文助记词" --out-priv priv.key --out-pub pub.key

# 2) 查看当前机器指纹
go run ./cmd/licgen machine-id

# 3) 签发授权码（支持 --days / --expire / --permanent）
go run ./cmd/licgen gen --priv priv.key --target auto --product my-app --days 365 --features "*" --limit nodes=10 --out code.txt

# 4) 解析与验签
go run ./cmd/licgen parse --file code.txt
go run ./cmd/licgen verify --pub pub.key --target auto --product my-app --file code.txt
```

### 2. Go 服务接入

```bash
go get github.com/PaienNate/pinelicense
```

```go
import "github.com/PaienNate/pinelicense"

var (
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

## 示例与验证

```bash
# 运行完整单元测试
go test -v ./...

# 启动内置示例服务（演示 15 秒自动过期降级只读 → 在线热续期恢复）
go run ./examples/server
```
