package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/PaienNate/pinelicense"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 1. 演示环境现场生成密钥对（生产环境请用 licgen keygen 离线生成，客户端只硬编码 PublicKeyB58！）
	kp, err := pinelicense.GenerateKeyPair()
	if err != nil {
		log.Fatalf("keygen failed: %v", err)
	}
	machineID, err := pinelicense.MachineID()
	if err != nil {
		log.Fatalf("machine id failed: %v", err)
	}

	// 签发一个 15 秒后过期的演示授权码，方便直观体验自动过期与热续期
	shortCode, _, err := pinelicense.Issue(kp.PrivateKey, pinelicense.IssueRequest{
		TargetID: machineID,
		Product:  "demo-service",
		Subject:  "Demo Customer",
		Edition:  "enterprise",
		Official: true,
		ValidFor: 15 * time.Second,
		Features: []string{"export", "cluster"},
		Limits:   map[string]int64{"ips": 3, "users": 50},
	})
	if err != nil {
		log.Fatalf("issue short license failed: %v", err)
	}

	// 再提前准备一个永久续期码，方便稍后调用 /api/license/activate 体验免重启热恢复
	renewCode, _, err := pinelicense.Issue(kp.PrivateKey, pinelicense.IssueRequest{
		TargetID:  machineID,
		Product:   "demo-service",
		Subject:   "Demo Customer",
		Edition:   "enterprise",
		Official:  true,
		Permanent: true,
		Features:  []string{"*"},
		Limits:    map[string]int64{"ips": pinelicense.Unlimited, "users": pinelicense.Unlimited},
	})
	if err != nil {
		log.Fatalf("issue renew license failed: %v", err)
	}

	var srv *http.Server

	// 2. 初始化授权守护器（可切换 PolicyReadOnly / PolicyBlockAll / PolicyGracefulExit / PolicyCallbackOnly）
	guard, err := pinelicense.NewGuard(pinelicense.GuardConfig{
		PublicKey:     kp.PublicKeyB58,
		Product:       "demo-service",
		ActiveCode:    shortCode,
		CheckInterval: 2 * time.Second,
		WarnBefore:    10 * time.Second,
		Policy:        pinelicense.PolicyReadOnly, // 过期后自动降级为只读模式

		OnStateChange: func(prev, curr pinelicense.Status) {
			log.Printf("[LICENSE] 状态变更: %s -> %s (readOnly=%v)", prev.State, curr.State, curr.ReadOnly)
		},
		OnExpiringSoon: func(st pinelicense.Status) {
			log.Printf("[LICENSE] 临期预警: 剩余 %d 秒，请尽快联系管理员续期！", st.RemainingSeconds)
		},
		OnExpired: func(st pinelicense.Status) {
			log.Printf("[LICENSE] 授权已过期！当前策略=%s，系统已自动降级为只读模式。原因: %s", st.Policy, st.Error)
		},
		OnActivated: func(st pinelicense.Status) {
			log.Printf("[LICENSE] 热激活成功！版本=%s 永久=%v，服务已恢复正常。", st.License.Edition, st.Permanent)
		},
		// 若采用 PolicyGracefulExit，可在此处执行优雅关机逻辑
		OnShutdown: func(shutCtx context.Context, st pinelicense.Status) error {
			log.Printf("[LICENSE] 正在执行优雅停机...")
			if srv != nil {
				return srv.Shutdown(shutCtx)
			}
			return nil
		},
	})
	if err != nil {
		log.Fatalf("init guard failed: %v", err)
	}

	// 启动后台自动巡检
	guard.Start(ctx)
	defer guard.Stop()

	// 3. 注册业务路由与开箱即用的授权管理接口
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/api/license/status", guard.StatusHandler())
	mux.HandleFunc("/api/license/activate", guard.ActivateHandler())

	// 业务读接口（PolicyReadOnly 下过期后依然可访问）
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// 业务代码也可以主动做写权限与功能/额度校验
			if err := guard.AllowWrite(); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"action": "created"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items":     []string{"alpha", "beta"},
			"read_only": guard.IsReadOnly(),
		})
	})

	// 挂载标准授权守卫中间件（放行健康检查与授权查询/激活接口）
	handler := guard.HTTPMiddleware(pinelicense.MiddlewareConfig{
		AllowPaths: []string{"/healthz", "/api/license/"},
		AddHeaders: true,
	})(mux)

	srv = &http.Server{
		Addr:    ":8088",
		Handler: handler,
	}

	fmt.Printf("=== PineLicense 示例服务已启动 http://127.0.0.1:8088 ===\n")
	fmt.Printf("本机机器码: %s\n", machineID)
	fmt.Printf("15 秒后授权将自动过期并进入只读模式。\n")
	fmt.Printf("查看状态: curl http://127.0.0.1:8088/api/license/status\n")
	fmt.Printf("测试写入: curl -X POST http://127.0.0.1:8088/api/data\n")
	fmt.Printf("热更新永久授权码:\n  curl -X POST http://127.0.0.1:8088/api/license/activate -H 'Content-Type: application/json' -d '{\"active_code\":\"%s\"}\n\n", renewCode)

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
