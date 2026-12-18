package pinelicense

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// MiddlewareConfig 配置标准 net/http 授权拦截中间件的行为。
type MiddlewareConfig struct {
	// AllowPaths 始终放行的路径或前缀（如 "/healthz"、"/api/license/"），确保过期后仍可查看机器码与提交新授权码。
	AllowPaths []string
	// BlockedStatusCode 拦截时返回的 HTTP 状态码，默认 403 Forbidden（也可设为 402 Payment Required）。
	BlockedStatusCode int
	// AddHeaders 为 true 时在响应头附加 X-License-State / X-License-Remaining-Days 等信息。
	AddHeaders bool
}

type blockedResponse struct {
	Code      string `json:"code"`
	State     State  `json:"state"`
	Policy    string `json:"policy"`
	TargetID  string `json:"target_id"`
	Message   string `json:"message"`
	ReadOnly  bool   `json:"read_only"`
}

// HTTPMiddleware 返回标准 net/http 授权守卫中间件。
// 根据 Guard 配置的 Policy 自动执行：
//   - PolicyReadOnly：过期后放行 GET/HEAD/OPTIONS，拦截写请求并返回 LICENSE_READ_ONLY
//   - PolicyBlockAll / PolicyGracefulExit：过期后拦截所有非白名单请求
//   - PolicyCallbackOnly：放行请求，由业务回调自行处理
func (g *Guard) HTTPMiddleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	statusCode := cfg.BlockedStatusCode
	if statusCode == 0 {
		statusCode = http.StatusForbidden
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isAllowedPath(r.URL.Path, cfg.AllowPaths) {
				next.ServeHTTP(w, r)
				return
			}

			st := g.Status()
			if cfg.AddHeaders {
				w.Header().Set("X-License-State", string(st.State))
				if st.State == StateExpiringSoon {
					w.Header().Set("X-License-Remaining-Days", strconv.Itoa(st.RemainingDays))
				}
				if st.ReadOnly {
					w.Header().Set("X-License-Mode", "read-only")
				}
			}

			if st.Valid {
				next.ServeHTTP(w, r)
				return
			}

			switch st.Policy {
			case PolicyCallbackOnly:
				next.ServeHTTP(w, r)
				return
			case PolicyReadOnly:
				if isReadOnlyHTTPMethod(r.Method) {
					next.ServeHTTP(w, r)
					return
				}
				writeJSON(w, statusCode, blockedResponse{
					Code:     "LICENSE_READ_ONLY",
					State:    st.State,
					Policy:   string(st.Policy),
					TargetID: st.TargetID,
					Message:  "license expired or invalid: write operations are disabled in read-only mode",
					ReadOnly: true,
				})
				return
			default:
				code := "LICENSE_INVALID"
				if st.State == StateExpired {
					code = "LICENSE_EXPIRED"
				} else if st.State == StateNotYetValid {
					code = "LICENSE_NOT_YET_VALID"
				}
				msg := st.Error
				if msg == "" {
					msg = "license is not valid"
				}
				writeJSON(w, statusCode, blockedResponse{
					Code:     code,
					State:    st.State,
					Policy:   string(st.Policy),
					TargetID: st.TargetID,
					Message:  msg,
					ReadOnly: false,
				})
			}
		})
	}
}

// StatusHandler 提供开箱即用的授权状态查询接口（GET），可直接挂载到路由供前端展示机器码、剩余天数与授权项。
func (g *Guard) StatusHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, g.Status())
	}
}

// ActivateHandler 提供开箱即用的在线热激活/续期接口（POST），接收 {"active_code":"..."} 或纯文本授权码。
func (g *Guard) ActivateHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		defer r.Body.Close()

		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
			return
		}

		var code string
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.Contains(ct, "application/json") || strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
			var req struct {
				ActiveCode string `json:"active_code"`
				Code       string `json:"code"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
				return
			}
			code = req.ActiveCode
			if code == "" {
				code = req.Code
			}
		} else {
			code = string(body)
		}

		st, err := g.Activate(code)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":     err.Error(),
				"state":     st.State,
				"target_id": st.TargetID,
			})
			return
		}
		writeJSON(w, http.StatusOK, st)
	}
}

func isAllowedPath(reqPath string, allowPaths []string) bool {
	for _, p := range allowPaths {
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(reqPath, p) {
				return true
			}
		} else if reqPath == p {
			return true
		}
	}
	return false
}

func isReadOnlyHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(v)
}
