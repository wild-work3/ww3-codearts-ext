// login.go CodeArts 的 loopback_callback 登录（OAuth 授权码 + PKCE + DPoP → STS 换临时 AK/SK）。
//
// 链路（协议 §2.6/§2.7）：
//  1. Start：生成 PKCE verifier/challenge、DPoP P-256 密钥、ticket_id，起本机回调监听；
//  2. 浏览器打开 PortalAuthorizeURL，用户授权后 portal 跳回
//     http://127.0.0.1:<port>/oauth/callback?code=…；
//  3. 拿 code 后 POST STSTokenURL（form + `DPoP: <jws>`）换**临时 AK/SK + security_token
//     以及长期 refresh_token**；
//  4. 落盘 auths/codearts-<uid>.json。
//
// ⚠️ 两个必须逐字照抄的点：
//   - `code_challenge_method` 必须是字面量 `SHA-256`（constants.go 的 CodeChallengeMethod）。
//     RFC 7636 是 `S256`，但 portal 只认 `SHA-256`；写 `S256` 会**静默回退**到旧 ticket 流程
//     ——旧流程不发 refresh_token，凭据不可静默续期，用户会在几小时后莫名掉线。
//   - 回调端口必须 ≥ MinCallbackPort(10000)：portal 对低位端口直接拒绝授权。
package codearts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// ErrPending 表示登录流程尚未拿到授权码（上层应继续轮询）。
var ErrPending = errors.New("login pending")

// challengeOf 由 verifier 派生 PKCE challenge：BASE64URL(SHA256(verifier))。
//
// ⚠️ 与授权页参数 `code_challenge_method=SHA-256` 是**两件事**：前者是算法本身
// （RFC 7636 的 S256，永不改变），后者是 portal 认的字面量标签（非标准，见 constants.go）。
func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// STS 换取端点：随流程落盘（Flow.STS），空时用生产端点。
// 兑换发生在另一个进程（auth.finish / login 子进程），所以不能取进程内全局。
func (f *Flow) stsURL() string {
	if s := strings.TrimSpace(f.STS); s != "" {
		return s
	}
	return STSTokenURL
}

// LoginClient 登录期使用的 HTTP 客户端（STS 交互都很短，30s 足够）。
func LoginClient() *http.Client { return &http.Client{Timeout: oauthTimeout} }

// session 是一个进行中的登录流程（进程内，回调监听器归它所有）。
type session struct {
	mu       sync.Mutex
	flow     *Flow
	code     string
	errMsg   string
	received bool
	done     chan string // 收到 code（或失败）时投递一次，缓冲 1
	srv      *http.Server
	ln       net.Listener
}

var (
	curMu sync.Mutex
	cur   *session
)

// PrepareFlow 创建一条新的登录流程（只写元数据，不监听端口）。
//
// sts 为空时用生产 STS 端点；非空时随流程落盘（联调本地假 STS 用，见 Flow.STS）。
func PrepareFlow(fs *FlowStore, base, sts string) (string, error) {
	verifier, _, err := NewPKCE()
	if err != nil {
		return "", err
	}
	key, err := NewDPoPKey()
	if err != nil {
		return "", err
	}
	jwk, err := key.JWK()
	if err != nil {
		return "", err
	}
	id := UUID4()
	f := &Flow{
		ID:        id,
		Verifier:  verifier,
		DPoPJWK:   jwk,
		TicketID:  UUID4(),
		Base:      base,
		STS:       sts,
		State:     FlowStarting,
		CreatedAt: time.Now().Unix(),
	}
	if err := fs.Save(f); err != nil {
		return "", err
	}
	return id, nil
}

// RunLoopback 起回调监听并等待授权码；拿到码后走**与手动粘贴完全相同**的兑换路径。
//
// onReady 在监听就绪、流程状态落盘后回调（用于把 AuthURL 交回控制面）。
func RunLoopback(ctx context.Context, fs *FlowStore, as *Store, id string, onReady func(*Flow)) error {
	f, err := fs.Load(id)
	if err != nil {
		return err
	}
	ln, port, err := listenCallback()
	if err != nil {
		_ = fs.Update(id, func(x *Flow) error {
			x.State, x.Error = FlowFailed, err.Error()
			return nil
		})
		return err
	}
	// challenge 必须由**已保存的** verifier 派生（PrepareFlow 只存了 verifier；
	// PKCE 的 challenge 是 verifier 的纯函数，不必也不应重复生成 verifier）。
	challenge := challengeOf(f.Verifier)
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", port, OAuthCallbackPath)
	authURL := buildAuthURL(port, challenge, f.TicketID)

	s := &session{flow: f, ln: ln, done: make(chan string, 1)}
	s.flow.Port = port
	s.flow.RedirectURI = redirectURI
	s.flow.AuthURL = authURL
	s.flow.State = FlowWaitingUser
	if err := fs.Save(s.flow); err != nil {
		_ = ln.Close()
		return err
	}
	replaceSession(s)
	defer clearSession(s)
	defer func() { _ = ln.Close() }()

	if onReady != nil {
		onReady(s.flow)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(OAuthCallbackPath, s.handleCallback)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- s.srv.Serve(ln) }()

	deadline := time.NewTimer(flowTTL)
	defer deadline.Stop()
	// 1s 轮询流程文件：控制面可能已通过 auth.cancel 删掉它（跨进程取消）。
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = s.srv.Close()
			return ctx.Err()
		case <-deadline.C:
			_ = fs.Update(id, func(x *Flow) error {
				x.State, x.Error = FlowExpired, "登录超时（10 分钟未收到授权回调），请重新发起"
				return nil
			})
			_ = s.srv.Close()
			return fmt.Errorf("登录超时（10 分钟未收到授权回调），请重新发起")
		case <-tick.C:
			cur, lerr := fs.Load(id)
			if lerr != nil {
				// 流程文件被删（auth.cancel 或 GC）→ 安静退出。
				_ = s.srv.Close()
				return nil
			}
			if cur.Terminal() {
				// 另一个进程（auth.finish 粘贴回调）已把流程做成终态：
				// 必须立刻关掉监听口，否则这个端口会白白占着到 TTL 到期。
				_ = s.srv.Close()
				return nil
			}
		case err := <-serveErr:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = fs.Update(id, func(x *Flow) error {
					x.State, x.Error = FlowFailed, "回调服务异常: "+err.Error()
					return nil
				})
				return err
			}
		case code := <-s.done:
			_ = s.srv.Close()
			_, ferr := FinishWithCode(fs, as, id, code)
			return ferr
		}
	}
}

// handleCallback 处理 portal 的浏览器回调。
func (s *session) handleCallback(w http.ResponseWriter, r *http.Request) {
	ok, detail := s.applyCallback(r.URL.Query())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(callbackPage(ok, detail)))
}

// applyCallback HTTP 回调与手动粘贴**共用这一条结论通道**。
func (s *session) applyCallback(q url.Values) (bool, string) {
	if e := firstNonEmpty(q.Get("error_description"), q.Get("error")); e != "" {
		s.fail(e)
		return false, e
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		// 这条文案是排障资产：用户最常犯的错是「复制了没有 code 的地址」。
		msg := "回调缺少 code 参数：请复制登录完成后浏览器地址栏里含 code=… 的整条 URL" +
			"（若地址栏里只有 …/oauth/callback 而没有 code=，说明授权没完成，请重新登录）"
		s.fail(msg)
		return false, msg
	}
	s.mu.Lock()
	s.code, s.received, s.errMsg = code, true, ""
	done := s.done
	s.mu.Unlock()
	if done != nil {
		select {
		case done <- code:
		default: // 已经投递过（重复回调），忽略
		}
	}
	return true, "授权码已收到，正在换取临时凭据…"
}

func (s *session) fail(msg string) {
	s.mu.Lock()
	s.errMsg, s.received = msg, true
	s.mu.Unlock()
}

// replaceSession 关掉上一个会话（同一进程只保留一个进行中的登录）。
func replaceSession(s *session) {
	curMu.Lock()
	old := cur
	cur = s
	curMu.Unlock()
	if old != nil && old.srv != nil {
		_ = old.srv.Close()
	}
}

func clearSession(s *session) {
	curMu.Lock()
	if cur == s {
		cur = nil
	}
	curMu.Unlock()
}

// SubmitCallbackURL 手动粘贴回调地址（跨机登录的唯一兜底）。
//
// 端口自检是必需的：用户常把**上一次**登录的地址粘过来，若不校验就会拿旧 code 去换，
// 得到一句莫名的 invalid_grant。
func (s *session) SubmitCallbackURL(raw string) error {
	q, port, err := parseCallbackInput(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	want := 0
	if s.flow != nil {
		want = s.flow.Port
	}
	s.mu.Unlock()
	if port != 0 && want != 0 && port != want {
		return fmt.Errorf("回调地址的端口 %d 与本次登录的回调口 %d 不一致——多半粘贴的是上一次登录的地址，请用本次登录后跳转的那条 URL", port, want)
	}
	if ok, detail := s.applyCallback(q); !ok {
		return fmt.Errorf("登录失败: %s", detail)
	}
	return nil
}

// parseCallbackInput 接受完整 URL / `?code=…` / 裸 code。
func parseCallbackInput(raw string) (url.Values, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, 0, errors.New("回调地址为空")
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, 0, fmt.Errorf("回调地址解析失败: %w", err)
		}
		port := 0
		if p := u.Port(); p != "" {
			_, _ = fmt.Sscanf(p, "%d", &port)
		}
		return u.Query(), port, nil
	}
	if strings.Contains(s, "=") {
		q, err := url.ParseQuery(strings.TrimPrefix(s, "?"))
		if err != nil {
			return nil, 0, fmt.Errorf("回调参数解析失败: %w", err)
		}
		return q, 0, nil
	}
	return url.Values{"code": {s}}, 0, nil
}

// FinishWithCode 用授权码换临时凭据并落盘（回调进程与控制面进程共用）。
//
// 幂等：若流程已是 success（另一个进程先换完了），直接返回既有结论，不重复兑换
// ——授权码是单次的，重放只会得到 invalid_grant 把成功态改写成失败。
func FinishWithCode(fs *FlowStore, as *Store, id, code string) (*Flow, error) {
	f, err := fs.Load(id)
	if err != nil {
		return nil, err
	}
	if f.State == FlowSuccess {
		return f, nil
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, errors.New("授权码为空")
	}
	key, err := ParseDPoPKey(f.DPoPJWK)
	if err != nil {
		_ = fs.Update(id, func(x *Flow) error {
			x.State, x.Error = FlowFailed, "DPoP 私钥不可用: "+err.Error()
			return nil
		})
		return nil, fmt.Errorf("DPoP 私钥不可用: %w", err)
	}
	now := time.Now()
	cred, err := ExchangeAuthCode(LoginClient(), f.stsURL(), code, f.Verifier, f.RedirectURI, key, now)
	if err != nil {
		// 只有 SessionDead 才是终态（refresh_token 被吊销/授权码失效）；
		// 网络抖动保留流程，让上层继续轮询重试。
		if KindOf(err) == errkind.SessionDead {
			_ = fs.Update(id, func(x *Flow) error {
				x.State, x.Error = FlowFailed, err.Error()
				return nil
			})
		}
		return nil, err
	}
	uid, nickname, authFile, err := saveLoginResult(as, f, cred)
	if err != nil {
		_ = fs.Update(id, func(x *Flow) error {
			x.State, x.Error = FlowFailed, "凭据落盘失败: "+err.Error()
			return nil
		})
		return nil, err
	}
	updated := *f
	updated.State, updated.UID, updated.Nickname, updated.AuthFile = FlowSuccess, uid, nickname, authFile
	updated.Error = ""
	if err := fs.Save(&updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

// FinishWithCallbackURL 用粘贴的回调地址完成登录（先解析，再走同一条兑换路径）。
//
// 端口自检在这里做而不是在 SubmitCallbackURL：auth.finish 与持有回调口的登录子进程
// 是两个进程，粘贴的地址必须与**流程文件里记录的那个回调口**比对，否则用户拿上一次
// 登录的旧 URL 粘贴回来会得到一个莫名其妙的 STS invalid_grant。
func FinishWithCallbackURL(fs *FlowStore, as *Store, id, raw string) (*Flow, error) {
	q, port, err := parseCallbackInput(raw)
	if err != nil {
		return nil, err
	}
	if e := firstNonEmpty(q.Get("error_description"), q.Get("error")); e != "" {
		return nil, fmt.Errorf("登录失败: %s", e)
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return nil, errors.New("回调地址里没有 code 参数（授权可能没完成，请重新登录）")
	}
	if f, err := fs.Load(id); err == nil {
		if port != 0 && f.Port != 0 && port != f.Port {
			return nil, fmt.Errorf("回调地址的端口 %d 与本次登录的回调口 %d 不一致——多半粘贴的是上一次登录的地址，请用本次登录后跳转的那条 URL", port, f.Port)
		}
	}
	return FinishWithCode(fs, as, id, code)
}

// saveLoginResult 落盘并返回 (uid, nickname, 文件名)。
//
// UID 优先级（2026-10-17 起，见 deriveUID 的注释）：
//  1. 流程里带的 label（用户可读名字，最稳定）；
//  2. 已有账号的 UID（`firstExistingUID`）——STS 不返回任何身份字段，
//     若直接落到临时 AK，用户每点一次「新增账号」就会多出一条重复凭据；
//  3. 上游身份字段（user_id → domain_id）；
//  4. 兜底临时 AK。
func saveLoginResult(as *Store, f *Flow, cred Credential) (uid, nickname, authFile string, err error) {
	if strings.TrimSpace(cred.AccessKeyID) == "" || strings.TrimSpace(cred.SecretAccessKey) == "" {
		return "", "", "", errors.New("STS 未返回 access_key_id / secret_access_key")
	}
	uid = strings.TrimSpace(f.UID)
	if uid == "" {
		uid = firstExistingUID(as.Dir)
	}
	if uid == "" {
		uid = deriveUID(cred.UserID, cred.DomainID)
	}
	if uid == "" {
		uid = strings.TrimSpace(cred.AccessKeyID)
	}
	nickname = firstNonEmpty(cred.UserName, shortLabel(cred.AccessKeyID))
	ac := AccountFromCredential(uid, nickname, cred, f.Verifier, f.DPoPJWK)
	ac.Region = regionOfBase(f.Base)
	path, err := WriteAuthFile(as.Dir, ac)
	if err != nil {
		return "", "", "", err
	}
	return uid, nickname, filepath.Base(path), nil
}

// shortLabel 用 AK 前 8 位造可读名字（上游没给 user_name 时的展示兜底）。
func shortLabel(ak string) string {
	ak = strings.TrimSpace(ak)
	if ak == "" {
		return "codearts"
	}
	if len(ak) > 8 {
		ak = ak[:8]
	}
	return "codearts-" + ak
}

// firstExistingUID 复用已有账号的 UID（避免每次登录新增重复条目）。
func firstExistingUID(authDir string) string {
	auths, err := LoadCodeArtsDir(authDir)
	if err != nil {
		return ""
	}
	for _, a := range auths {
		if strings.TrimSpace(a.UID) != "" {
			return strings.TrimSpace(a.UID)
		}
	}
	return ""
}

// regionOfBase 从 base_url 里取区域（cn-north-4 之类），仅展示用。
func regionOfBase(base string) string {
	host := strings.TrimSpace(base)
	if host == "" {
		return ""
	}
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	for _, part := range strings.Split(host, ".") {
		if strings.Count(part, "-") == 2 && strings.Contains(part, "-") {
			return part
		}
	}
	return ""
}

// buildAuthURL 拼授权页地址（参数顺序逐字照抄上游客户端，portal 对顺序敏感的历史事故已排除，
// 但保持一致能避免与真机抓包对比时产生噪声）。
func buildAuthURL(port int, challenge, ticketID string) string {
	return fmt.Sprintf("%s?theme=2&locale=zh-cn&uri_scheme=%s&client_id=%s&port=%d&code_challenge=%s&code_challenge_method=%s&ticket_id=%s&plugin-name=%s&plugin-version=%s",
		PortalAuthorizeURL, URIScheme, OAuthClientID, port, challenge, CodeChallengeMethod,
		ticketID, PluginName, PluginVersion)
}

// listenCallback 在 [MinCallbackPort, MaxCallbackPort) 里随机挑端口监听。
//
// portal 对 <10000 的端口直接拒绝，故不能图省事用 :0（系统会分配 49152+，但也会分到低位
// 临时端口；旧版实测有被拒记录）。
func listenCallback() (net.Listener, int, error) {
	for i := 0; i < 20; i++ {
		port := randomPort()
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln, port, nil
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if port < MinCallbackPort {
		_ = ln.Close()
		return nil, 0, fmt.Errorf("拿不到 ≥%d 的回调端口（实际 %d）", MinCallbackPort, port)
	}
	return ln, port, nil
}

// randomPort 取 [MinCallbackPort, MaxCallbackPort) 内的随机端口。
func randomPort() int {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return MinCallbackPort
	}
	span := uint32(MaxCallbackPort - MinCallbackPort)
	return MinCallbackPort + int(binary.BigEndian.Uint32(b[:])%span)
}

// Shutdown 关闭进程内所有回调监听（幂等）。
func Shutdown() {
	curMu.Lock()
	s := cur
	cur = nil
	curMu.Unlock()
	if s == nil {
		return
	}
	if s.srv != nil {
		_ = s.srv.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
}

// ReadFlow 读取流程（main 侧 --flow 等待用）。
func ReadFlow(fs *FlowStore, id string) (*Flow, error) { return fs.Load(id) }

// ErrFlowMissing 流程不存在或已被清理。
var ErrFlowMissing = errors.New("登录流程不存在或已过期")

// RemoveStateFile 删除遗留流程文件（兼容旧版 state 路径的清理）。
func RemoveStateFile(path string) {
	if strings.TrimSpace(path) != "" {
		_ = os.Remove(path)
	}
}
