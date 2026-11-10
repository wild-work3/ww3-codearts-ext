// flow.go 登录流程状态与落盘（<data>/auths/flows/<flow_id>.json，W3-20 跨进程）。
//
// 为什么必须落盘：`auth.begin` 与随后的 `auth.status` / `auth.finish` 可能落在**不同进程**
// （控制面每次 RPC 都可能起新进程），而 loopback 回调监听器跑在 `login` 子进程里。
// 状态只放「流程元数据」，**绝不放凭据**（凭据只在子进程内换取并直接落 auths/）。
package codearts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// flowTTL 登录流程存活时长。
//
// ⚠️ 取 10 分钟而不是通用 5 分钟：用户要打开浏览器、输账号密码、可能还要过二次验证；
// 5 分钟会在用户还在操作时先关掉回调监听口，浏览器跳回 127.0.0.1 直接连接被拒
// （旧版真机踩到过，见 login_codearts/login.go 的 FlowTTL 注释）。
const flowTTL = 10 * time.Minute

// FlowTTL 导出流程存活时长（main 侧等待/展示共用）。
func FlowTTL() time.Duration { return flowTTL }

// 流程状态取值（与 authflow.State 的字符串一一对应）。
const (
	FlowStarting    = "starting"
	FlowWaitingUser = "waiting_user"
	FlowSuccess     = "success"
	FlowFailed      = "failed"
	FlowExpired     = "expired"
	FlowCancelled   = "cancelled"
)

// Flow 是一次登录流程的持久化状态。
type Flow struct {
	ID          string `json:"id"`
	Verifier    string `json:"verifier"`
	State       string `json:"state"`
	Port        int    `json:"port"`
	RedirectURI string `json:"redirect_uri"`
	AuthURL     string `json:"auth_url"`
	TicketID    string `json:"ticket_id"`
	DPoPJWK     string `json:"dpop_jwk"`
	Base        string `json:"base"`
	// STS 换发端点。跟着流程落盘而不是取进程变量：兑换发生在**另一个进程**
	// （auth.finish 或 login 子进程），联调时指向本地假 STS 必须跨进程传递。
	STS       string `json:"sts,omitempty"`
	CreatedAt int64  `json:"created_at"`
	Error     string `json:"error,omitempty"`
	// UID / Nickname / AuthFile 在成功时填（AuthFile 只是文件名，不含凭据内容）。
	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	AuthFile string `json:"auth_file,omitempty"`
}

// ExpiresAt 流程到期时刻。
func (f *Flow) ExpiresAt() time.Time {
	return time.Unix(f.CreatedAt, 0).Add(flowTTL)
}

// Terminal 报告流程是否已终态。
func (f *Flow) Terminal() bool {
	switch f.State {
	case FlowSuccess, FlowFailed, FlowExpired, FlowCancelled:
		return true
	}
	return false
}

// FlowStore 管理流程文件目录。
type FlowStore struct {
	Dir string
	mu  sync.Mutex
}

// NewFlowStore 打开 `<data>/auths/flows`。
func NewFlowStore(dataDir string) *FlowStore {
	return &FlowStore{Dir: filepath.Join(dataDir, "auths", "flows")}
}

// path 返回流程文件路径。
func (s *FlowStore) path(id string) string {
	return filepath.Join(s.Dir, flowFileName(id))
}

// flowFileName 把外部传入的 flow_id 消毒成安全文件名。
func flowFileName(id string) string {
	base := filepath.Base(strings.TrimSpace(id))
	if base == "" || base == "." || base == ".." {
		return "invalid"
	}
	return base + ".json"
}

// Save 原子写流程状态（目录 0700、文件 0600）。
func (s *FlowStore) Save(f *Flow) error {
	if f == nil {
		return os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeJSON(s.path(f.ID), json.RawMessage(b))
}

// Load 读流程状态。
func (s *FlowStore) Load(id string) (*Flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path(id))
	if err != nil {
		return nil, err
	}
	var f Flow
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// Update 读改写（持锁，避免两个进程交错写）。
func (s *FlowStore) Update(id string, fn func(*Flow) error) error {
	s.mu.Lock()
	raw, err := os.ReadFile(s.path(id))
	s.mu.Unlock()
	if err != nil {
		return err
	}
	var f Flow
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	if err := fn(&f); err != nil {
		return err
	}
	return s.Save(&f)
}

// Delete 删除流程文件（不存在不算错误）。
func (s *FlowStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path(id))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// GC 清理过期且已终态的流程文件（3×TTL 之后才删，留足排障窗口）。
func (s *FlowStore) GC() {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-3 * flowTTL)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		full := filepath.Join(s.Dir, e.Name())
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var f Flow
		if json.Unmarshal(raw, &f) != nil || !f.Terminal() {
			continue
		}
		_ = os.Remove(full)
	}
}
