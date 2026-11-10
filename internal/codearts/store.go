// store.go 凭据落盘（<data>/auths/codearts-<uid>.json）。
//
// 落盘形态遵循 ww3 契约（port_spec §「凭据落盘」）的固定嵌套形：
//
//	{"auth":{"accessToken":"<AK>","refreshToken":"…","expiresAt":<Unix 秒>,
//	         "domain":"codearts.huaweicloud.com","apiHost":"https://…",
//	         "extra":{"access_key_id":"…","secret_access_key":"…","security_token":"…",
//	                  "code_verifier":"…","dpop_private_key_jwk":"…"}},
//	 "account":{"uid":"…","nickname":"…"}}
//
// 读路径兼容**扁平形**（旧版/手写文件：accessToken 等字段直接挂在顶层）。
//
// ⚠️ 本渠道凭据是本插件最敏感的数据（临时 AK/SK + refresh_token + DPoP 私钥）：
// 目录 0700、文件 0600、tmp+rename 原子写，日志侧一律走 cli.RedactJSON（见 channel 层）。
package codearts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Auth 是一个已落盘的账号（内存形态）。
//
// 字段名沿用旧版 auth.Auth 以便 account.go 的映射逻辑保持原样；AccessToken 承载 **AK**
// （本渠道没有 Bearer token，见 account.go 文件头）。
type Auth struct {
	mu sync.RWMutex

	AccessToken  string
	RefreshToken string
	ExpiresAt    int64 // Unix 秒
	Domain       string
	APIHost      string
	UID          string
	Nickname     string
	Region       string
	// Extra 渠道专有字段（键名见 constants.go 的 Extra* 常量）。
	Extra map[string]string
	// FilePath 落盘绝对路径（Store.Load / WriteAuthFile 填入；SaveAtomic 依赖它）。
	FilePath string
}

// Lock / Unlock / RLock / RUnlock 暴露给 account.go 与 sts.go 的并发保护。
func (a *Auth) Lock()    { a.mu.Lock() }
func (a *Auth) Unlock()  { a.mu.Unlock() }
func (a *Auth) RLock()   { a.mu.RLock() }
func (a *Auth) RUnlock() { a.mu.RUnlock() }

// FileName 返回落盘文件名（无路径）。
func (a *Auth) FileName() string { return filepath.Base(a.FilePath) }

// Expired 报告凭据是否已过期（预留 60s 余量，避免请求在途过期）。
func (a *Auth) Expired() bool {
	if a.ExpiresAt <= 0 {
		return false
	}
	return time.Now().Unix() >= a.ExpiresAt-60
}

// ExpiresAtText 面板展示用到期时间（空 = 未知）。
func (a *Auth) ExpiresAtText() string {
	if a.ExpiresAt <= 0 {
		return ""
	}
	return time.Unix(a.ExpiresAt, 0).Format(time.RFC3339)
}

// ---------------------------------------------------------------------------
// 序列化
// ---------------------------------------------------------------------------

// authFile 是落盘信封（嵌套形）。
type authFile struct {
	Auth    authBody  `json:"auth"`
	Account authIdent `json:"account"`
}

type authBody struct {
	AccessToken  string            `json:"accessToken"`
	RefreshToken string            `json:"refreshToken,omitempty"`
	ExpiresAt    int64             `json:"expiresAt,omitempty"`
	Domain       string            `json:"domain,omitempty"`
	APIHost      string            `json:"apiHost,omitempty"`
	Region       string            `json:"region,omitempty"`
	Extra        map[string]string `json:"extra,omitempty"`
}

type authIdent struct {
	UID      string `json:"uid,omitempty"`
	Nickname string `json:"nickname,omitempty"`
	Region   string `json:"region,omitempty"`
}

// SaveAtomic 原子写回 a.FilePath（tmp + rename，0600）。
//
// ⚠️ 续期成功后**必须**立刻调用（不变量 20）：STS 每次续期都可能轮换 refresh_token，
// 不落盘就会在下次进程启动后丢掉新值 → 账号失效。
func (a *Auth) SaveAtomic() error {
	if strings.TrimSpace(a.FilePath) == "" {
		return os.ErrInvalid
	}
	a.RLock()
	body := authFile{
		Auth: authBody{
			AccessToken:  a.AccessToken,
			RefreshToken: a.RefreshToken,
			ExpiresAt:    a.ExpiresAt,
			Domain:       a.Domain,
			APIHost:      a.APIHost,
			Region:       a.Region,
			Extra:        copyExtra(a.Extra),
		},
		Account: authIdent{UID: a.UID, Nickname: a.Nickname, Region: a.Region},
	}
	path := a.FilePath
	a.RUnlock()
	return writeJSON(path, body)
}

// copyExtra 复制 Extra（避免落盘期间被续期路径改写）。
func copyExtra(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// writeJSON 原子写 JSON（目录 0700、文件 0600）。
func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

// Store 管理 <data>/auths 下的 codearts 凭据文件。
type Store struct {
	Dir string
}

// NewStore 打开凭据目录（<data>/auths）。
func NewStore(dataDir string) *Store {
	return &Store{Dir: filepath.Join(dataDir, "auths")}
}

// Path 返回 name 对应的绝对路径。
func (s *Store) Path(name string) string {
	if !strings.HasSuffix(name, ".json") {
		name += ".json"
	}
	return filepath.Join(s.Dir, filepath.Base(name))
}

// AuthName 由 uid 生成文件名（不含目录）。
func AuthName(uid string) string { return "codearts-" + SanitizeFileID(uid) + ".json" }

// Load 按文件名或 uid 读一个账号。
func (s *Store) Load(name string) (*Auth, error) {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "" {
		return nil, os.ErrNotExist
	}
	if !strings.HasSuffix(name, ".json") {
		name += ".json"
	}
	return loadAuthFile(filepath.Join(s.Dir, name))
}

// Save 把账号写回磁盘，返回文件名。
//
// 文件名优先级：**已有文件名** > 由 uid 推导。
// 理由：用户可以把凭据文件重命名成任意 `codearts-*.json`（面板里就是这么区分
// 「工作号 / 生活号」的），若按 uid 重算，续期会把同一份凭据写成第二个文件，
// 于是每次刷新都多一条重复账号。
func (s *Store) Save(a *Auth) (string, error) {
	if a == nil {
		return "", os.ErrInvalid
	}
	name := AuthName(a.UID)
	if cur := filepath.Base(strings.TrimSpace(a.FilePath)); strings.HasPrefix(cur, "codearts-") &&
		strings.HasSuffix(cur, ".json") && cur != "codearts-.json" {
		name = cur
	}
	path := filepath.Join(s.Dir, name)
	a.Lock()
	a.FilePath = path
	a.Unlock()
	if err := a.SaveAtomic(); err != nil {
		return "", err
	}
	return name, nil
}

// List 列出目录下所有 codearts 凭据（按文件名排序）。
func (s *Store) List() ([]*Auth, error) { return LoadCodeArtsDir(s.Dir) }

// Delete 删除一个凭据文件（不存在不算错误）。
func (s *Store) Delete(name string) error {
	err := os.Remove(s.Path(name))
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// FindByUID 按 uid 查找账号（找不到返回 os.ErrNotExist）。
func (s *Store) FindByUID(uid string) (*Auth, error) {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return nil, os.ErrNotExist
	}
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, a := range all {
		if strings.TrimSpace(a.UID) == uid {
			return a, nil
		}
	}
	return nil, os.ErrNotExist
}

// LoadCodeArtsDir 读取目录下所有 codearts-*.json（登录包复用已有 UID 时也要用）。
func LoadCodeArtsDir(dir string) ([]*Auth, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []*Auth
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || !strings.HasPrefix(name, "codearts-") {
			continue
		}
		a, err := loadAuthFile(filepath.Join(dir, name))
		if err != nil {
			// 单个坏文件不该让整个列表失败（用户可手工修或删）。
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// loadAuthFile 读一个凭据文件（嵌套形优先，兼容扁平形）。
func loadAuthFile(path string) (*Auth, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	a := &Auth{FilePath: path, Extra: map[string]string{}}
	// 先试嵌套形。
	var nested authFile
	if json.Unmarshal(raw, &nested) == nil && strings.TrimSpace(nested.Auth.AccessToken) != "" {
		a.AccessToken = nested.Auth.AccessToken
		a.RefreshToken = nested.Auth.RefreshToken
		a.ExpiresAt = normalizeSec(nested.Auth.ExpiresAt)
		a.Domain = nested.Auth.Domain
		a.APIHost = nested.Auth.APIHost
		a.Region = firstNonEmpty(nested.Auth.Region, nested.Account.Region)
		a.UID = nested.Account.UID
		a.Nickname = nested.Account.Nickname
		for k, v := range nested.Auth.Extra {
			a.Extra[k] = v
		}
		if a.UID == "" {
			a.UID = firstNonEmpty(a.Extra[ExtraUserID], a.Extra[ExtraDomainID], a.AccessToken)
		}
		return a, nil
	}
	// 再试扁平形。
	var flat map[string]any
	if err := json.Unmarshal(raw, &flat); err != nil {
		return nil, err
	}
	a.AccessToken = strOf(flat["accessToken"])
	if a.AccessToken == "" {
		a.AccessToken = strOf(flat["access_token"])
	}
	if a.AccessToken == "" {
		return nil, os.ErrInvalid
	}
	a.RefreshToken = firstNonEmpty(strOf(flat["refreshToken"]), strOf(flat["refresh_token"]))
	a.ExpiresAt = parseExpiresAny(flat["expiresAt"])
	if a.ExpiresAt == 0 {
		a.ExpiresAt = parseExpiresAny(flat["expires_at"])
	}
	a.Domain = firstNonEmpty(strOf(flat["domain"]), domainConst)
	a.APIHost = firstNonEmpty(strOf(flat["apiHost"]), strOf(flat["api_host"]), APIBase)
	a.UID = firstNonEmpty(strOf(flat["uid"]), strOf(flat["UID"]))
	a.Nickname = firstNonEmpty(strOf(flat["nickname"]), strOf(flat["Nickname"]))
	a.Region = firstNonEmpty(strOf(flat["region"]), strOf(flat["Region"]))
	if ex, ok := flat["extra"].(map[string]any); ok {
		for k, v := range ex {
			if s := strOf(v); s != "" {
				a.Extra[k] = s
			}
		}
	}
	if a.UID == "" {
		a.UID = firstNonEmpty(a.Extra[ExtraUserID], a.Extra[ExtraDomainID], a.AccessToken)
	}
	return a, nil
}

// strOf 取字符串（数字/布尔转文本，其余给空串）。
func strOf(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

// parseExpiresAny 解析到期时间（Unix 秒数字 / 数字字符串 / RFC3339）。
func parseExpiresAny(v any) int64 {
	switch t := v.(type) {
	case float64:
		return normalizeSec(int64(t))
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return normalizeSec(n)
		}
		if sec, ok := parseISOTime(s); ok {
			return sec
		}
	}
	return 0
}

// normalizeSec 把毫秒时间戳归一到秒（>1e12 视为毫秒）。
func normalizeSec(v int64) int64 {
	if v > 1e12 {
		return v / 1000
	}
	return v
}
