// daemon.go 控制面：方法表、配置、账号、目录、额度、统计。
//
// 结构照 raccoon-ext/qwenwork-ext 的 channel 层：Daemon 持有 dataDir 与各子存储，
// registry 注册协议方法，worker.go 只负责 chat.generate。
package channel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"wild-work3/codearts-ext/internal/codearts"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/jsonl"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// PluginID 渠道标识（也是模型前缀与凭据文件名前缀）。
const PluginID = "codearts"

// Log 渠道日志出口（main 装配时注入；nil 时静默）。
var Log *cli.Logger

func logf(format string, a ...any) {
	if Log != nil {
		Log.Infof(format, a...)
	}
}

// Manifest 插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "华为云 CodeArts Agent",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "CodeArts", Config: map[string]any{}}},
		Version:         "1.0.1",
		Protocol: meta.ProtocolRng{
			Min: 1,
			Max: 1,
		},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh", "accounts.checkin",
				"models.list", "credits.get", "stats.get",
				"health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:        "codearts",
		Color:       "#c7000b",
		Description: "华为云 CodeArts Agent 渠道（OAuth + DPoP 登录，临时 AK/SK 签名请求，含免费额度目录与积分签到）",
	}
}

// Daemon 控制面状态。
type Daemon struct {
	dataDir string
	store   *codearts.Store
	flow    *codearts.FlowStore
	stat    *stat.Store
}

// NewDaemon 打开数据目录下的各子存储。
func NewDaemon(dataDir string) *Daemon {
	return &Daemon{
		dataDir: dataDir,
		store:   codearts.NewStore(dataDir),
		flow:    codearts.NewFlowStore(dataDir),
		stat:    stat.OpenFor(dataDir, PluginID),
	}
}

// Serve 以指定模式服务协议（call = 单次调用，stdio = 长驻）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	codearts.Logf = logf
	d := NewDaemon(dataDir)
	if d.flow != nil {
		d.flow.GC()
	}
	r := registry(d)
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效）。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	_ = plugin.ModeCall // 唯一形态（W3-65）：control/conversation 都只走 call
	return r.ServeOnce(ctx, in, out)
}

// registry 组装方法表。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return mustJSON(map[string]any{"config": d.loadConfig()}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := parseConfig(p)
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.Client, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", d.authMethods)
	r.Handle("auth.begin", d.authBegin)
	r.Handle("auth.status", d.authStatus)
	r.Handle("auth.finish", d.authFinish)
	r.Handle("auth.cancel", d.authCancel)

	r.Handle("accounts.list", d.accountsList)
	r.Handle("accounts.resource_detail", d.resourceDetail)
	r.Handle("accounts.refresh", d.accountRefresh)
	r.Handle("accounts.checkin", d.accountCheckin)

	r.Handle("models.list", d.modelsList)
	r.Handle("credits.get", d.creditsGet)
	r.Handle("stats.get", d.statsGet)
	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

func (d *Daemon) configPath() string { return filepath.Join(d.dataDir, "config.json") }

// loadConfig 读 <data>/config.json（不存在或损坏时返回默认配置）。
func (d *Daemon) loadConfig() codearts.Config {
	raw, err := os.ReadFile(d.configPath())
	if err != nil {
		return codearts.Config{}
	}
	return parseConfig(raw)
}

// saveConfig 原子写配置（目录 0700、文件 0600）。
func (d *Daemon) saveConfig(cfg codearts.Config) error {
	if d.dataDir == "" {
		return errors.New("未指定数据目录")
	}
	if err := os.MkdirAll(d.dataDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.configPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.configPath())
}

// parseConfig 解析配置：兼容 `{"config":{…}}` 与直接对象两种形态。
func parseConfig(p Raw) codearts.Config {
	if len(p) == 0 {
		return codearts.Config{}
	}
	var wrap struct {
		Config json.RawMessage `json:"config"`
	}
	if err := json.Unmarshal(p, &wrap); err == nil && len(wrap.Config) > 0 {
		return codearts.ParseConfig(wrap.Config)
	}
	return codearts.ParseConfig(p)
}

// channelConfig 从请求里取 channel_config。
func channelConfig(raw Raw) codearts.Config {
	var wrap struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil || len(wrap.ChannelConfig) == 0 {
		return codearts.Config{}
	}
	return codearts.ParseConfig(wrap.ChannelConfig)
}

// mergeConfig 用请求级 channel_config 覆盖磁盘配置（非零值优先）。
func mergeConfig(base, in codearts.Config) codearts.Config {
	if in.Region != "" {
		base.Region = in.Region
	}
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout > 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	if in.BenefitBaseURL != "" {
		base.BenefitBaseURL = in.BenefitBaseURL
	}
	if in.STSURL != "" {
		base.STSURL = in.STSURL
	}
	if in.Auth != "" {
		base.Auth = in.Auth
	}
	return base
}

// uidOf 取请求里的 account_uid。
func uidOf(p Raw) string {
	var wrap struct {
		AccountUID string `json:"account_uid"`
	}
	if err := json.Unmarshal(p, &wrap); err != nil {
		return ""
	}
	return strings.TrimSpace(wrap.AccountUID)
}

// configSchema 配置项声明。
//
// base_url 是**联调必需**项（协议要求可指向自建反代/假服务），故即便大多数用户用不到
// 也必须暴露；timeout 默认 300 秒与其余渠道保持一致。
func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     300,
				"description": "控制面请求超时（秒）；对话流不设总超时",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"default":     codearts.APIBase,
				"description": "高级：覆盖对话/控制面基址（联调/自建反代用）",
			},
			"benefit_base_url": map[string]any{
				"type":        "string",
				"title":       "免费额度目录基址",
				"default":     codearts.BenefitBase,
				"description": "高级：benefit 模型目录主机（与对话面是不同主机，仅联调时覆盖）",
			},
			"sts_url": map[string]any{
				"type":        "string",
				"title":       "STS 换发端点",
				"default":     codearts.STSTokenURL,
				"description": "高级：OAuth 授权码 / refresh_token 换临时 AK/SK 的端点（仅联调时覆盖）",
			},
			"region": map[string]any{
				"type":        "string",
				"title":       "区域",
				"default":     codearts.RegionDefault,
				"description": "华为云区域（仅展示与统计用）",
			},
			"auth": map[string]any{
				"type":        "string",
				"title":       "指定凭据",
				"description": "指定使用某个凭据文件名（多账号时用）",
			},
		},
	}
}

// ---------------------------------------------------------------------------
// 登录
// ---------------------------------------------------------------------------

// authMethods 声明本渠道的登录范式。
func (d *Daemon) authMethods(_ context.Context, _ Raw) (Raw, *Err) {
	return mustJSON(authflow.MethodsResult{
		Region: codearts.RegionDefault,
		Methods: []authflow.Method{{
			ID:    "loopback",
			Type:  authflow.TypeLoopback,
			Label: "浏览器登录（华为云授权）",
			Description: "打开华为云 CodeArts 授权页完成登录。回调端口随机取 ≥10000，" +
				"完成后浏览器会自动跳回本机；若浏览器在另一台机器上，可复制地址栏 URL 粘贴回来。",
			Region:  codearts.RegionDefault,
			Default: true,
		}},
		Note: "凭据（临时 AK/SK + refresh_token）只写入插件私有目录，绝不经 IPC 传输。" +
			"授权页的 code_challenge_method 必须是字面量 SHA-256（写 S256 会静默回退旧 ticket 流程）。",
	}), nil
}

// authBegin 起一条登录流程：先落盘流程元数据，再起分离的 login 子进程持有回调口。
func (d *Daemon) authBegin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	id, err := codearts.PrepareFlow(d.flow, cfg.Base(), cfg.STSURL)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "创建登录流程失败: %v", err)
	}
	d.spawnLogin(id)
	f, err := d.waitFlowURL(ctx, id, 5*time.Second)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "登录子进程未就绪: %v", err)
	}
	return mustJSON(authflow.BeginResult{
		FlowID:           id,
		Type:             authflow.TypeLoopback,
		Method:           "loopback",
		AuthURL:          f.AuthURL,
		State:            string(authflow.StateWaitingUser),
		Prompt:           "请在打开的浏览器页面完成华为云授权，完成后会自动跳回本机（也可把地址栏 URL 粘贴回来）。",
		CanPasteCallback: true,
		NextPollMS:       2000,
		ExpiresAt:        f.ExpiresAt().Format(time.RFC3339),
	}), nil
}

// spawnLogin 起 `login --flow <id>` 子进程（分离：不接管它的 stdout，避免污染协议流）。
func (d *Daemon) spawnLogin(flowID string) {
	exe, err := os.Executable()
	if err != nil {
		logf("codearts: 取可执行路径失败: %v", err)
		return
	}
	args := []string{"login", "--flow", flowID}
	if d.dataDir != "" {
		args = append(args, "--data", d.dataDir)
	}
	cmd := exec.Command(exe, args...)
	if err := cmd.Start(); err != nil {
		logf("codearts: 启动登录子进程失败: %v", err)
		return
	}
	go func() { _ = cmd.Wait() }()
}

// waitFlowURL 轮询流程文件直到 AuthURL 就绪。
func (d *Daemon) waitFlowURL(ctx context.Context, flowID string, timeout time.Duration) (*codearts.Flow, error) {
	deadline := time.Now().Add(timeout)
	for {
		f, err := d.flow.Load(flowID)
		if err == nil && f.AuthURL != "" {
			return f, nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("等待登录地址超时")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// authStatus 返回流程状态（错误放 Error 字段，方法本身不失败——面板要能持续轮询）。
func (d *Daemon) authStatus(_ context.Context, p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	_ = json.Unmarshal(p, &req)
	f, err := d.flow.Load(req.FlowID)
	if err != nil {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Error: &authflow.Error{Kind: errkind.NotFound, Message: "登录流程不存在或已过期"},
		}), nil
	}
	switch f.State {
	case codearts.FlowSuccess:
		res := authflow.StatusResult{
			State: authflow.StateSuccess,
			Account: &authflow.Account{
				UID:       f.UID,
				Nickname:  f.Nickname,
				ChannelID: PluginID,
				Region:    codearts.RegionDefault,
				LoginKind: string(authflow.TypeLoopback),
				AuthFile:  f.AuthFile,
			},
		}
		if a, err := d.store.Load(f.AuthFile); err == nil {
			res.Account.UID = firstNonEmpty(a.UID, res.Account.UID)
			res.Account.Nickname = firstNonEmpty(a.Nickname, res.Account.Nickname)
			res.Account.ExpiresAt = a.ExpiresAtText()
		}
		return mustJSON(res), nil
	case codearts.FlowFailed:
		msg := firstNonEmpty(f.Error, "登录失败")
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Error: &authflow.Error{Kind: errkind.Auth, Message: msg},
		}), nil
	case codearts.FlowExpired:
		return mustJSON(authflow.StatusResult{
			State: authflow.StateExpired,
			Error: &authflow.Error{Kind: errkind.Auth, Message: "登录流程已过期，请重新发起"},
		}), nil
	case codearts.FlowCancelled:
		return mustJSON(authflow.StatusResult{State: authflow.StateCancelled}), nil
	default:
		return mustJSON(authflow.StatusResult{
			State:      authflow.StateWaitingUser,
			NextPollMS: 2000,
			Hint:       "等待浏览器回调…",
		}), nil
	}
}

// authFinish 手动提交回调地址（loopback 跨机登录的唯一兜底）。
//
// 必须返回**完整 StatusResult**：网关只会缓存这里回的结果，精简返回会导致账号落不了库。
func (d *Daemon) authFinish(_ context.Context, p Raw) (Raw, *Err) {
	var req authflow.FinishRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "参数解析失败: %v", err)
	}
	raw := strings.TrimSpace(req.CallbackURL)
	if raw == "" {
		raw = strings.TrimSpace(req.Values["code"])
	}
	if raw == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请提供回调地址或授权码")
	}
	if _, err := codearts.FinishWithCallbackURL(d.flow, d.store, req.FlowID, raw); err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "%v", err)
	}
	return d.authStatus(context.Background(), mustJSON(authflow.StatusRequest{FlowID: req.FlowID}))
}

// authCancel 取消流程（删除流程文件；子进程的 1s ticker 会发现并退出）。
func (d *Daemon) authCancel(_ context.Context, p Raw) (Raw, *Err) {
	var req authflow.CancelRequest
	_ = json.Unmarshal(p, &req)
	ok := d.flow.Delete(req.FlowID) == nil
	return mustJSON(map[string]any{"ok": ok}), nil
}

// ---------------------------------------------------------------------------
// 账号
// ---------------------------------------------------------------------------

// accountsList 列出已落盘凭据。
func (d *Daemon) accountsList(_ context.Context, _ Raw) (Raw, *Err) {
	auths, err := d.store.List()
	if err != nil {
		return mustJSON(map[string]any{"accounts": []meta.AccountInfo{}}), nil
	}
	out := make([]meta.AccountInfo, 0, len(auths))
	for _, a := range auths {
		status := "ok"
		if a.Expired() {
			status = "expired"
		}
		out = append(out, meta.AccountInfo{
			UID:       a.UID,
			Nickname:  a.Nickname,
			Status:    status,
			LoginKind: string(authflow.TypeLoopback),
			ExpiresAt: a.ExpiresAtText(),
			ChannelID: PluginID,
			Region:    firstNonEmpty(a.Region, codearts.RegionDefault),
			Prefixes:  []string{PluginID},
			AuthFile:  a.FileName(),
		})
	}
	return mustJSON(map[string]any{"accounts": out}), nil
}

// resourceDetail 返回**裸数组**（协议规定，不带信封）。
func (d *Daemon) resourceDetail(_ context.Context, p Raw) (Raw, *Err) {
	cfg := mergeConfig(d.loadConfig(), parseConfig(p))
	a, c, err := d.account(uidOf(p), cfg)
	if err != nil {
		return mustJSON([]meta.ResourceItem{}), nil
	}
	_, items, err := c.UserResourceDetail(a)
	if err != nil {
		logf("codearts: 查额度失败 uid=%s err=%v", a.UID, err)
		return mustJSON([]meta.ResourceItem{}), nil
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(items), nil
}

// creditsGet 返回额度（失败时 balance 为 null，而不是 0——0 会被误当「余额为零」）。
func (d *Daemon) creditsGet(_ context.Context, p Raw) (Raw, *Err) {
	cfg := mergeConfig(d.loadConfig(), parseConfig(p))
	a, c, err := d.account(uidOf(p), cfg)
	if err != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}, "unit": "credits"}), nil
	}
	total, items, err := c.UserResourceDetail(a)
	if err != nil {
		logf("codearts: 取额度失败 uid=%s err=%v", a.UID, err)
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}, "unit": "credits"}), nil
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(map[string]any{"balance": total, "items": items, "unit": "credits"}), nil
}

// accountRefresh 用 refresh_token 换新的临时 AK/SK（STS 续期）。
func (d *Daemon) accountRefresh(_ context.Context, p Raw) (Raw, *Err) {
	cfg := mergeConfig(d.loadConfig(), parseConfig(p))
	uid := uidOf(p)
	if uid == "" {
		var req struct {
			UID string `json:"uid"`
		}
		_ = json.Unmarshal(p, &req)
		uid = strings.TrimSpace(req.UID)
	}
	a, c, err := d.account(uid, cfg)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "%v", err)
	}
	if strings.TrimSpace(a.RefreshToken) == "" {
		return nil, errf(errkind.SessionDead, errkind.ScopeAccount,
			"该账号没有 refresh_token（旧 ticket 凭据无法静默续期，需重新登录）")
	}
	if err := c.RefreshToken(a); err != nil {
		return nil, errf(codearts.KindOf(err), scopeOfKind(codearts.KindOf(err)), "%v", err)
	}
	if _, err := d.store.Save(a); err != nil {
		return nil, errf(errkind.Client, errkind.ScopeAccount, "保存续期凭据失败: %v", err)
	}
	return mustJSON(map[string]any{
		"ok":        true,
		"uid":       a.UID,
		"expiresAt": a.ExpiresAtText(),
		"message":   "已刷新临时凭据",
	}), nil
}

// accountCheckin 每日签到（华为云活动 USER_LOGIN）。
func (d *Daemon) accountCheckin(_ context.Context, p Raw) (Raw, *Err) {
	cfg := mergeConfig(d.loadConfig(), parseConfig(p))
	a, c, err := d.account(uidOf(p), cfg)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "%v", err)
	}
	rep, err := c.DailyCheckinReport(a)
	if err != nil {
		return nil, errf(codearts.KindOf(err), scopeOfKind(codearts.KindOf(err)), "%v", err)
	}
	return mustJSON(map[string]any{
		"status": string(rep.Status),
		"msg":    rep.Msg,
		"amount": rep.Amount,
	}), nil
}

// account 取一个可用账号（必要时先续期）。
func (d *Daemon) account(uid string, cfg codearts.Config) (*codearts.Auth, *codearts.Client, error) {
	a, err := d.pickAuth(uid, cfg)
	if err != nil {
		return nil, nil, err
	}
	c := cfg.NewClient()
	if a.Expired() && strings.TrimSpace(a.RefreshToken) != "" {
		if err := c.RefreshToken(a); err != nil {
			return nil, nil, err
		}
		if _, err := d.store.Save(a); err != nil {
			logf("codearts: 续期后落盘失败 uid=%s err=%v", a.UID, err)
		}
	}
	return a, c, nil
}

// pickAuth 按 uid → 配置指定 → 列表顺序挑凭据。
func (d *Daemon) pickAuth(uid string, cfg codearts.Config) (*codearts.Auth, error) {
	auths, err := d.store.List()
	if err != nil || len(auths) == 0 {
		return nil, errors.New("该渠道尚未登录，请先在面板完成登录")
	}
	want := strings.TrimSpace(uid)
	if want == "" {
		want = strings.TrimSpace(cfg.Auth)
	}
	if want != "" {
		for _, a := range auths {
			if a.UID == want || a.FileName() == want || strings.TrimSuffix(a.FileName(), ".json") == want {
				return a, nil
			}
		}
		return nil, errors.New("指定的凭据不存在: " + want)
	}
	return auths[0], nil
}

// ---------------------------------------------------------------------------
// 模型
// ---------------------------------------------------------------------------

// modelsList 返回模型目录（ID 已带 `codearts/` 前缀）。
//
// 无凭据时回落静态表：面板在没有登录的情况下也要能展示可选模型。
func (d *Daemon) modelsList(_ context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, c, err := d.account(uidOf(p), cfg)
	if err != nil {
		return mustJSON(map[string]any{"models": prefixModels(codearts.StaticModels())}), nil
	}
	ms, ferr := c.FetchModels(a)
	if ferr != nil || len(ms) == 0 {
		ms = codearts.StaticModels()
	}
	return mustJSON(map[string]any{"models": prefixModels(ms)}), nil
}

// prefixModels 给每个模型 ID 加渠道前缀（协议要求 ID 已带前缀）。
func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = codearts.PrefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

// ---------------------------------------------------------------------------
// 统计
// ---------------------------------------------------------------------------

// statsGet 返回近 N 天统计（默认 7 天）。
func (d *Daemon) statsGet(_ context.Context, p Raw) (Raw, *Err) {
	var req struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &req)
	days := req.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summarize(nil)), nil
	}
	return mustJSON(stat.Summarize(d.stat.Query(days))), nil
}

// recordChat 落一条对话统计（未上报的 token 记 -1，而不是 0——0 是真实值）。
func (d *Daemon) recordChat(a *codearts.Auth, model string, ok bool, kind string, usage *chat.Usage, timeMs, firstTokenMs int64) {
	if d.stat == nil {
		return
	}
	rec := stat.Record{
		TS:               time.Now().Format(time.RFC3339),
		Kind:             stat.KindChat,
		Channel:          PluginID,
		Account:          a.UID,
		Region:           a.Region,
		Model:            model,
		OK:               ok,
		ErrKind:          kind,
		PromptTokens:     -1,
		CompletionTokens: -1,
		TotalTokens:      -1,
		TimeMs:           int(timeMs),
		FirstTokenMs:     int(firstTokenMs),
	}
	if usage != nil {
		if usage.PromptTokens > 0 {
			rec.PromptTokens = usage.PromptTokens
		}
		if usage.CompletionTokens > 0 {
			rec.CompletionTokens = usage.CompletionTokens
		}
		if usage.TotalTokens > 0 {
			rec.TotalTokens = usage.TotalTokens
		} else if rec.PromptTokens > 0 && rec.CompletionTokens > 0 {
			rec.TotalTokens = rec.PromptTokens + rec.CompletionTokens
		}
		if usage.Cache != nil {
			rec.CachedTokens = usage.Cache.Cached
			rec.CachedReported = usage.Cache.CachedReported || usage.Cache.WriteReported
		}
	}
	d.stat.Append(rec)
}

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

// firstNonEmpty 返回第一个非空（去空白）值。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

var _ = jsonl.RawMessage(nil)
