// codearts-ext：华为云 CodeArts Agent 渠道插件。
//
// 命令行形态（契约见 protocol/docs/PLUGIN_CLI.md）：
//
//	codearts-ext.exe <command> --data <dir> [--switch value ...]
//
//	call          协议本体：stdin 读一帧 invoke → 事件 + result → 退出（core 的调用方式）
//	manifest      输出 manifest.json
//	ping          控制面逐项自检
//	login         发起浏览器登录（--wait N 则轮询到成功；--flow 复用一个已建流程）
//	status        查一次登录状态（--flow）
//	accounts      列出已保存账号（脱敏，不含凭据）
//	models        拉模型列表（带 codearts/ 前缀）
//	chat          直接对话，正文打到 stdout
//
// 数据目录（W3-22）：<data>/{auths,logs,stat}；登录流程状态在 <data>/auths/flows/。
// 凭据文件 <data>/auths/codearts-<uid>.json。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"wild-work3/codearts-ext/internal/channel"
	"wild-work3/codearts-ext/internal/codearts"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/plugin"
)

// dataDirGlobal 是本次进程解析出的数据目录（便利命令要显式传给子进程）。
var dataDirGlobal string

func main() {
	app := cli.NewApp("codearts-ext", "华为云 CodeArts Agent 渠道插件（OAuth + DPoP 登录）", "call")
	channelManifest := channel.Manifest()
	app.SetManifestVersion(channelManifest.ID, channelManifest.Version,
		channelManifest.Protocol.Min, channelManifest.Protocol.Max) // --version 自报身份（W3-57）

	// ---- 协议本体 ----
	cCall := app.Cmd("call", "协议本体：一次性执行一条 invoke（core 的调用方式）")
	pCall := cCall.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）")
	cManifest := app.Cmd("manifest", "输出 manifest.json")
	pManOut := cManifest.Str("out", "", "写到文件（缺省打到 stdout）")

	// ---- 便利命令 ----
	cPing := app.Cmd("ping", "控制面逐项自检")
	nPing := addNetFlags(cPing)
	cLogin := app.Cmd("login", "发起浏览器登录（--wait N 则轮询到成功）")
	nLogin := addNetFlags(cLogin)
	loginWait := cLogin.Int("wait", 0, "轮询等待秒数（0=只打印 auth_url 与 flow_id）")
	loginFlow := cLogin.Str("flow", "", "复用一个已创建的登录流程 ID（auth.begin 内部调用）")
	cStatus := app.Cmd("status", "查询一次登录状态")
	nStatus := addNetFlags(cStatus)
	statusFlow := cStatus.Str("flow", "", "登录流程 ID（login 命令输出）")
	cAccounts := app.Cmd("accounts", "列出已保存账号（脱敏）")
	nAccounts := addNetFlags(cAccounts)
	cModels := app.Cmd("models", "拉取模型列表（带 codearts/ 前缀）")
	nModels := addNetFlags(cModels)
	cChat := app.Cmd("chat", "发起一次对话，正文打到 stdout")
	nChat := addNetFlags(cChat)
	chatModel := cChat.Str("model", os.Getenv("WW3_MODEL"), "模型名，如 codearts/glm-5.3-flash")
	chatPrompt := cChat.Str("prompt", "你好，请用一句话自我介绍", "提示词")
	chatRaw := cChat.Str("raw", "", "直接给出 chat.generate 的 JSON 请求体（调试用，覆盖 --prompt）")

	cmd, err := app.Parse(os.Args[1:])
	if err != nil {
		if err == cli.ErrHelp {
			return
		}
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(2)
	}

	var dataFlag string
	switch cmd.CmdName() {
	case "call":
		dataFlag = *pCall
	case "ping":
		dataFlag = *nPing.data
	case "login":
		dataFlag = *nLogin.data
	case "status":
		dataFlag = *nStatus.data
	case "accounts":
		dataFlag = *nAccounts.data
	case "models":
		dataFlag = *nModels.data
	case "chat":
		dataFlag = *nChat.data
	}
	dataDirGlobal = cli.ResolveData(dataFlag)
	// manifest 是纯元数据命令（core/gateway 安装对表会跑它），不该为它建数据目录：
	// core 调 `exe manifest` 时不带 --data，若这里无条件 NewLogger，日志会落到 exe 所在
	// 目录（plugins/<id>/logs/），污染安装树（W3-58）。
	if cmd.CmdName() != "manifest" {
		channel.Log, _ = cli.NewLogger("codearts", cli.LogPath(dataDirGlobal, "codearts"))
		if channel.Log != nil {
			defer channel.Log.Close()
		}
	}

	switch cmd.CmdName() {
	case plugin.ModeCall:
		if err := channel.Serve(context.Background(), dataDirGlobal, os.Stdin, os.Stdout); err != nil {
			fail("%s 退出: %v", cmd.CmdName(), err)
		}
	case "manifest":
		b, _ := json.MarshalIndent(channel.Manifest(), "", "  ")
		if *pManOut != "" {
			if err := os.WriteFile(*pManOut, append(b, '\n'), 0o644); err != nil {
				fail("写 %s 失败: %v", *pManOut, err)
			}
			fmt.Fprintf(os.Stderr, "已写出 %s\n", *pManOut)
			return
		}
		fmt.Println(string(b))
	case "login":
		runLogin(nLogin.cfg(), *loginFlow, *loginWait)
	case "status":
		runStatus(nStatus.cfg(), *statusFlow)
	case "accounts":
		runAccounts(nAccounts.cfg())
	case "models":
		runModels(nModels.cfg())
	case "chat":
		runChat(nChat.cfg(), *nChat.auth, *chatModel, *chatPrompt, *chatRaw)
	case "ping":
		runPing(nPing.cfg())
	default:
		fail("未知命令: %s", cmd.CmdName())
	}
}

// netFlags 是 §3 契约网络开关。
type netFlags struct {
	data    *string
	config  *string
	region  *string
	auth    *string
	proxy   *string
	baseURL *string
	// benefitBaseURL / stsURL 只在联调本地假上游时用（本渠道是三台不同主机）。
	benefitBaseURL *string
	stsURL         *string
	timeout        *int
}

func addNetFlags(c *cli.Command) *netFlags {
	n := &netFlags{
		data:    c.Str("data", "", "插件数据目录（缺省 $WW3_DATA，再缺省 exe 目录）"),
		config:  c.Str("config", "", "渠道配置 JSON，或 @文件路径"),
		region:  c.Str("region", os.Getenv("WW3_REGION"), "区域（默认 cn-north-4）"),
		auth:    c.Str("auth", os.Getenv("WW3_AUTH"), "凭据标识（auths/ 文件名去后缀）"),
		proxy:   c.Str("proxy", os.Getenv("WW3_PROXY"), "出站代理"),
		baseURL: c.Str("base-url", os.Getenv("WW3_BASE_URL"), "上游基址覆盖（联调/自建反代）"),
		benefitBaseURL: c.Str("benefit-base-url", os.Getenv("WW3_BENEFIT_BASE_URL"),
			"免费额度目录基址覆盖（仅联调）"),
		stsURL: c.Str("sts-url", os.Getenv("WW3_STS_URL"),
			"STS 换发端点覆盖（仅联调）"),
	}
	n.timeout = c.Int("timeout", 300, "上游超时（秒）")
	return n
}

// cfg 组装渠道配置：--config 为底，其余显式开关覆盖。
func (n *netFlags) cfg() map[string]any {
	cfg := map[string]any{}
	if s := *n.config; s != "" {
		if err := json.Unmarshal([]byte(cli.ConfigArg(s)), &cfg); err != nil {
			fail("--config 解析失败: %v", err)
		}
	}
	if v := *n.region; v != "" {
		cfg["region"] = v
	} else {
		cfg["region"] = codearts.RegionDefault
	}
	if v := *n.baseURL; v != "" {
		cfg["base_url"] = v
	}
	if v := *n.benefitBaseURL; v != "" {
		cfg["benefit_base_url"] = v
	}
	if v := *n.stsURL; v != "" {
		cfg["sts_url"] = v
	}
	if v := *n.proxy; v != "" {
		cfg["proxy"] = v
	}
	if *n.timeout > 0 {
		cfg["timeout"] = *n.timeout
	}
	return cfg
}

// callOnce 起一个一次性子进程调一个方法（与 core 的调用方式完全一致，不存在 CLI 专用捷径）。
// --data 必须显式传给子进程，否则子进程按 $WW3_DATA / exe 目录解析，会与父进程分裂。
func callOnce(method string, params any) string {
	r, err := spawnInvoke(method, params)
	if err != nil {
		fail("%s 失败: %v", method, err)
	}
	return r
}

// spawnInvoke 起一次性子进程调一个方法并返回裸 result。
func spawnInvoke(method string, params any) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("codearts-call", exe, args, channel.Log)
	if err != nil {
		return "", err
	}
	defer p.Close()
	r, err := p.InvokeSimple(context.Background(), method, params)
	if err != nil {
		return "", err
	}
	return string(r.Raw), nil
}

// runLogin 发起 loopback 登录。
//
// 两条入口：
//   - 无 --flow：走协议 auth.begin（控制面同款路径，会拉起持有回调口的子进程），
//     再在本进程轮询 auth.status；
//   - 有 --flow：本进程就是那个持有回调口的子进程（由 auth.begin 拉起），
//     直接跑 RunLoopback，把授权地址写进流程文件供控制面读取。
func runLogin(cfg map[string]any, flowID string, waitSec int) {
	if flowID != "" {
		runLoginWorker(cfg, flowID)
		return
	}
	var br struct {
		FlowID           string `json:"flow_id"`
		AuthURL          string `json:"auth_url"`
		CanPasteCallback bool   `json:"can_paste_callback"`
	}
	_ = json.Unmarshal([]byte(callOnce("auth.begin",
		map[string]any{"method": "loopback", "config": cfg})), &br)
	fmt.Fprintf(os.Stderr, "请打开以下地址完成华为云授权：\n%s\n", br.AuthURL)
	fmt.Fprintln(os.Stderr, "（若浏览器在另一台机器上，登录后把地址栏整条 URL 粘贴到面板即可）")
	fmt.Println(br.FlowID) // stdout 只输出 flow_id，便于脚本消费

	if waitSec <= 0 {
		return
	}
	deadline := time.Now().Add(time.Duration(waitSec) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		var st struct {
			State   string `json:"state"`
			Hint    string `json:"hint"`
			Account *struct {
				UID      string `json:"uid"`
				Nickname string `json:"nickname"`
				AuthFile string `json:"auth_file"`
			} `json:"account"`
		}
		_ = json.Unmarshal([]byte(callOnce("auth.status",
			map[string]any{"flow_id": br.FlowID, "config": cfg})), &st)
		fmt.Fprintf(os.Stderr, "  [status] %s %s\n", st.State, st.Hint)
		if st.State == "success" {
			if st.Account != nil {
				fmt.Fprintf(os.Stderr, "登录成功：%s（auth=%s）\n", st.Account.Nickname, st.Account.AuthFile)
			}
			return
		}
		if st.State == "failed" || st.State == "expired" || st.State == "cancelled" {
			fail("登录失败：%s", st.Hint)
		}
	}
}

// runLoginWorker 跑持有回调口的登录子进程（由 auth.begin 拉起，或 login --flow 手动调用）。
func runLoginWorker(cfg map[string]any, flowID string) {
	log, _ := cli.NewLogger("codearts", cli.LogPath(dataDirGlobal, "codearts-login"))
	if log != nil {
		defer log.Close()
	}
	fs := codearts.NewFlowStore(dataDirGlobal)
	as := codearts.NewStore(dataDirGlobal)
	if err := codearts.RunLoopback(context.Background(), fs, as, flowID, func(f *codearts.Flow) {
		if log != nil {
			log.Infof("codearts: 登录流程就绪 flow=%s port=%d url=%s", f.ID, f.Port, f.AuthURL)
		}
	}); err != nil {
		if log != nil {
			log.Errorf("codearts: 登录流程失败 flow=%s err=%v", flowID, err)
		}
		fmt.Fprintf(os.Stderr, "登录流程失败: %v\n", err)
		os.Exit(1)
	}
}

func runStatus(cfg map[string]any, flowID string) {
	if flowID == "" {
		fail("缺少 --flow")
	}
	fmt.Fprintln(os.Stderr, cli.RedactJSON(callOnce("auth.status",
		map[string]any{"flow_id": flowID, "config": cfg})))
}

func runAccounts(cfg map[string]any) {
	// 账号事实本身不含凭据，仍统一过一遍 RedactJSON 兜底（§9 红线）。
	fmt.Println(cli.RedactJSON(callOnce("accounts.list", map[string]any{"config": cfg})))
}

func runModels(cfg map[string]any) {
	fmt.Println(cli.RedactJSON(callOnce("models.list", map[string]any{"config": cfg})))
}

func runPing(cfg map[string]any) {
	probes := []string{"config.schema", "auth.methods", "accounts.list", "credits.get",
		"accounts.resource_detail", "accounts.checkin", "accounts.refresh", "stats.get"}
	for _, m := range probes {
		r, err := spawnInvoke(m, map[string]any{"config": cfg})
		if err != nil {
			fmt.Fprintf(os.Stderr, "✗ %s: %v\n", m, err)
			continue
		}
		fmt.Fprintf(os.Stderr, "✓ %s → %s\n", m, truncateStr(r, 260))
	}
}

// runChat 命令行直接对话：spawn 自身 call 子进程走真实 IPC，正文打到 stdout。
func runChat(cfg map[string]any, authName, model, prompt, rawBody string) {
	if model == "" {
		model = codearts.PrefixModel("glm-5.3-flash")
	}
	req := chat.GenerateRequest{Model: model, Stream: true, AccountUID: authName,
		ConversationID: fmt.Sprintf("cli-%d", os.Getpid())}
	if rawBody != "" {
		if err := json.Unmarshal([]byte(rawBody), &req); err != nil {
			fail("--raw 解析失败: %v", err)
		}
	} else {
		req.Messages = []chat.ChatMessage{{Role: "user", Content: prompt}}
	}
	req.ChannelConfig, _ = json.Marshal(cfg)

	exe, err := os.Executable()
	if err != nil {
		fail("定位自身可执行文件失败: %v", err)
	}
	args := []string{plugin.ModeCall}
	if dataDirGlobal != "" {
		args = append(args, "--data", dataDirGlobal)
	}
	p, err := cli.Spawn("codearts-call", exe, args, channel.Log)
	if err != nil {
		fail("启动子进程失败: %v", err)
	}
	defer p.Close()
	p.Out = os.Stdout // 正文实时输出到 stdout
	res, err := p.Invoke(context.Background(), cli.Step{Method: "chat.generate", Params: req, Stream: true})
	if err != nil {
		fail("chat.generate 失败: %v", err)
	}
	fmt.Fprintf(os.Stderr, "\n[结果] ok=%v finish=%s tokens=%d/%d 耗时=%dms 首字=%dms\n",
		res.OK, res.Finish, res.UsageInt("prompt_tokens"), res.UsageInt("completion_tokens"),
		res.UsageInt("time_ms"), res.UsageInt("first_token_ms"))
	if !res.OK {
		os.Exit(2)
	}
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
