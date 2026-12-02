// worker.go 会话面：chat.generate。
//
// 步骤顺序与协议陷阱 21 严格一致（先判 rc == nil，再 defer rc.Close()）：
// 上游 ≥400 时 ChatStream 返回的 rc 是 nil，若先 defer 再判就会 nil panic。
package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"wild-work3/codearts-ext/internal/codearts"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/plugin"
)

// generate 处理一次对话请求。
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	// 1. 解请求。
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "参数解析失败: %v", err)
	}

	// 2. 配置：磁盘配置为底，请求级 channel_config 覆盖。
	cfg := mergeConfig(d.loadConfig(), channelConfig(raw))

	// 3. 取账号（必要时先 STS 续期）。
	a, c, err := d.account(req.AccountUID, cfg)
	if err != nil {
		kind := codearts.KindOf(err)
		if kind == errkind.Conn {
			// 没账号/读凭据失败属于账号级问题，不该被当成渠道故障冷却整个渠道。
			kind = errkind.Auth
		}
		return nil, errf(kind, scopeOfKind(kind), "%v", err)
	}

	// 3.5 未知模型本地拒绝（W3-24）：发给上游只会得到 002002009，
	// 既浪费一次请求又会被误判成「模型不可用」冷却整个模型。
	// 目录可能只是没缓存过，故先刷一次（进程内 2h 缓存，不会每请求都打）。
	if !c.KnownModel(req.Model) {
		_, _ = c.FetchModels(a) // 成功时会写入进程内缓存，KnownModel 随后即可命中
		if !c.KnownModel(req.Model) {
			return nil, errf(errkind.ModelBlocked, errkind.ScopeModel,
				"codearts: 未知模型 %q（可用 models.list 查看本渠道目录）", req.Model)
		}
	}

	// 4. 出站体（强制 stream:true、clamp max_tokens、补 reasoning/tool_stream 默认值）。
	body, err := buildUpstreamBody(&req)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "构造上游请求失败: %v", err)
	}

	// 5. 发请求。
	start := time.Now()
	rc, status, respBody, err := c.ChatStream(a, body)
	if err != nil {
		kind := codearts.KindOf(err)
		d.recordChat(a, req.Model, false, kind, nil, time.Since(start).Milliseconds(), 0)
		return nil, errf(kind, scopeOfKind(kind), "%v", err)
	}

	// 6. 先判 rc == nil（上游 ≥400 / 本地拒绝时没有流），再 defer 关闭。
	if rc == nil {
		kind := codearts.Classify(status, string(respBody))
		d.recordChat(a, req.Model, false, kind, nil, time.Since(start).Milliseconds(), 0)
		msg := errMessageOf(respBody)
		if msg == "" {
			msg = fmt.Sprintf("上游返回 HTTP %d", status)
		}
		return nil, errf(kind, scopeOfKind(kind), "%s", msg)
	}
	defer rc.Close()

	// 7. 经 streamTap 归一后解析 SSE。
	tap, err := c.Tap(rc, req.Model)
	if err != nil {
		kind := codearts.KindOf(err)
		d.recordChat(a, req.Model, false, kind, nil, time.Since(start).Milliseconds(), 0)
		return nil, errf(kind, scopeOfKind(kind), "%v", err)
	}
	firstTokenMs := int64(0)
	usage, finish, perr := codearts.ParseStream(tap, codearts.Emitter(func(event string, payload any) error {
		if firstTokenMs == 0 && (event == "text.delta" || event == "reasoning.delta" || event == "tool_call.delta") {
			firstTokenMs = time.Since(start).Milliseconds()
		}
		return emit(event, payload)
	}), req.Model)

	// 流内业务错误优先于传输层错误（前者是上游明确结论，更可行动）。
	if serr := tap.Err(); serr != nil {
		kind := codearts.KindOf(serr)
		d.recordChat(a, req.Model, false, kind, usage, time.Since(start).Milliseconds(), firstTokenMs)
		return nil, errf(kind, scopeOfKind(kind), "%v", serr)
	}
	if perr != nil {
		kind := codearts.KindOf(perr)
		d.recordChat(a, req.Model, false, kind, usage, time.Since(start).Milliseconds(), firstTokenMs)
		return nil, errf(kind, scopeOfKind(kind), "%v", perr)
	}

	// 8. 收尾事件。
	if strings.TrimSpace(finish) == "" {
		finish = "stop"
	}
	if usage == nil {
		usage = &chat.Usage{}
	}
	usage.TimeMs = time.Since(start).Milliseconds()
	usage.FirstTokenMs = firstTokenMs
	if err := emit("finish_reason", map[string]any{"reason": finish}); err != nil {
		return nil, errf(errkind.Cancel, errkind.ScopeRequest, "%v", err)
	}
	if err := emit("usage", usage); err != nil {
		return nil, errf(errkind.Cancel, errkind.ScopeRequest, "%v", err)
	}
	if err := emit("completed", map[string]any{}); err != nil {
		return nil, errf(errkind.Cancel, errkind.ScopeRequest, "%v", err)
	}

	d.recordChat(a, req.Model, true, "", usage, usage.TimeMs, firstTokenMs)
	return mustJSON(usage), nil
}

// buildUpstreamBody 把插件请求转成上游 body。
//
// 起点是 req.Extra（透传未知字段），再删掉插件私有键、强制必需字段。
// 删 `channel_config`/`account_uid` 是硬要求：它们是插件内部协议字段，
// 混进上游会被当成未知参数（且可能回显到错误信息里）。
func buildUpstreamBody(req *chat.GenerateRequest) ([]byte, error) {
	obj := map[string]any{}
	if len(req.Extra) > 0 {
		if err := json.Unmarshal(req.Extra, &obj); err != nil {
			return nil, err
		}
	}
	for _, k := range []string{"channel_config", "account_uid", "conversation_id", "reasoning_effort", "thinking"} {
		delete(obj, k)
	}
	obj["model"] = codearts.TrimModel(req.Model)
	if len(req.Messages) > 0 {
		obj["messages"] = req.Messages
	}
	if len(req.Tools) > 0 {
		obj["tools"] = req.Tools
	}
	if req.ToolChoice != nil {
		obj["tool_choice"] = req.ToolChoice
	}
	if req.Temperature != nil {
		obj["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil {
		obj["max_tokens"] = *req.MaxTokens
	}
	// 本渠道恒流式：上游不支持非流式（协议 §2.3）。
	obj["stream"] = true
	if _, ok := obj["stream_options"]; !ok {
		obj["stream_options"] = map[string]any{"include_usage": true}
	}
	return json.Marshal(obj)
}

// errMessageOf 从上游错误体里取可读消息（绝不整段透传：可能含 traceId 噪声）。
func errMessageOf(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var env struct {
		Message string `json:"message"`
		Msg     string `json:"msg"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err == nil {
		if s := firstNonEmpty(env.Message, env.Msg, env.Error.Message); s != "" {
			return s
		}
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
