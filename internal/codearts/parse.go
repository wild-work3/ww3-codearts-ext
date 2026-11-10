// parse.go 上游 SSE → 插件流式事件。
//
// 与 raccoon 的 rx.ParseStream 同构，差异只在错误分类走本渠道的 Classify
// （CodeArts 的错误常以 HTTP 200 + 内嵌 error_code 下发，故流内错误必须复用同一套判据）。
package codearts

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"wild-work3/codearts-ext/internal/protocol/chat"
)

// Emitter 把一条流式事件推给下游。
type Emitter func(event string, payload any) error

// maxSSELine SSE 单行上限（工具调用参数可能很长）。
const maxSSELine = 4 << 20

// ParseStream 解析 OpenAI 兼容 SSE，逐条 emit。
//
// 返回 (usage, finishReason, err)：usage 可能为 nil（上游没给末帧 usage）；
// finishReason 为空表示上游没给（调用方回落 "stop"）。
func ParseStream(r io.Reader, emit Emitter, model string) (*chat.Usage, string, error) {
	if r == nil {
		return nil, "", errors.New("codearts: 上游流为空")
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxSSELine)

	var usage *chat.Usage
	finish := ""
	sawData := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			// 上游偶发把错误体当成普通 JSON 正文回（HTTP 200 + 非 SSE）。
			// 这种行没有 data: 前缀，一律跳过会让整条流被当成「空回答成功」——
			// 额度用尽（4291）就这样静默变成一次成功的空回复。只在还没见到
			// 任何 data: 帧时检查，避免误伤流中间的噪声行。
			if !sawData {
				if err := nonSSEErrorOf(line); err != nil {
					return usage, finish, err
				}
			}
			continue
		}
		sawData = true
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			return usage, finish, nil
		}
		var ch sseChunk
		if err := json.Unmarshal([]byte(payload), &ch); err != nil {
			// 半截帧/非 JSON 行不该中断整条流（上游偶发心跳噪声）。
			continue
		}
		if ch.Error != nil && strings.TrimSpace(ch.Error.Message) != "" {
			status := ch.Error.StatusCode()
			return usage, finish, newError(Classify(status, ch.Error.Message), status, ch.Error.Message)
		}
		if len(ch.Usage) > 0 {
			var raw map[string]any
			if json.Unmarshal(ch.Usage, &raw) == nil && len(raw) > 0 {
				usage = usageOf(raw)
			}
		}
		for _, choice := range ch.Choices {
			if c := reasoningTextOf(strings.TrimSpace(choice.Delta.ReasoningContent), strings.TrimSpace(choice.Delta.Reasoning), choice.Delta.ReasoningDetails); c != "" {
				if err := emit("reasoning.delta", map[string]any{"content": c}); err != nil {
					return usage, finish, err
				}
			}
			if c := choice.Delta.Content; c != "" {
				if err := emit("text.delta", map[string]any{"content": c}); err != nil {
					return usage, finish, err
				}
			}
			for _, tc := range choice.Delta.ToolCalls {
				ev := map[string]any{
					"index":              float64(tc.Index),
					"arguments_fragment": tc.Function.Arguments,
				}
				if tc.ID != "" {
					ev["id"] = tc.ID
				}
				if tc.Type != "" {
					ev["type"] = tc.Type
				}
				if tc.Function.Name != "" {
					ev["name"] = tc.Function.Name
				}
				if err := emit("tool_call.delta", ev); err != nil {
					return usage, finish, err
				}
			}
			if fr := strings.TrimSpace(choice.FinishReason); fr != "" {
				finish = fr
			}
		}
	}
	if err := sc.Err(); err != nil {
		return usage, finish, err
	}
	return usage, finish, nil
}

// nonSSEErrorOf 识别「HTTP 200 + 非 SSE JSON 错误体」这种形态。
//
// 协议事实：本渠道的业务错误常常不用状态码表达（`{"error_code":"4291",…}` 配 200）。
// 正常 SSE 里这种帧会被 streamTap 转成标准 error 帧，但上游偶尔整条响应体就是一个
// 裸 JSON（没有 data: 前缀），解析器必须自己识别，否则表现为「空回答 + ok」。
func nonSSEErrorOf(line string) error {
	if !strings.HasPrefix(line, "{") {
		return nil
	}
	var obj map[string]any
	if json.Unmarshal([]byte(line), &obj) != nil {
		return nil
	}
	if inner, ok := obj["error"].(map[string]any); ok {
		msg := strings.TrimSpace(stringOf(inner["message"]))
		if msg == "" {
			msg = strings.TrimSpace(stringOf(inner["msg"]))
		}
		code := anyString(inner["code"]) + " " + anyString(inner["error_code"])
		if msg != "" || strings.TrimSpace(code) != "" {
			status := statusOfPayload(msg + " " + code)
			if msg == "" {
				msg = "upstream business error"
			}
			return newError(Classify(status, msg+" "+code), status, msg)
		}
		return nil
	}
	if _, ok := errorFrameOf(obj); !ok {
		return nil
	}
	msg := strings.TrimSpace(stringOf(obj["error_msg"]))
	if msg == "" {
		msg = strings.TrimSpace(stringOf(obj["message"]))
	}
	if msg == "" {
		msg = "upstream business error"
	}
	code := strings.TrimSpace(stringOf(obj["error_code"]))
	status := statusOfPayload(msg + " " + code + " " + anyString(obj["code"]))
	return newError(Classify(status, msg+" "+code), status, msg)
}

// sseChunk 一帧 SSE。
type sseChunk struct {
	Error   *sseError   `json:"error"`
	Choices []sseChoice `json:"choices"`
	// Usage 保留原始对象（不解析成结构体）：缓存计量藏在 prompt_tokens_details /
	// cache_read_input_tokens / cache_creation_input_tokens 等**渠道族各异**的键里，
	// 用结构体接收未知键会被静默丢弃（面板缓存利用率恒为「—」）。
	Usage json.RawMessage `json:"usage"`
}

// sseError 上游错误帧。CodeArts 会把业务码塞进 code/error_code 里（可能是数字或字符串）。
type sseError struct {
	Message   string `json:"message"`
	Type      string `json:"type"`
	Code      any    `json:"code"`
	ErrorCode any    `json:"error_code"`
	Status    int    `json:"status"`
}

// StatusCode 推断对应的 HTTP 状态码（流内错误没有真状态码，按业务码反推以便分类）。
func (e *sseError) StatusCode() int {
	if e.Status > 0 {
		return e.Status
	}
	return statusOfPayload(e.Message + " " + anyString(e.Code) + " " + anyString(e.ErrorCode))
}

// anyString 把 any 归一成字符串（JSON 里可能是数字）。
func anyString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		b, _ := json.Marshal(x)
		return string(b)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

// sseChoice 一条候选。
type sseChoice struct {
	Delta        sseDelta `json:"delta"`
	FinishReason string   `json:"finish_reason"`
}

// sseDelta 增量内容。
type sseDelta struct {
	Content          string          `json:"content"`
	ReasoningContent string          `json:"reasoning_content"`
	Reasoning        string          `json:"reasoning"`
	ReasoningDetails []reasoningItem `json:"reasoning_details"` // OpenRouter 式结构化思考块
	ToolCalls        []sseTool       `json:"tool_calls"`
}

// reasoningItem 是 reasoning_details 数组条目：type=reasoning.text 带全文，type=reasoning.summary 带摘要。
type reasoningItem struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	Summary string `json:"summary"`
}

// reasoningTextOf：reasoning_content > reasoning > reasoning_details（text 全文优先于 summary 摘要，旧版 D-口径）。
func reasoningTextOf(rc, r string, details []reasoningItem) string {
	if rc != "" {
		return rc
	}
	if r != "" {
		return r
	}
	var full, summary strings.Builder
	for _, it := range details {
		switch it.Type {
		case "reasoning.text":
			full.WriteString(it.Text)
		case "reasoning.summary":
			summary.WriteString(it.Summary)
		}
	}
	if full.Len() > 0 {
		return full.String()
	}
	return summary.String()
}

// sseTool 工具调用增量。
type sseTool struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// sseUsage 末帧用量。

// usageOf 把上游原始 usage 对象转成协议用量（W3-34 统一口径）。
//
// 上游是 OpenAI 兼容形态，但**缓存字段渠道族各异**（prompt_tokens_details.cached_tokens /
// cache_read_input_tokens / cache_creation_input_tokens…），取数统一走 chat.CacheFromMap，
// 与 main/protocol 的优先级逐条一致。三维 token 带 reported 标记：值来自上游同一对象，
// 明确 0 也是有效实报（区分「上游说 0」与「上游没说」）。
func usageOf(raw map[string]any) *chat.Usage {
	u := &chat.Usage{
		PromptTokens:     usageInt(raw["prompt_tokens"]),
		CompletionTokens: usageInt(raw["completion_tokens"]),
		TotalTokens:      usageInt(raw["total_tokens"]),
	}
	// 上游没给 total 时本地相加——那是推导值，不能标成实报（W3-34）。
	derived := u.TotalTokens == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0)
	if derived {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	u.Cache = chat.CacheFromMap(raw)
	u.MarkReported()
	if derived {
		u.TotalReported = false
	}
	return u
}

// usageInt 取数值字段（JSON 数字统一是 float64）；缺失/非数值按 0。
func usageInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}
