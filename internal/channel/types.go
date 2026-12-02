// types.go channel 层的公共类型与错误构造。
package channel

import (
	"encoding/json"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/jsonl"
)

// Raw 是协议层的原始 JSON 消息。
type Raw = jsonl.RawMessage

// Err 是协议层的错误对象。
type Err = jsonl.ErrObj

// errf 构造一个带分类与作用域的错误对象。
func errf(kind errkind.Kind, scope errkind.Scope, format string, a ...any) *Err {
	return jsonl.Errorf(kind, scope, format, a...)
}

// mustJSON 序列化参数（不可序列化时 panic，由 plugin.runGuarded 兜住转 server 错误）。
func mustJSON(v any) Raw {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// scopeOfKind 把错误分类映射到作用域（决定 core 侧冷却的是请求 / 模型 / 账号 / 渠道）。
func scopeOfKind(k errkind.Kind) errkind.Scope {
	switch k {
	case errkind.HardCredit, errkind.SoftRate, errkind.SessionDead,
		errkind.Auth, errkind.AccountFault:
		return errkind.ScopeAccount
	case errkind.NotFound, errkind.ModelBlocked, errkind.PromptTooLong:
		return errkind.ScopeModel
	case errkind.Server, errkind.ServerErr, errkind.WafBlock, errkind.Conn:
		return errkind.ScopeChannel
	default:
		return errkind.ScopeRequest
	}
}
