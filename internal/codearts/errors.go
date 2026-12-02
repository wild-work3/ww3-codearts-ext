// errors.go 渠道错误类型与空闲看门狗哨兵错误。
//
// 旧版实现直接返回 `*provider.Error`（带 Kind/Status/Msg）；本插件不再有 provider
// 包，故在此定义同形状的 `*Error`，Kind 取 internal/protocol/errkind 的稳定错误码，
// 由 channel 层用 errkind.Rotatable / scopeOfKind 决定冷却与换号。
package codearts

import (
	"errors"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// kindNone 表示「无错误分类」（Classify 的兜底返回）。
const kindNone errkind.Kind = ""

// Error 带分类的渠道错误。
type Error struct {
	Kind   errkind.Kind
	Status int
	Msg    string
}

// Error 实现 error。
func (e *Error) Error() string { return e.Msg }

// newError 构造带分类的错误。
func newError(kind errkind.Kind, status int, msg string) *Error {
	return &Error{Kind: kind, Status: status, Msg: msg}
}

// KindOf 取错误的分类（非 *Error 的传输错误归 conn，context 取消归 cancel）。
//
// StreamError 也实现 Kind()：流内业务错误必须沿用同一套分类，否则额度用尽会被
// 归成 conn（channel 级、不换号）而错过账号冷却。
func KindOf(err error) errkind.Kind {
	if err == nil {
		return kindNone
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	var kc interface{ Kind() errkind.Kind }
	if errors.As(err, &kc) {
		if k := kc.Kind(); k != kindNone {
			return k
		}
	}
	if errors.Is(err, ErrIdleTimeout) {
		return errkind.IdleTimeout
	}
	if errors.Is(err, errCanceled) {
		return errkind.Cancel
	}
	return errkind.Conn
}

// errCanceled 是 context.Canceled 的本地别名（避免为一处判断引入 context 依赖噪音）。
var errCanceled = errors.New("context canceled")

// ErrIdleTimeout 表示上游流长时间无数据（两段空闲看门狗掐断）。
//
// 单独成哨兵而不是自造错误：上层据它区分「我们主动掐的」与「上游自己断的」（R58）。
var ErrIdleTimeout = errors.New("idle timeout: 上游流空闲超时")

// IsCanceled 报告错误是否为客户端取消。
func IsCanceled(err error) bool {
	return err != nil && (errors.Is(err, errCanceled) || strings.Contains(err.Error(), "context canceled"))
}
