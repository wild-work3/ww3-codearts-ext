// log.go 包级日志出口。
//
// 渠道包不认识 cli.Logger（会与 internal/channel 形成循环依赖），故由 channel 包在
// 启动时把 cli.Logger.Infof 注入进来；未注入时静默（CLI 早退 / 单测场景）。
//
// 零 token 纪律：本包**只**记录 uid / 状态 / 错误分类等事实，绝不打印凭据或响应体
// （STS 成功响应体就是凭据本体，见 sts.go 文件头）。
package codearts

// Logf 是包级日志出口（channel 包注入；nil 时静默）。
var Logf = func(format string, a ...any) {}

// logf 内部调用点（nil 安全）。
func logf(format string, a ...any) {
	if Logf == nil {
		return
	}
	Logf(format, a...)
}
