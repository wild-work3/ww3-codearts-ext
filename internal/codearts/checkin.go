// checkin.go 每日签到结果的结构化状态（旧版 provider.CheckinReporter 语义的本地化）。
//
// 为什么需要结构化状态而不是只返回 error：「本次领到 / 今天已领过 / 没有活动 / 真错误」
// 四种结论在 error 通道里区分不了，而调度器要对它们分别处置（记账 / 静默 / 静默 / 冷却）。
package codearts

// CheckinStatus 签到结论。
type CheckinStatus string

const (
	// CheckinNoToken 无可用凭据（缺 AK/SK），需重新登录。
	CheckinNoToken CheckinStatus = "no_token"
	// CheckinError 真错误（网络/上游业务失败），调用方应记冷却。
	CheckinError CheckinStatus = "error"
	// CheckinNoCampaign 不在签到活动范围（非积分账户 / 无 USER_LOGIN 活动）。
	CheckinNoCampaign CheckinStatus = "no_campaign"
	// CheckinAlready 今日已领取（幂等命中，不算失败）。
	CheckinAlready CheckinStatus = "already"
	// CheckinClaimed 本次领取成功。
	CheckinClaimed CheckinStatus = "claimed"
)

// CheckinReport 签到结论（Amount 仅 CheckinClaimed 时有效）。
type CheckinReport struct {
	Status CheckinStatus
	Msg    string
	Amount int64
}
