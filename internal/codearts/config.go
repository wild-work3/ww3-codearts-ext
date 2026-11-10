// config.go 渠道配置（channel_config / config.get / config.set 共用）。
package codearts

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config 是 channel_config 里与 CodeArts 相关的配置项。
type Config struct {
	Region  string `json:"region,omitempty"`
	Proxy   string `json:"proxy,omitempty"`
	Timeout int    `json:"timeout,omitempty"`  // 秒；0 表示默认 300
	BaseURL string `json:"base_url,omitempty"` // 覆盖对话/控制面基址（联调必需）
	// BenefitBase / STSURL 只在联调（本地假上游）时用：本渠道的对话面、
	// benefit 目录面、STS 面是**三台不同主机**，只改 base_url 会把目录与续期
	// 请求留在真机上——那不是联调，是半个真实探测。两者缺省即生产值。
	BenefitBaseURL string `json:"benefit_base_url,omitempty"`
	STSURL         string `json:"sts_url,omitempty"`
	Auth           string `json:"auth,omitempty"` // 指定凭据文件名（可选）
}

// ParseConfig 尽力解析渠道配置；空/非法时返回零值（不报错，交由调用方决定）。
func ParseConfig(raw json.RawMessage) Config {
	var c Config
	if len(raw) == 0 {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

// Base 返回生效的对话/控制面基址（含协议，去尾斜杠）。
func (c Config) Base() string {
	if s := trimSlash(c.BaseURL); s != "" {
		return s
	}
	return APIBase
}

// TimeoutDur 返回控制面请求超时；<=0 用默认 300s。
//
// 注意：对话流式请求**不用**这个超时（流式必须无总超时，见 Client.StreamHTTP）；
// 它只约束目录/积分/活动/续期这类短请求。
func (c Config) TimeoutDur() time.Duration {
	if c.Timeout > 0 {
		return time.Duration(c.Timeout) * time.Second
	}
	return 300 * time.Second
}

// RegionOf 返回生效区域（仅展示/统计用，默认从 base_url 里取）。
func (c Config) RegionOf() string {
	if s := strings.TrimSpace(c.Region); s != "" {
		return s
	}
	if r := regionOfBase(c.Base()); r != "" {
		return r
	}
	return RegionDefault
}

// NewClient 按配置构造上游客户端（对话与控制面共用一份 Transport）。
//
// 与 codearts.New() 的差异：这里按配置注入代理与超时。流式客户端**不设总超时**，
// 只保留 ResponseHeaderTimeout —— 否则长回答会被 300s 总超时腰斩。
func (c Config) NewClient() *Client {
	cl := New()
	tr := &http.Transport{
		Proxy:                 proxyFunc(c.Proxy),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	if base := c.Base(); base != APIBase {
		cl.Base = base
	}
	if b := trimSlash(c.BenefitBaseURL); b != "" {
		cl.BenefitBase = b
	}
	if s := strings.TrimSpace(c.STSURL); s != "" {
		cl.STSURL = s
	}
	cl.HTTP = &http.Client{Transport: tr, Timeout: c.TimeoutDur()}
	cl.StreamHTTP = &http.Client{Transport: tr}
	return cl
}

// proxyFunc 把代理配置转成 Transport.Proxy。
//
// 非法代理串**不静默直连**：直连会把用户的代理意图丢掉，且真实 IP 暴露给上游
// （与其它渠道一致，宁可在日志里报错也不悄悄改语义）。
func proxyFunc(proxy string) func(*http.Request) (*url.URL, error) {
	p := strings.TrimSpace(proxy)
	if p == "" {
		return nil
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" {
		Logf("codearts: 代理地址非法，已忽略: %q", p)
		return nil
	}
	return http.ProxyURL(u)
}
