// callback_page.go 本机回调服务的浏览器结果页。
//
// 极简自包含 HTML（无外链、无 JS 依赖）：登录成功后 1.5s 自动关标签页，失败态不自动关，
// 让用户能读到原因（比如「粘贴的是上一次登录的地址」这种需要人看一眼的提示）。
package codearts

import (
	"fmt"
	"strings"
)

// callbackPage 生成回调结果页。
func callbackPage(ok bool, detail string) string {
	state, mark, title, accent, autoClose, delay := "ok", "✓", "登录成功", "#12b76a", "true", 1500
	if !ok {
		state, mark, title, accent, autoClose, delay = "err", "✕", "登录失败", "#f04438", "false", 0
	}
	body := strings.TrimSpace(detail)
	if body == "" {
		if ok {
			body = "凭据已保存，可以关闭本页面并回到面板。"
		} else {
			body = "请回到面板重试。"
		}
	}
	return fmt.Sprintf(callbackPageTmpl, title, accent, state, mark, title, htmlEscape(body), autoClose, delay)
}

// callbackPageTmpl 结果页模板（% 需写成 %% 以便 Sprintf 安全）。
const callbackPageTmpl = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s · CodeArts</title>
<style>
  body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;
       background:#f5f7fa;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;color:#1f2937}
  .card{width:360px;padding:32px 28px;background:#fff;border-radius:14px;box-shadow:0 10px 30px rgba(15,23,42,.08);text-align:center}
  .mark{width:52px;height:52px;margin:0 auto 16px;border-radius:50%%;display:flex;align-items:center;justify-content:center;
        font-size:26px;color:#fff;background:%s}
  h1{margin:0 0 10px;font-size:19px;font-weight:600}
  p{margin:0;color:#4b5563;font-size:14px;word-break:break-word}
  .foot{margin-top:22px;font-size:12px;color:#9ca3af}
  button{margin-top:18px;padding:8px 18px;border:1px solid #d1d5db;border-radius:8px;background:#fff;
         color:#374151;font-size:14px;cursor:pointer}
  button:hover{background:#f9fafb}
</style></head>
<body class="%s">
  <div class="card">
    <div class="mark">%s</div>
    <h1>%s</h1>
    <p>%s</p>
    <button onclick="window.close()">立即关闭</button>
    <div class="foot">wild-work · 本页面由本机回调服务生成，可安全关闭</div>
  </div>
  <script>
    (function(){
      var auto = %s, delay = %d;
      if (!auto) return;
      setTimeout(function(){ window.close(); }, delay);
    })();
  </script>
</body></html>`

// htmlEscape 最小 HTML 转义（detail 来自上游 error_description，属外部数据）。
func htmlEscape(s string) string {
	return htmlReplacer.Replace(s)
}

var htmlReplacer = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&#34;",
	"'", "&#39;",
)
