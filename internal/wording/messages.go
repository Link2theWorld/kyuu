package wording

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Link2theWorld/kyuu/internal/core"
)

// messages are the texts of messages, as [zh, en, ko, ja]. Where the console says the same, page takes its wording, and
// English keeps that of the terminal. {s} is the plural ending of English, by the value of {n}, and {where} is " on" and the host.
var messages = sync.OnceValue(func() map[string][4]string {
	page := func(key, english string) [4]string {
		return [4]string{Chinese.Console(key, nil), english, Korean.Console(key, nil), Japanese.Console(key, nil)}
	}
	return map[string][4]string{
		// Labels
		"actions":    page("steps", "Actions"),
		"commands":   {"命令", "Actions", "명령", "コマンド"},
		"counts":     {"数量", "Counts", "건수", "件数"},
		"local":      {"在本机查看", "Local inspection", "로컬에서 확인", "ローカルで確認"},
		"locally":    {"在运行 KYUU 的机器上查看：{cmd}", "View details locally: {cmd}", "KYUU를 실행하는 컴퓨터에서 확인: {cmd}", "KYUU を実行しているマシンで確認: {cmd}"},
		"time":       {"时间", "Time", "시간", "時刻"},
		"host":       page("server", "Host"),
		"site":       {"网站", "Site", "사이트", "サイト"},
		"request":    {"请求", "Request", "요청", "リクエスト"},
		"unknown":    {"未知", "Unknown", "알 수 없음", "不明"},
		"fix":        {"处理", "Fix", "조치", "対処"},
		"issue":      page("ticket", "Issue"),
		"ticketLink": page("ticket", "GitHub Issue"),
		"tagAudit":   {"体检", "AUDIT", "점검", "点検"},
		"tagBlock":   {"拦截", "ENFORCE", "차단", "ブロック"},
		"tagLive":    {"提醒", "NOTICE", "알림", "お知らせ"},

		// Audits
		"audit":         {"KYUU 体检结果", "KYUU audit summary", "KYUU 점검 결과", "KYUU 点検結果"},
		"auditOf":       {"KYUU · {n} 台服务器 · {date}", "KYUU · {n} host{s} · {date}", "KYUU · 서버 {n}대 · {date}", "KYUU · サーバー {n} 台 · {date}"},
		"zeroTrust":     page("score", "Zero trust"),
		"noneActive":    page("noAlerts", "No active findings"),
		"noneChecked":   {"查到的部分没有发现问题", "No findings in what was checked", "점검한 부분에서는 문제가 없습니다", "確認できた範囲では問題は見つかっていません"},
		"sourceFailed":  page("missed", "Source failed"),
		"sourcesFailed": {"{n} 项没查到", "Sources failed {n}", "점검하지 못한 항목 {n}개", "確認できなかった項目 {n} 件"},
		"notRead":       page("unread", "Not read"),
		"partsNotRead":  {"{n} 项没读到", "Not read {n}", "읽지 못한 항목 {n}개", "読み取れなかった項目 {n} 件"},
		"history":       {"最近登录：未知 · 只有 {n} 天的记录", "Last login: unknown · history {n} d", "마지막 로그인: 알 수 없음 · 기록 {n}일", "最終ログイン: 不明 · 記録は {n} 日分"},

		// How far an asset can be reached
		"public_verified":       page("openDoors", "public_verified"),
		"public_inferred":       {"看起来对外开放", "public_inferred", "외부에 열린 것으로 보임", "外部に公開されている可能性"},
		"internal_only":         page("insideOnly", "internal_only"),
		"local_only":            {"仅本机可用", "local_only", "로컬 전용", "このマシンのみ"},
		"installed_not_running": {"没在运行", "installed_not_running", "실행 중이 아님", "停止中"},
		"unknownReach":          {"不确定外面能不能连上", "unknown", "외부 접속 가능 여부를 알 수 없음", "外部から届くか不明"},

		// Intrusions
		"intrusion":  {"KYUU 发现入侵", "KYUU intrusion alert", "KYUU 침입 감지", "KYUU 侵入を検知"},
		"decoy":      page("decoys", "Decoy"),
		"sourceIP":   {"来源地址", "Source IP", "출처 주소", "送信元アドレス"},
		"decoyLogin": {"假登录信息 · 在 {host} 上试的", "Fake login · tried on {host}", "가짜 로그인 정보 · {host}에 시도함", "偽のログイン情報 · {host} で試行"},
		"credential": {"用到的密码或密钥", "Credential used", "사용한 비밀번호나 키", "使われたパスワードやキー"},

		// Probes
		"recon":       {"KYUU 试探汇总", "KYUU recon digest", "KYUU 탐색 시도 요약", "KYUU 探りのまとめ"},
		"totalHits":   {"共 {n} 次", "Total hits: {n}", "총 {n}회", "合計 {n} 回"},
		"valuesUsed":  {"{n} 个诱饵值被用过", "{n} served values used", "사용된 미끼 값 {n}개", "使われたおとりの値 {n} 個"},
		"asnHead":     {"网络 · 次数 · 最常试探的路径 · 比上周", "ASN · Hits · Top path · vs last week", "네트워크 · 횟수 · 가장 많이 시도한 경로 · 지난주 대비", "ネットワーク · 回数 · 最も多いパス · 先週比"},
		"asnHits":     {"{n} 次 · {path} · {delta}", "{n} hits · {path} · {delta}", "{n}회 · {path} · {delta}", "{n} 回 · {path} · {delta}"},
		"usesHead":    {"后来被用的诱饵值 · 路径 · 类型 · 深度 · 谁读的 · 谁用的 · 间隔 · 网络数", "Served values used later · Route · Value · Depth · Read by · Used by · Delay · Networks", "나중에 사용된 미끼 값 · 경로 · 종류 · 깊이 · 읽은 곳 · 사용한 곳 · 간격 · 네트워크 수", "後で使われたおとりの値 · パス · 種類 · 深さ · 読んだ側 · 使った側 · 間隔 · ネットワーク数"},
		"valueUsed":   {"诱饵值被用 · {route}", "Value used · {route}", "미끼 값 사용됨 · {route}", "おとりの値の使用 · {route}"},
		"useOf":       {"{kind} · 深度 {depth} · {read} 读的 · {use} 用的 · {delay} · {n} 个网络", "{kind} · depth {depth} · read by {read} · used by {use} · {delay} · {n} networks", "{kind} · 깊이 {depth} · 읽은 곳 {read} · 사용한 곳 {use} · {delay} · 네트워크 {n}개", "{kind} · 深さ {depth} · 読んだ側 {read} · 使った側 {use} · {delay} · {n} ネットワーク"},
		"sameNetwork": {"{network}（同一个）", "{network} (same)", "{network} (같은 곳)", "{network}（同じ）"},
		"unknownPart": {"未知", "unknown", "알 수 없음", "不明"},

		// What the logs show
		"live": {"KYUU 提醒", "KYUU notice", "KYUU 알림", "KYUU からのお知らせ"},

		// KYUU itself: a new version or a time it did not run
		"upkeepRelease":    {"KYUU {v} 已发布", "KYUU {v} is out", "KYUU {v} 버전이 출시되었습니다", "KYUU {v} が公開されました"},
		"upkeepSecurity":   {"KYUU {v} 修复了安全问题", "KYUU {v} fixes a security problem", "KYUU {v} 버전이 보안 문제를 고칩니다", "KYUU {v} にセキュリティの修正があります"},
		"upkeepPause":      {"KYUU 在 {from} 到 {to} 之间没有运行", "KYUU did not run from {from} to {to}", "KYUU가 {from}부터 {to}까지 실행되지 않았습니다", "KYUU は {from} から {to} まで動いていませんでした"},
		"upkeepCrashed":    {"KYUU 意外停止了", "KYUU ended unexpectedly", "KYUU가 비정상 종료되었습니다", "KYUU が異常終了しました"},
		"upkeepSlept":      {"电脑休眠了", "The computer slept", "컴퓨터가 절전 모드였습니다", "パソコンがスリープしていました"},
		"upkeepTest":       {"KYUU 的通知会发到这里", "Messages from KYUU arrive here", "KYUU 알림이 여기로 옵니다", "KYUU からのお知らせはここに届きます"},
		"upkeepNotWatched": {"那段时间里没有查看任何服务器", "Nothing was watched in that time", "그 시간 동안 서버를 확인하지 않았습니다", "その時間はサーバーを確認していませんでした"},

		// Actions: to be decided, done and undone
		"block_source?":          {"在 {host} 上拦截 {x}？", "Block {x}{where}?", "{host}에서 {x}을(를) 차단할까요?", "{host} で {x} をブロックしますか？"},
		"block_source+":          {"已在 {host} 上拦截 {x}", "Blocked {x}{where}", "{host}에서 {x}을(를) 차단했습니다", "{host} で {x} をブロックしました"},
		"block_source-":          {"已在 {host} 上解除对 {x} 的拦截", "Unblocked {x}{where}", "{host}에서 {x}의 차단을 해제했습니다", "{host} で {x} のブロックを解除しました"},
		"block_source!":          {"没能在 {host} 上拦截 {x}", "Could not block {x}{where}", "{host}에서 {x}을(를) 차단하지 못했습니다", "{host} で {x} をブロックできませんでした"},
		"restrict_service_port?": {"关上 {host} 的 {x} 端口？", "Close {x}{where}?", "{host}의 {x} 포트를 닫을까요?", "{host} のポート {x} を閉じますか？"},
		"restrict_service_port+": {"已关上 {host} 的 {x} 端口", "Closed {x}{where}", "{host}의 {x} 포트를 닫았습니다", "{host} のポート {x} を閉じました"},
		"restrict_service_port-": {"已重新打开 {host} 的 {x} 端口", "Reopened {x}{where}", "{host}의 {x} 포트를 다시 열었습니다", "{host} のポート {x} を開き直しました"},
		"rate_limit_port?":       {"限制 {host} 的 {x} 端口访问次数？", "Limit requests to {x}{where}?", "{host}의 {x} 포트 요청을 제한할까요?", "{host} のポート {x} のアクセス回数を制限しますか？"},
		"rate_limit_port+":       {"已限制 {host} 的 {x} 端口访问次数", "Limited requests to {x}{where}", "{host}의 {x} 포트 요청을 제한했습니다", "{host} のポート {x} のアクセス回数を制限しました"},
		"rate_limit_port-":       {"已取消对 {host} 的 {x} 端口的访问限制", "Lifted the limit on {x}{where}", "{host}의 {x} 포트 요청 제한을 해제했습니다", "{host} のポート {x} のアクセス制限を解除しました"},
		"block_oob_egress?":      {"禁止 {host} 连接 {x}？", "Stop connections to {x}{where}?", "{host}의 {x} 연결을 차단할까요?", "{host} から {x} への接続を禁止しますか？"},
		"block_oob_egress+":      {"已禁止 {host} 连接 {x}", "Stopped connections to {x}{where}", "{host}의 {x} 연결을 차단했습니다", "{host} から {x} への接続を禁止しました"},
		"block_oob_egress-":      {"已允许 {host} 连接 {x}", "Allowed connections to {x}{where}", "{host}의 {x} 연결을 다시 허용했습니다", "{host} から {x} への接続を再び許可しました"},
		"waf_rule?":              {"在 {host} 上为 {x} 添加网站拦截规则？", "Add a website rule for {x}{where}?", "{host}에 {x}에 대한 웹사이트 차단 규칙을 추가할까요?", "{host} に {x} へのサイトのブロック規則を追加しますか？"},
		"waf_rule+":              {"已在 {host} 上为 {x} 添加网站拦截规则", "Added a website rule for {x}{where}", "{host}에 {x}에 대한 웹사이트 차단 규칙을 추가했습니다", "{host} に {x} へのサイトのブロック規則を追加しました"},
		"waf_rule-":              {"已从 {host} 上删除针对 {x} 的网站拦截规则", "Removed the website rule for {x}{where}", "{host}에서 {x}에 대한 웹사이트 차단 규칙을 삭제했습니다", "{host} から {x} へのサイトのブロック規則を削除しました"},
		"decoy?":                 {"把 {x} 转进 {host} 的假网站？", "Send {x} to the decoy site{where}?", "{x}을(를) {host}의 가짜 사이트로 보낼까요?", "{x} を {host} の偽サイトへ送りますか？"},
		"decoy+":                 {"已把 {x} 转进 {host} 的假网站", "Sent {x} to the decoy site{where}", "{x}을(를) {host}의 가짜 사이트로 보냈습니다", "{x} を {host} の偽サイトへ送りました"},
		"decoy-":                 {"{x} 又能打开 {host} 的真网站了", "{x} sees the real website again{where}", "{x}에게 {host}의 실제 사이트가 다시 보입니다", "{x} に {host} の本物のサイトが再び表示されます"},
		"disable_chat_ui_item?":  {"停用 {host} 上的 {x}？", "Disable {x}{where}?", "{host}의 {x}을(를) 비활성화할까요?", "{host} の {x} を無効化しますか？"},
		"disable_chat_ui_item+":  {"已停用 {host} 上的 {x}", "Disabled {x}{where}", "{host}의 {x}을(를) 비활성화했습니다", "{host} の {x} を無効化しました"},
		"disable_chat_ui_item-":  {"已重新启用 {host} 上的 {x}", "Enabled {x}{where}", "{host}의 {x}을(를) 다시 활성화했습니다", "{host} の {x} を再び有効にしました"},
		"block_gateway_key?":     {"停用 {host} 上的 AI 网关密钥 {x}？", "Disable the gateway key {x}{where}?", "{host}의 AI 게이트웨이 키 {x}을(를) 비활성화할까요?", "{host} の AI ゲートウェイのキー {x} を無効化しますか？"},
		"block_gateway_key+":     {"已停用 {host} 上的 AI 网关密钥 {x}", "Disabled the gateway key {x}{where}", "{host}의 AI 게이트웨이 키 {x}을(를) 비활성화했습니다", "{host} の AI ゲートウェイのキー {x} を無効化しました"},
		"block_gateway_key-":     {"已重新启用 {host} 上的 AI 网关密钥 {x}", "Enabled the gateway key {x}{where}", "{host}의 AI 게이트웨이 키 {x}을(를) 다시 활성화했습니다", "{host} の AI ゲートウェイのキー {x} を再び有効にしました"},
		"other?":                 {"在 {host} 上对 {x} 执行 {kind}？", "Carry out {kind} on {x}{where}?", "{host}의 {x}에 {kind}을(를) 실행할까요?", "{host} の {x} に {kind} を実行しますか？"},
		"other+":                 {"已在 {host} 上对 {x} 执行 {kind}", "Carried out {kind} on {x}{where}", "{host}의 {x}에 {kind}을(를) 실행했습니다", "{host} の {x} に {kind} を実行しました"},
		"other-":                 {"已在 {host} 上撤回对 {x} 的 {kind}", "Undid {kind} on {x}{where}", "{host}의 {x}에 대한 {kind}을(를) 되돌렸습니다", "{host} の {x} への {kind} を取り消しました"},
		"other!":                 {"没能在 {host} 上处理 {x}", "Could not act on {x}{where}", "{host}에서 {x}을(를) 처리하지 못했습니다", "{host} で {x} に対処できませんでした"},
		"nAddresses":             {"{n} 个地址", "{n} addresses", "주소 {n}개", "{n} 個のアドレス"},
		"nNetworks":              {"{n} 个网段", "{n} networks", "네트워크 {n}개", "{n} 個のネットワーク"},
		"andMore":                {"{list}，还有 {n} 个", "{list} and {n} more", "{list} 외 {n}개", "{list} ほか {n} 件"},

		// Fields of a notice about an action
		"addresses":     {"地址", "Addresses", "주소", "アドレス"},
		"notOn":         {"没拦截的服务器", "Not blocked on", "차단하지 않은 서버", "ブロックしていないサーバー"},
		"whyAsk":        {"为什么先问你", "Why KYUU asks", "먼저 확인하는 이유", "先に確認する理由"},
		"takeCare":      {"注意", "Take care", "주의", "注意"},
		"why":           {"原因：{reason}", "Why: {reason}", "이유: {reason}", "理由: {reason}"},
		"until":         {"自动解除时间", "Until", "자동 해제", "自動解除"},
		"heldUntil":     {"已先拦截到", "Blocked meanwhile until", "우선 차단 기한", "先にブロック中（期限）"},
		"waitsUntil":    {"最晚回复时间", "Waits until", "응답 기한", "回答期限"},
		"newUntil":      {"做同样事情的新地址也会拦截，直到", "New ones that do the same are blocked until", "같은 행동을 하는 새 주소도 차단하는 기한", "同じことをする新しいアドレスもブロックする期限"},
		"alsoNew":       {Chinese.Blocking("later", nil), "The answer also holds for new addresses that do the same.", Korean.Blocking("later", nil), Japanese.Blocking("later", nil)},
		"list":          {"查看列表", "List", "목록 보기", "一覧を見る"},
		"undo":          page("undo", "Undo"),
		"stop":          {"不再拦截新地址", "Stop that", "새 주소 차단 중지", "新しいアドレスのブロックを停止"},
		"onPage":        {"在 KYUU 页面的“防护”里批准或拒绝，也可以运行命令。", "Approve or reject it under Protection in the console, or with a command.", "KYUU 화면의 ‘보호’에서 승인하거나 거절하세요. 명령으로도 할 수 있습니다.", "KYUU の画面の「防御」で承認か拒否をします。コマンドでもできます。"},
		"approve":       page("approve", "Approve"),
		"deny":          page("reject", "Deny"),
		"approveAlike":  {"批准所有做同样事情的地址", "Approve for all that do the same", "같은 행동을 하는 주소 모두 승인", "同じことをするアドレスをすべて承認"},
		"needsYou":      {"KYUU 等你批准", "KYUU approval needed", "KYUU 승인 요청", "KYUU 承認待ち"},
		"undone":        {"KYUU 撤回了一个动作", "KYUU action undone", "KYUU가 조치를 되돌렸습니다", "KYUU が操作を取り消しました"},
		"applied":       {"KYUU 执行了一个动作", "KYUU action applied", "KYUU가 조치를 실행했습니다", "KYUU が操作を実行しました"},
		"unable":        {"KYUU 没能拦下攻击", "KYUU could not block an attack", "KYUU가 공격을 차단하지 못했습니다", "KYUU が攻撃をブロックできませんでした"},
		"onlyLooks":     {"KYUU 在这台服务器上只能看", "KYUU can only look at this server", "KYUU는 이 서버를 볼 수만 있습니다", "KYUU はこのサーバーを見ることしかできません"},
		"turnOn":        {"在“防护”页开启拦截", "Turn on blocking on the page “Protection”", "‘보호’ 페이지에서 차단을 켜세요", "「防御」ページでブロックを有効にしてください"},
		"answeredAfter": {"{url} 之前回应 {before}，之后{after}", "{url} answered {before} before and {after} afterwards", "{url} 응답: 이전 {before}, 이후 {after}", "{url} の応答: 以前は {before}、その後は{after}"},
		"nothing":       {"没有回应", "nothing", "없음", "なし"},
		"answered":      {"回应 {code}", "{code}", "{code}", " {code}"},

		// Buttons under a message and what a chat answers
		"createIssue":    {"创建 GitHub 工单", "Create GitHub issue", "GitHub 이슈 만들기", "GitHub イシューを作成"},
		"syncLinear":     {"创建 Linear 工单", "Sync to Linear", "Linear 이슈 만들기", "Linear イシューを作成"},
		"allowlist":      {"30 天内不再提醒", "Allowlist", "30일 동안 알리지 않기", "30 日間通知しない"},
		"blockEdge":      {"在 Cloudflare 拦截 7 天", "Approve Cloudflare block", "Cloudflare에서 7일 동안 차단", "Cloudflare で 7 日間ブロック"},
		"badPayload":     {"读不懂这个请求", "Invalid interaction payload", "요청을 읽을 수 없습니다", "リクエストを読み取れません"},
		"noAction":       {"没有选择操作", "No action selected", "선택한 작업이 없습니다", "操作が選ばれていません"},
		"badAction":      {"操作编号不对", "Invalid action ID", "작업 번호가 올바르지 않습니다", "操作の番号が正しくありません"},
		"unknownAction":  {"KYUU 不认识这个操作", "Unsupported action", "KYUU가 모르는 작업입니다", "KYUU の知らない操作です"},
		"notApprover":    {"没有执行 · 你不在审批人名单里", "Action rejected · user not in approver allowlist", "실행하지 않음 · 승인자 목록에 없는 사용자입니다", "実行していません · 承認者リストに登録されていません"},
		"noLedger":       {"没有执行 · 需要审计账本", "Mutation rejected · audit ledger required", "실행하지 않음 · 감사 원장이 필요합니다", "実行していません · 監査台帳が必要です"},
		"noIssues":       {"还没有设置工单", "Issue handler not configured", "이슈 연동이 설정되지 않았습니다", "イシュー連携が設定されていません"},
		"noEdge":         {"还没有设置 Cloudflare 拦截", "Cloudflare mitigation handler not configured", "Cloudflare 차단이 설정되지 않았습니다", "Cloudflare のブロックが設定されていません"},
		"noAllowlist":    {"这里不能设置不再提醒", "Allowlist handler not configured", "여기에서는 알림을 끌 수 없습니다", "ここでは通知を止められません"},
		"noDecisions":    {"这里不能批准或拒绝", "Enforcement handler not configured", "여기에서는 승인하거나 거절할 수 없습니다", "ここでは承認も拒否もできません"},
		"issueFailed":    {"没能创建工单", "Issue creation failed", "이슈를 만들지 못했습니다", "イシューを作成できませんでした"},
		"issueMade":      {"已创建工单 · {name}", "Issue created · {name}", "이슈를 만들었습니다 · {name}", "イシューを作成しました · {name}"},
		"noSource":       {"缺少来源地址", "Missing source IP", "출처 주소가 없습니다", "送信元アドレスがありません"},
		"edgeFailed":     {"没能在 Cloudflare 拦截", "Cloudflare mitigation failed", "Cloudflare에서 차단하지 못했습니다", "Cloudflare でブロックできませんでした"},
		"edgeDone":       {"已在 Cloudflare 拦截 {x}（{mode}）· {date} 自动解除", "Cloudflare {mode} active · {x} · expires {date}", "Cloudflare에서 {x}을(를) 차단했습니다({mode}) · {date} 자동 해제", "Cloudflare で {x} をブロックしました（{mode}）· {date} に自動解除"},
		"badExpiry":      {"到期时间不对", "Invalid allowlist expiry", "만료 시간이 올바르지 않습니다", "期限が正しくありません"},
		"allowFailed":    {"没能设置", "Allowlist update failed", "설정하지 못했습니다", "設定できませんでした"},
		"allowDone":      {"{id} 不再提醒，直到 {date}", "Allowlisted · {id} · expires {date}", "{date}까지 {id}을(를) 알리지 않습니다", "{date} まで {id} を通知しません"},
		"approved":       {"已批准", "Approved", "승인함", "承認しました"},
		"denied":         {"已拒绝", "Denied", "거절함", "拒否しました"},
		"notApplied":     {"没有执行", "not applied", "실행되지 않음", "実行されていません"},
		"handled":        {"已经处理过了", "Already handled", "이미 처리되었습니다", "対応済みです"},
		"tooOld":         {"这个请求已经不用回答了", "Nothing waits for an answer any more", "더 이상 응답이 필요하지 않습니다", "もう回答の必要はありません"},
		"by":             {"操作人 {who}", "by {who}", "처리한 사람 {who}", "操作した人 {who}"},
		"result":         {"结果", "Result", "결과", "結果"},
		"working":        {"正在处理", "Working on it", "처리하는 중입니다", "処理しています"},
		"busy":           {"已经在处理了", "This is already in progress", "이미 처리하는 중입니다", "すでに処理しています"},
		"why:paused":     {"KYUU 现在不做新的拦截", "KYUU adds no blocks now", "KYUU가 지금은 새로 차단하지 않습니다", "KYUU は今、新しいブロックをしません"},
		"why:refused":    {"KYUU 重新检查后不执行", "KYUU checked it again and refused it", "KYUU가 다시 확인한 뒤 실행하지 않았습니다", "KYUU が再確認し、実行しませんでした"},
		"why:channel":    {"没有能执行它的防火墙或网关", "no firewall or gateway can carry it out", "실행할 수 있는 방화벽이나 게이트웨이가 없습니다", "実行できるファイアウォールやゲートウェイがありません"},
		"why:approver":   {"你不在 cloudflare.waf.allowed_approvers 名单里", "you are not listed in cloudflare.waf.allowed_approvers", "cloudflare.waf.allowed_approvers 목록에 없는 사용자입니다", "cloudflare.waf.allowed_approvers に登録されていません"},
		"nBlocked":       {"拦截了 {n} 个", "{n} blocked", "{n}개 차단", "{n} 件をブロック"},
		"nDenied":        {"拒绝了 {n} 个", "{n} denied", "{n}개 거절", "{n} 件を拒否"},
		"nWaiting":       {"还有 {n} 个在等", "{n} still waiting", "{n}개 대기 중", "{n} 件が待機中"},
		"holdsUntil":     {"做同样事情的新地址也这样处理，直到 {time}", "holds for new ones that do the same until {time}", "같은 행동을 하는 새 주소에도 {time}까지 적용", "同じことをする新しいアドレスにも {time} まで適用"},
		"endsAt":         {"{time} 自动解除", "expires {time}", "{time} 자동 해제", "{time} に自動解除"},
		"st:done":        {"完成", "done", "완료", "完了"},
		"st:pending":     {"还在等批准", "pending", "승인 대기 중", "承認待ち"},
		"st:applying":    {"正在执行，还没确认", "applying", "적용 중, 아직 확인되지 않음", "適用中、未確認"},
		"st:active":      {"已生效", "active", "적용됨", "適用済み"},
		"st:drafted":     {"只写了草稿", "drafted", "초안만 작성함", "下書きのみ"},
		"st:simulated":   {"只是模拟", "simulated", "모의 실행만 함", "シミュレーションのみ"},
		"st:refused":     {"KYUU 不执行这个操作", "refused", "KYUU가 실행하지 않는 작업", "KYUU が実行しない操作"},
		"st:rejected":    {"已拒绝", "rejected", "거절됨", "拒否済み"},
		"st:expired":     page("xExpired", "expired"),
		"st:rolled_back": {"已撤回", "rolled_back", "되돌림", "取り消し済み"},
		"st:failed":      {"失败", "failed", "실패", "失敗"},

		"st:approval_expired": {"等批准的时间已过", "approval_expired", "승인 기한이 지남", "承認の期限切れ"},

		// The daily summary: its title, and the lines in their order
		"dgIntrusion": {"小结：{n} 起入侵没处理", "Summary: {n} intrusion{s} to handle", "요약: 처리하지 않은 침입 {n}건", "まとめ: 未対応の侵入 {n} 件"},
		"dgNow":       {"小结：{n} 条要立即处理的新告警", "Summary: {n} new alert{s} to fix now", "요약: 즉시 처리할 새 경고 {n}건", "まとめ: 今すぐ対応する新しいアラート {n} 件"},
		"dgStale":     {"小结：这次没查成", "Summary: the check did not finish", "요약: 이번 점검을 마치지 못했습니다", "まとめ: 今回は点検できませんでした"},
		"dgMissed":    {"小结：{n} 台服务器没查到", "Summary: {n} server{s} not checked", "요약: 점검하지 못한 서버 {n}대", "まとめ: 確認できなかったサーバー {n} 台"},
		"dgHandled":   {"小结：{n} 起入侵，已处理", "Summary: {n} intrusion{s}, handled", "요약: 침입 {n}건, 처리함", "まとめ: 侵入 {n} 件、対応済み"},
		"dgNew":       {"小结：{n} 条新告警", "Summary: {n} new alert{s}", "요약: 새 경고 {n}건", "まとめ: 新しいアラート {n} 件"},
		"dgUnread":    {"小结：没有新告警，{n} 项没读到", "Summary: no new alerts, {n} item{s} not read", "요약: 새 경고 없음, 읽지 못한 항목 {n}개", "まとめ: 新しいアラートなし、読み取れなかった項目 {n} 件"},
		"dgOff":       {"小结：KYUU 停了 {long}", "Summary: KYUU was off for {long}", "요약: KYUU가 {long} 동안 멈춤", "まとめ: KYUU は{long}停止"},
		"dgNone":      {"小结：没有发现新问题", "Summary: nothing new found", "요약: 새로 발견된 문제 없음", "まとめ: 新しい問題は見つかりませんでした"},
		"dgAlso":      {"，{n} 台没查到", ", {n} server{s} not checked", ", 점검 못 한 서버 {n}대", "、未確認のサーバー {n} 台"},
		"dlStale":     {"上次查成是 {time}", "Last finished check: {time}", "마지막으로 마친 점검: {time}", "最後に完了した点検: {time}"},
		"dlMissed":    {"没查到：{names}", "Not checked: {names}", "점검하지 못함: {names}", "確認できず: {names}"},
		"dlMissedN":   {"{n} 台服务器没查到", "{n} server{s} not checked", "점검하지 못한 서버 {n}대", "確認できなかったサーバー {n} 台"},
		"dlUnread":    {"有 {n} 项没读到", "{n} item{s} not read", "읽지 못한 항목 {n}개", "読み取れなかった項目 {n} 件"},
		"dlIntrusion": {"入侵 {n} 起，没处理的 {open} 起", "{n} intrusion{s}, {open} not handled", "침입 {n}건, 미처리 {open}건", "侵入 {n} 件、未対応 {open} 件"},
		"dlNew":       {"新告警 {n} 条：{titles}", "{n} new alert{s}: {titles}", "새 경고 {n}건: {titles}", "新しいアラート {n} 件: {titles}"},
		"dlNewN":      {"新告警 {n} 条", "{n} new alert{s}", "새 경고 {n}건", "新しいアラート {n} 件"},
		"dlWaiting":   {"{n} 个动作等你点头", "{n} action{s} waiting for your OK", "동의를 기다리는 작업 {n}건", "承認待ちの操作 {n} 件"},
		"dlFixed":     {"修好了 {n} 条", "{n} fixed", "해결 {n}건", "解決 {n} 件"},
		"dlBlocked":   {"拦下 {n} 个地址", "Addresses blocked: {n}", "차단한 주소 {n}개", "遮断したアドレス {n} 件"},
		"dlEdge":      {"Cloudflare 拦下 {n} 次访问", "Cloudflare stopped {n} request{s}", "Cloudflare가 막은 요청 {n}건", "Cloudflare が止めたアクセス {n} 件"},
		"dlEdgeMin":   {"Cloudflare 至少拦下 {n} 次访问", "Cloudflare stopped at least {n} request{s}", "Cloudflare가 막은 요청 {n}건 이상", "Cloudflare が止めたアクセス {n} 件以上"},
		"dlDecoy":     {"诱饵被碰 {n} 次", "Decoys touched {n} time{s}", "미끼 접촉 {n}회", "おとりへの接触 {n} 回"},
		"dlDecoyUsed": {"诱饵被用了 {n} 次", "Decoys used {n} time{s}", "미끼 사용 {n}회", "おとりの使用 {n} 回"},
		"dlOff":       {"KYUU 停了 {long}，这段时间没有防护", "KYUU was off for {long}. Nothing was protected then", "KYUU가 {long} 동안 멈춰 보호하지 못했습니다", "KYUU は {long}停止し、その間は防御していませんでした"},
		"dlNone":      {"查过 {n} 台服务器，没有发现新问题", "{n} server{s} checked, nothing new found", "서버 {n}대 점검, 새 문제 없음", "サーバー {n} 台を確認、新しい問題なし"},
		"dlOpen":      {"以前的告警还有 {n} 条没处理", "{n} earlier alert{s} still open", "이전 경고 {n}건이 남아 있음", "以前のアラートが {n} 件未対応"},

		// What the marks in the text of an AI stand for, see digest_writer.go
		"da:intrusions": {"{n} 起还没处理的入侵", "{n} intrusion{s} to handle", "처리하지 않은 침입 {n}건", "未対応の侵入 {n} 件"},
		"da:handled":    {"{n} 起已经处理的入侵", "{n} handled intrusion{s}", "처리한 침입 {n}건", "対応済みの侵入 {n} 件"},
		"da:new_now":    {"{n} 条要立即处理的新告警", "{n} new alert{s} to fix now", "즉시 처리할 새 경고 {n}건", "今すぐ対応する新しいアラート {n} 件"},
		"da:new_soon":   {"{n} 条要尽快处理的新告警", "{n} new alert{s} to fix soon", "빨리 처리할 새 경고 {n}건", "早めに対応する新しいアラート {n} 件"},
		"da:new_later":  {"{n} 条有空再处理的新告警", "{n} new alert{s} to fix later", "나중에 처리할 새 경고 {n}건", "後で対応する新しいアラート {n} 件"},
		"da:missed":     {"{n} 台没查到的服务器", "{n} server{s} not checked", "점검하지 못한 서버 {n}대", "確認できなかったサーバー {n} 台"},
		"da:fixed":      {"{n} 条修好的告警", "{n} fixed alert{s}", "해결된 경고 {n}건", "解決したアラート {n} 件"},
		"da:blocked":    {"{n} 个拦下的地址", "{n} blocked IP{s}", "차단한 주소 {n}개", "遮断したアドレス {n} 件"},
		"da:open":       {"{n} 条以前的告警", "{n} earlier alert{s}", "이전 경고 {n}건", "以前のアラート {n} 件"},
		"da:upgrade":    {"升级到修好的版本", "Upgrade to a fixed version", "수정된 버전으로 업그레이드", "修正版に更新"},

		// What the terminal asks for
		"newPass":  {"给 KYUU 设一个口令（至少 {n} 个字符）", "New vault passphrase, {n} characters or more", "KYUU 암호 정하기 ({n}자 이상)", "KYUU のパスフレーズを決める（{n} 文字以上）"},
		"samePass": {"再输一遍", "The same passphrase again", "암호 다시 입력", "もう一度入力"},
		// kyuu move
		"moveFound":      {"{file} 里有 {n} 台服务器", "{n} server{s} in {file}", "{file}에 서버 {n}대", "{file} にサーバー {n} 台"},
		"moveNone":       {"{file} 里没有服务器。也可以直接写地址：{cmd}", "No servers in {file}. An address works too: {cmd}", "{file}에 서버가 없습니다. 주소를 직접 써도 됩니다: {cmd}", "{file} にサーバーがありません。アドレスを直接書くこともできます: {cmd}"},
		"moveHas":        {"已接入", "connected", "연결됨", "接続済み"},
		"moveJump":       {"要经跳板机，接不了", "behind a jump host, KYUU cannot connect it", "점프 서버를 거쳐야 해서 연결할 수 없음", "踏み台を経由するため接続できません"},
		"moveOdd":        {"地址看不懂", "no usable address", "주소를 읽을 수 없음", "アドレスを読み取れません"},
		"moveConnect":    {"接入", "Connect", "연결", "接続"},
		"moveTake":       {"搬过来", "Take over", "가져오기", "引き継ぐ"},
		"moveConnected":  {"接好了 {n} 台：{list}", "{n} server{s} connected: {list}", "{n}대를 연결했습니다: {list}", "{n} 台を接続しました: {list}"},
		"moveSet":        {"设置好了 {n} 台：{list}", "{n} server{s} set up: {list}", "{n}대를 설정했습니다: {list}", "{n} 台を設定しました: {list}"},
		"moveCleared":    {"清干净了 {n} 台：{list}", "{n} server{s} cleared: {list}", "{n}대를 정리했습니다: {list}", "{n} 台を片付けました: {list}"},
		"moveCheck":      {"体检", "Audit", "점검", "点検"},
		"moveOld":        {"原来的设置", "What was set up before", "기존 설정", "以前の設定"},
		"moveRuns":       {"fail2ban 在封地址", "fail2ban blocks addresses", "fail2ban이 주소를 차단 중", "fail2ban がアドレスをブロック中"},
		"moveBoth":       {"fail2ban 和 KYUU 都在封", "fail2ban and KYUU both block", "fail2ban과 KYUU가 모두 차단 중", "fail2ban と KYUU の両方がブロック中"},
		"moveWaits":      {"KYUU 能封的时候接替 fail2ban", "KYUU replaces fail2ban as soon as it can block", "KYUU가 차단할 수 있게 되면 fail2ban을 대신함", "KYUU がブロックできるようになれば fail2ban と交代"},
		"moveReplaced":   {"KYUU 代替 fail2ban 在封", "KYUU blocks in place of fail2ban", "KYUU가 fail2ban 대신 차단 중", "KYUU が fail2ban の代わりにブロック中"},
		"moveFailed":     {"没能切换 fail2ban", "fail2ban could not be switched", "fail2ban을 전환하지 못함", "fail2ban を切り替えられませんでした"},
		"moveNever":      {"fail2ban 永远不封", "Never blocked by fail2ban", "fail2ban이 절대 차단하지 않음", "fail2ban が決してブロックしない"},
		"moveName":       {"是域名，带不过来", "a name, KYUU takes only addresses", "도메인이라 가져올 수 없음", "ドメイン名なので引き継げません"},
		"moveWide":       {"范围太大，带不过来", "too wide for KYUU", "범위가 너무 넓어 가져올 수 없음", "範囲が広すぎて引き継げません"},
		"moveChoose":     {"选一种", "Choose", "선택", "選択"},
		"moveKept":       {"KYUU 永远不封：{list}", "KYUU never blocks: {list}", "KYUU가 절대 차단하지 않음: {list}", "KYUU が決してブロックしない: {list}"},
		"moveServe":      {"KYUU 在运行时才会封", "KYUU blocks only while it runs", "KYUU가 실행 중일 때만 차단합니다", "KYUU は動いている間だけブロックします"},
		"oldPass":        {"KYUU 的口令", "Vault passphrase", "KYUU 암호", "KYUU のパスフレーズ"},
		"shortPass":      {"太短了。", "Too short.", "너무 짧습니다.", "短すぎます。"},
		"differ":         {"两次输入的不一样。", "The two differ.", "두 입력이 서로 다릅니다.", "2 つの入力が一致しません。"},
		"backupPass":     {"备份的口令", "Password of the backup", "백업 암호", "バックアップのパスワード"},
		"sameBackupPass": {"再输一遍", "The same password again", "암호 다시 입력", "もう一度入力"},

		// Commands in a chat
		"badCommand":   {"KYUU 不认识这个命令", "Unsupported command", "KYUU가 모르는 명령입니다", "KYUU の知らないコマンドです"},
		"badSub":       {"可用的子命令：status、trap", "Unknown subcommand · supported: status, trap", "사용할 수 있는 하위 명령: status, trap", "使えるサブコマンド: status、trap"},
		"noStatus":     {"这里看不到状态", "Status provider not configured", "여기에서는 상태를 볼 수 없습니다", "ここでは状態を見られません"},
		"statusFailed": {"现在读不到状态", "Status unavailable", "지금은 상태를 읽을 수 없습니다", "今は状態を読み取れません"},
		"noDecoys":     {"这里看不到诱饵", "Trap provider not configured", "여기에서는 미끼를 볼 수 없습니다", "ここではおとりを見られません"},
		"decoysFailed": {"现在读不到诱饵", "Trap inventory unavailable", "지금은 미끼를 읽을 수 없습니다", "今はおとりを読み取れません"},
		"decoyTitle":   {"KYUU 诱饵", "KYUU traps", "KYUU 미끼", "KYUU のおとり"},
		"decoysActive": {"KYUU 诱饵 · {n} 个在用", "KYUU traps · {n} active", "KYUU 미끼 · {n}개 사용 중", "KYUU のおとり · {n} 個が有効"},
		"decoysAll":    {"共布置过 {n} 个", "Total issued: {n}", "지금까지 {n}개 설치", "これまでに {n} 個設置"},
		"decoysNone":   page("uNoTrap", "No traps issued"),
		"decoyCounts":  {"内部在用 {in} 个 · 外部在用 {out} 个 · 停用 {off} 个", "Internal active: {in} · External active: {out} · Inactive: {off}", "내부 사용 중 {in}개 · 외부 사용 중 {out}개 · 사용 안 함 {off}개", "内部で有効 {in} 個 · 外部で有効 {out} 個 · 無効 {off} 個"},
		"active":       {"在用", "active", "사용 중", "有効"},
		"inactive":     {"停用", "inactive", "사용 안 함", "無効"},
		"internal":     {"内部", "internal", "내부", "内部"},
		"external":     {"外部", "external", "외부", "外部"},
	}
})

var plainValue = regexp.MustCompile(`^(\S+) answered (\S+) before and (\S+) afterwards`)

// Worse says how a site changed after an action. The text of the record is in English.
func (l Lang) Worse(text string) string {
	m := plainValue.FindStringSubmatch(text)
	if l == English || m == nil {
		return text
	}
	after := l.Say("nothing", nil)
	if m[3] != "nothing" {
		after = l.Say("answered", Vars{"code": m[3]})
	}
	return l.Say("answeredAfter", Vars{"url": m[1], "before": m[2], "after": after})
}

// Level names a severity: in English as the terminal does, and otherwise by the urgency in the console.
func (l Lang) Level(level core.RiskLevel) string {
	if level == "" {
		level = core.RiskNA
	}
	key := map[core.RiskLevel]string{
		core.RiskIntrusion: "intrusion", core.RiskCritical: "now", core.RiskHigh: "soon", core.RiskMedium: "later", core.RiskLow: "later",
		core.RiskRecon: "probe", core.RiskPass: "ok", core.RiskNA: "notChecked",
	}[level]
	if l == English || key == "" {
		return string(level)
	}
	return l.Console(key, nil)
}

// Reach says from where an asset can be reached.
func (l Lang) Reach(level core.ReachabilityLevel) string {
	if level == "" || level == core.ReachUnknown {
		return l.Say("unknownReach", nil)
	}
	if text := l.Say(string(level), nil); text != "" {
		return text
	}
	return string(level)
}

// Score is the zero trust score and how much of it was assessed.
func (l Lang) Score(z core.ZeroTrustScore) string {
	if l == English {
		return z.Summary()
	}
	score := l.Console("notChecked", nil)
	if z.HasScore && z.AssessedCount > 0 {
		score = fmt.Sprintf("%d/100 · %s", z.Score, l.Console("checked", Vars{"n": z.AssessedCount}))
	}
	return score
}

const decoyUsed = "Decoy used"

// DecoyUsed is the title of an intrusion. The one that KYUU stores is in English.
func (l Lang) DecoyUsed(stored, host string) string {
	if stored == "" {
		stored = decoyUsed + " · " + host
	}
	if l == English || !strings.HasPrefix(stored, decoyUsed) {
		return stored
	}
	return l.Console("heroDecoySub", Vars{"host": host})
}

// briefWords are the words of the stored intel brief that the fields of a message do not have, see internal/traps/intel.go.
var briefWords = map[string][4]string{
	"Used by":              {"谁用的", "Used by", "사용한 곳", "使った側"},
	"ASN":                  {"网络", "ASN", "네트워크", "ネットワーク"},
	"Country":              {"国家", "Country", "국가", "国"},
	"Read by":              {"谁读的", "Read by", "읽은 곳", "読んだ側"},
	"Delay":                {"间隔", "Delay", "간격", "間隔"},
	"Networks using token": {"用过它的网络", "Networks using token", "이 값을 사용한 네트워크 수", "この値を使ったネットワーク数"},
	"First use":            {"第一次使用", "First use", "첫 사용", "最初の使用"},
	"Credential":           {"密码或密钥", "Credential", "비밀번호나 키", "パスワードやキー"},
	"User-Agent":           {"客户端", "User-Agent", "클라이언트", "クライアント"},
}

var (
	briefLabel = regexp.MustCompile(`(^|\n|· )([A-Z][A-Za-z -]*): `)
	briefLogin = regexp.MustCompile(`fake SSH login · tried on (.*)`)
	briefFirst = regexp.MustCompile(`(First use: )(\d+)([smhd])(?:\d+[smh])? earlier`)
	briefNet   = regexp.MustCompile(` · (same|different|unknown) network\b`)
)

// briefAgo are the ends of a time that has passed since, by its unit.
var briefAgo = map[string][4]string{
	"s": {" 秒前", "", "초 전", " 秒前"},
	"m": {" 分钟前", "", "분 전", " 分前"},
	"h": {" 小时前", "", "시간 전", " 時間前"},
	"d": {" 天前", "", "일 전", " 日前"},
}

var briefNets = map[string][4]string{
	"same":      {"同一个网络", "", "같은 네트워크", "同じネットワーク"},
	"different": {"不同的网络", "", "다른 네트워크", "別のネットワーク"},
	"unknown":   {"未知网络", "", "알 수 없는 네트워크", "不明なネットワーク"},
}

// Brief translates the labels of the stored intel brief of an intrusion, and the values that are words of KYUU.
func (l Lang) Brief(text string) string {
	if l == English {
		return text
	}
	if m := briefLogin.FindStringSubmatch(text); m != nil {
		text = strings.Replace(text, m[0], l.Say("decoyLogin", Vars{"host": m[1]}), 1)
	}
	text = briefFirst.ReplaceAllStringFunc(text, func(m string) string {
		p := briefFirst.FindStringSubmatch(m)
		return p[1] + p[2] + briefAgo[p[3]][l]
	})
	text = briefNet.ReplaceAllStringFunc(text, func(m string) string { return " · " + briefNets[briefNet.FindStringSubmatch(m)[1]][l] })
	return briefLabel.ReplaceAllStringFunc(text, func(m string) string {
		p := briefLabel.FindStringSubmatch(m)
		row, ok := briefWords[p[2]]
		if !ok {
			row, ok = messages()[strings.ToLower(p[2])]
		}
		if !ok {
			return m
		}
		return p[1] + l.Label(row[l], "")
	})
}

// Steps are what to do about an intrusion. KYUU stores its own four in English.
func (l Lang) Steps(stored []string, host, source string) []string {
	own := []string{"Isolate host", "Block source", "Rotate credentials", "Review logins"}
	if len(stored) == 0 {
		stored = own
	}
	if l == English || slices.ContainsFunc(stored, func(step string) bool { return !slices.Contains(own, step) }) {
		return stored
	}
	steps := make([]string, len(stored))
	for i, step := range stored {
		at := slices.Index(own, step)
		steps[i] = l.Console("step"+strconv.Itoa(at+1), Vars{"host": host, "ip": source})
	}
	return steps
}
