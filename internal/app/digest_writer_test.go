package app

import "testing"

// What an AI wrote goes out only when it says no more than KYUU knows.
func TestFillDigest(t *testing.T) {
	values := map[string]string{"new_now": "2 条要立即处理的新告警", "S1": "web-1", "A1": "SSH 允许用密码登录", "missed": "1 台没查到的服务器", "blocked": "12 个被拦下的地址"}
	for text, want := range map[string]string{
		"昨晚多了 {new_now}，先看 {S1} 上的“{A1}”。{missed}，等它连上再查。":                                          "昨晚多了 2 条要立即处理的新告警，先看 web-1 上的“SSH 允许用密码登录”。1 台没查到的服务器，等它连上再查。",
		"Overnight there were {new_now}. Start with {A1} on {S1}. KYUU could not look at {missed}.": "Overnight there were 2 条要立即处理的新告警. Start with SSH 允许用密码登录 on web-1. KYUU could not look at 1 台没查到的服务器.",
		"밤사이 {new_now}이(가) 생겼습니다. {missed}도 있습니다.":                                                  "밤사이 2 条要立即处理的新告警이(가) 생겼습니다. 1 台没查到的服务器도 있습니다.",
		"夜の間に{new_now}がありました。{missed}もあります。":                                                        "夜の間に2 条要立即处理的新告警がありました。1 台没查到的服务器もあります。",

		"{S1}: turn on two-step sign-in. {new_now} {missed}": "web-1: turn on two-step sign-in. 2 条要立即处理的新告警 1 台没查到的服务器",

		"昨晚多了 {new_now}，{missed} 没查到，其他一切正常。":           "",
		"没有发现别的入侵。{new_now}，{missed}。":                  "",
		"其余服务器不用担心。{new_now}，{missed}。":                 "",
		"Nothing to worry about. {new_now} {missed}":    "",
		"No other intrusions. {new_now} {missed}":       "",
		"나머지는 괜찮습니다. {new_now} {missed}":                "",
		"ほかの侵入はありません。{new_now}{missed}":                 "",
		"十余台服务器有问题。{new_now}，{missed}。":                 "",
		"Everything else is safe. {new_now} {missed}":   "",
		"다른 문제는 없습니다. {new_now} {missed}":               "",
		"他の問題はありません。{new_now}{missed}":                  "",
		"昨晚多了 5 条告警 {new_now} {missed}":                 "",
		"昨晚多了 ５ 条告警 {new_now} {missed}":                 "",
		"昨晚多了 {new_now}，其中三台服务器要先看，{missed}。":           "",
		"Both servers need a look. {new_now} {missed}":  "",
		"두 대를 확인하세요. {new_now} {missed}":                "",
		"See evil.example/x {new_now} {missed}":         "",
		"Sign in at {S1}.com/login. {new_now} {missed}": "",
		"昨晚多了 {new_now}。":                               "", // and nothing about the server that was missed
		"{new_now} {missed} {S9}":                       "",
		"{new_now} {missed} {":                          "",
	} {
		got, err := fillDigest(text, values, []string{"new_now", "missed"})
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%s\n gives %q, %v\n want  %q", text, got, err, want)
		}
	}
}
