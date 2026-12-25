package cloudflare

import (
	"encoding/json"
	"testing"
)

func TestWhichNamesAskForALoginOfAccess(t *testing.T) {
	const name = "grafana.example.com"
	for app, want := range map[string]bool{
		`{"type":"self_hosted","domain":"grafana.example.com"}`:                                                                                   true,
		`{"type":"self_hosted","domain":"Grafana.example.com/*"}`:                                                                                 true,
		`{"type":"self_hosted","domain":"*.example.com"}`:                                                                                         true,
		`{"type":"self_hosted","domain":"graf*.example.com"}`:                                                                                     true,
		`{"type":"self_hosted","domain":"x.example.com","self_hosted_domains":["x.example.com","grafana.example.com"]}`:                           true,
		`{"type":"self_hosted","domain":"x.example.com","destinations":[{"type":"public","uri":"grafana.example.com"}]}`:                          true,
		`{"type":"self_hosted","domain":"grafana.example.com","policies":[{"decision":"allow","include":[{"email":{"email":"a@example.com"}}]}]}`: true,

		`{"type":"self_hosted","domain":"example.com"}`:                                                                        false,
		`{"type":"self_hosted","domain":"*.ops.example.com"}`:                                                                  false,
		`{"type":"self_hosted","domain":"grafana.example.com/login"}`:                                                          false,
		`{"type":"bookmark","domain":"grafana.example.com"}`:                                                                   false, // a link on the start page
		`{"type":"self_hosted","domain":"grafana.example.com","policies":[{"decision":"bypass","include":[{"everyone":{}}]}]}`: false,
	} {
		var a cfAccessApp
		if err := json.Unmarshal([]byte(app), &a); err != nil {
			t.Fatal(err)
		}
		if got := asksForLogin([]cfAccessApp{a}, name); got != want {
			t.Errorf("%s: %v", app, got)
		}
	}
}
