package core

import "testing"

func TestJudgeAgentAct(t *testing.T) {
	for _, c := range []struct {
		mode string
		act  AgentAct
		want AgentVerdict
	}{
		{"observe", ActLook, VerdictAllow},
		{"observe", ActCheck, VerdictAllow},
		{"observe", ActChange, VerdictRefuse},
		{"approve_only", ActLook, VerdictAllow},
		{"approve_only", ActChange, VerdictAsk},
		{"auto", ActChange, VerdictAllow},
		{"auto", "delete", VerdictRefuse},
		{"yolo", ActLook, VerdictRefuse},
	} {
		if got := JudgeAgentAct(c.mode, c.act); got != c.want {
			t.Errorf("JudgeAgentAct(%q, %q) = %q, want %q", c.mode, c.act, got, c.want)
		}
	}
}
