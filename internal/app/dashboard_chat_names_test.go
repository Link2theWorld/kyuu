package app

import (
	"testing"

	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

// The person and the AI may both call a server by the name that the person gave it.
func TestWorkGoesToTheServerWithTheName(t *testing.T) {
	home := dashboard.HomeResponse{Servers: []dashboard.HomeServer{{ID: "web-1", Name: "主站"}, {ID: "web-10"}, {ID: "db-1", Name: "主站数据库"}}}
	for text, want := range map[string]string{"看看主站的日志": "web-1", "主站数据库有没有后门": "db-1", "web-10 的进程": "web-10", "看看进程": ""} {
		if got := guessWork(text, home).server; got != want {
			t.Errorf("guessWork(%q) = %q, want %q", text, got, want)
		}
	}
	for said, want := range map[string]string{"主站": "web-1", "web-10": "web-10", "elsewhere": "", "": ""} {
		if got := plannedWork(llm.ChatDecision{Server: said, Tasks: []llm.ChatTask{{Agent: "surface"}}}, home, nil).server; got != want {
			t.Errorf("plannedWork(%q) = %q, want %q", said, got, want)
		}
	}
}
