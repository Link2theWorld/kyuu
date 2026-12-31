package agents

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Link2theWorld/kyuu/internal/core"
	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

// errNotPermitted goes to the model, which has to tell the person.
var errNotPermitted = errors.New("not permitted: the person said no or works in read only. Nothing was done. Say in the summary what you wanted to do, and why")

// lentSpec makes a tool that KYUU lends out one of an agent. It asks for permission each time.
func lentSpec(t toolbridge.Tool, permit func(ctx context.Context, act core.AgentAct, tool, server string) (bool, error)) ToolSpec {
	fields, _ := t.Schema["properties"].(map[string]any)
	args, _ := json.Marshal(fields)
	return ToolSpec{
		Name: t.Name, Description: t.Description, ArgsSchema: string(args), Schema: t.Schema,
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			if !t.Judged {
				where := ""
				if t.About != nil {
					where = t.About(ctx, args)
				}
				for _, name := range []string{"server", "zone"} {
					// The model can add a field that the tool does not have, and would then choose what the person reads.
					if s, _ := args[name].(string); where == "" && fields[name] != nil {
						where = s
					}
				}
				ok, err := permit(ctx, t.Act, t.Name, where)
				if err != nil {
					return nil, err
				}
				if !ok {
					return nil, errNotPermitted
				}
			}
			return t.Run(ctx, args)
		},
	}
}

// lentAgentSpec is an agent that has nothing but lent tools. Without an AI nobody can use them.
func lentAgentSpec(role AgentRole) AgentSpec {
	instructions := "You block attackers and close ports, on the firewall of a server or at Cloudflare in front of a website, and you tell what is blocked now. " +
		"Look first: what is blocked, what Cloudflare stopped, whether the address really attacked. Change something only when the task asks for it, and only what it names. " +
		"Say in the summary what is in effect, until when, and what still waits for the person's yes on this page."
	switch role {
	case RoleReport:
		instructions = "You prepare abuse reports: letters to the networks that attackers came from, with the lines of the logs as evidence. KYUU reads the records, picks the attackers and writes the letters; you choose the period or the event that the task means. " +
			"Say in the summary how many letters wait, to which networks, for what, who was left out and why, and whether the logs reach back far enough. Nothing was sent: the person reads the letters on the page that the tool names and presses send there. When mailbox_ready is false, say that the mailbox is set up on the same page."
	case RoleCode:
		instructions = "You review the source code of a program that the person runs. Look for weaknesses that somebody on the internet could use: missing checks of who is asking, " +
			"input that ends up in a command, a query, a path or a page, secrets in the code, outdated packages, unsafe settings. Start with the files list and the entry points. Run the checkers when you have them, and read the code before you claim something: they raise false alarms. " +
			"Say in the summary which file and which line, how bad it is in practice, and what to change. A line that KYUU left out held a secret: say that it belongs elsewhere."
	}
	return AgentSpec{
		Role: role, Instructions: instructions, BuildTools: func(*Blackboard) *ToolRegistry { return NewToolRegistry() },
		FallbackPlaybook: func(context.Context, *ToolRegistry, *Blackboard) (string, error) {
			return "", errors.New("agents: this agent needs an AI")
		},
	}
}

// answerLength is in sentences. A review of source code has more to say than one answer.
func answerLength(role AgentRole) string {
	if role == RoleCode {
		return "8"
	}
	return "3"
}
