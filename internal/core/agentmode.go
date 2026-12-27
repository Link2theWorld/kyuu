package core

// AgentAct is something that the agents want to do. The working mode decides whether they may.
type AgentAct string

// What the agents can do.
const (
	// ActLook reads one thing on a server, or runs a tool that reads files.
	ActLook AgentAct = "look"
	// ActCheck collects or prepares something and changes nothing outside KYUU.
	ActCheck AgentAct = "check"
	// ActChange changes a server or a rule in front of it.
	ActChange AgentAct = "change"
	// ActInstall downloads something to the computer that runs KYUU. It costs time and room there, so a person agrees to
	// it in every mode.
	ActInstall AgentAct = "install"
)

// AgentVerdict is the answer of the working mode.
type AgentVerdict string

// Answers of JudgeAgentAct.
const (
	VerdictAllow  AgentVerdict = "allow"
	VerdictAsk    AgentVerdict = "ask"
	VerdictRefuse AgentVerdict = "refuse"
)

// JudgeAgentAct says what the working mode, which is the mode of enforcement, makes of an act. What nobody knows is
// refused.
func JudgeAgentAct(mode string, act AgentAct) AgentVerdict {
	norm, err := NormalizeEnforcementMode(mode)
	if err != nil {
		return VerdictRefuse
	}
	switch {
	case act == ActLook || act == ActCheck:
		return VerdictAllow
	case act == ActInstall:
		return VerdictAsk
	case act != ActChange:
		return VerdictRefuse
	case norm == EnforcementModeAuto:
		return VerdictAllow
	case norm == EnforcementModeApproveOnly:
		return VerdictAsk
	default:
		return VerdictRefuse
	}
}
