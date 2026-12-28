package app

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/agents"
	"github.com/Link2theWorld/kyuu/internal/dashboard"
	"github.com/Link2theWorld/kyuu/internal/llm"
)

// chatWork is what one request takes: where to look, and which specialists look at what.
type chatWork struct {
	server string // empty for every server
	scan   bool   // read the servers again first
	which  bool   // forensics was asked for, and it is not clear on which server
	tasks  []agents.SpecialistTask
}

func wholeCheck() chatWork {
	return chatWork{scan: true, tasks: tasksFor(agents.RoleSurface, agents.RoleIdentity, agents.RoleResponse)}
}

func tasksFor(roles ...agents.AgentRole) []agents.SpecialistTask {
	out := make([]agents.SpecialistTask, len(roles))
	for i, role := range roles {
		out[i].Agent = role
	}
	return out
}

func (w chatWork) has(role agents.AgentRole) bool {
	return slices.ContainsFunc(w.tasks, func(t agents.SpecialistTask) bool { return t.Agent == role })
}

// only says whether nobody else than roles has a task.
func (w chatWork) only(roles ...agents.AgentRole) bool {
	return len(w.tasks) > 0 && !w.which && !slices.ContainsFunc(w.tasks, func(t agents.SpecialistTask) bool { return !slices.Contains(roles, t.Agent) })
}

func (w chatWork) without(role agents.AgentRole) chatWork {
	w.tasks = slices.DeleteFunc(slices.Clone(w.tasks), func(t agents.SpecialistTask) bool { return t.Agent == role })
	return w
}

// add takes over the goals of tasks. Response is left out: whoever calls it runs the response itself.
func (w *chatWork) add(tasks []agents.SpecialistTask) {
	for _, t := range tasks {
		i := slices.IndexFunc(w.tasks, func(mine agents.SpecialistTask) bool { return mine.Agent == t.Agent })
		switch {
		case i >= 0:
			w.tasks[i].Objective = t.Objective
		case t.Agent != agents.RoleResponse:
			w.tasks = append(w.tasks, t)
		}
	}
}

// covers says whether one of the specialists looks at what a rule is about.
func (w chatWork) covers(rule string) bool {
	module, _, _ := strings.Cut(rule, ".")
	switch module {
	case "forensics":
		return w.has(agents.RoleForensics)
	case "identity", "secrets", "ad", "idp", "org", "zt01", "zt03", "zt05":
		return w.has(agents.RoleIdentity)
	case "zt06": // too many rights, of an account or of a container
		return w.has(agents.RoleIdentity) || w.has(agents.RoleSurface)
	default:
		return w.has(agents.RoleSurface) || (rule == "zt02.ssh_password_login" && w.has(agents.RoleIdentity))
	}
}

// plannedWork takes the tasks the AI named. Specialists in done do not go again.
func plannedWork(d llm.ChatDecision, home dashboard.HomeResponse, done []agents.SpecialistTask) chatWork {
	work := chatWork{scan: d.Scan}
	ids := serverIDs(home)
	for _, s := range home.Servers {
		if d.Server != "" && (s.ID == d.Server || s.Name == d.Server) {
			work.server = s.ID
		}
	}
	for _, t := range d.Tasks {
		role := agents.AgentRole(t.Agent)
		if !role.IsSpecialist() || work.has(role) || (chatWork{tasks: done}).has(role) {
			continue
		}
		work.tasks = append(work.tasks, agents.SpecialistTask{Agent: role, Objective: t.Goal, Level: t.Level})
	}
	if len(ids) == 1 && work.has(agents.RoleForensics) {
		work.server = ids[0]
	}
	return work // the AI looks at several servers itself
}

// placed gives forensics its one server, or takes it out and asks for one.
func (w chatWork) placed(ids []string) chatWork {
	if w.server != "" || !w.has(agents.RoleForensics) {
		return w
	}
	if len(ids) == 1 {
		w.server = ids[0]
		return w
	}
	w.which = true
	return w.without(agents.RoleForensics)
}

var (
	rescanWords = regexp.MustCompile(`(?i)扫描|体检|巡检|重新|再查|再看|\bscan|\baudit|\bagain|스캔|다시|スキャン|もう一度|再点検`)
	roleWords   = []struct {
		role  agents.AgentRole
		words *regexp.Regexp
	}{
		{agents.RoleSurface, regexp.MustCompile(`(?i)端口|对外|公网|暴露|防火墙|漏洞|网站|证书|域名|补丁|\bports?\b|expos|firewall|\bcve|vulnerab|website|certificate|domain|patch|포트|노출|방화벽|취약|웹사이트|인증서|도메인|패치|ポート|公開|ファイアウォール|脆弱|サイト|証明書|ドメイン|パッチ`)},
		{agents.RoleIdentity, regexp.MustCompile(`(?i)账号|账户|帐号|用户|密码|口令|密钥|钥匙|登录|权限|管理员|account|\busers?\b|password|credential|secret|\bkeys?\b|log ?in|\bssh\b|sudo|\badmin|privilege|계정|사용자|비밀번호|암호|로그인|권한|アカウント|ユーザー|パスワード|鍵|ログイン|権限`)},
		{agents.RoleDeception, regexp.MustCompile(`(?i)诱饵|蜜罐|陷阱|假密码|decoy|canar|honeypot|\btraps?\b|미끼|허니팟|함정|おとり|ハニーポット|罠`)},
		{agents.RoleForensics, regexp.MustCompile(`(?i)证据|取证|痕迹|日志|挖矿|后门|木马|病毒|进程|evidence|forensic|\btraces?\b|\blogs?\b|\bmin(?:er|ing)\b|backdoor|malware|virus|trojan|process|증거|흔적|채굴|백도어|악성|바이러스|프로세스|証拠|痕跡|マイニング|バックドア|マルウェア|ウイルス|プロセス`)},
	}
)

// guessRoles reads without AI which specialists a message is for.
func guessRoles(text string) []agents.AgentRole {
	var out []agents.AgentRole
	for _, x := range roleWords {
		if x.words.MatchString(text) {
			out = append(out, x.role)
		}
	}
	return out
}

// guessWork splits a request without AI.
func guessWork(text string, home dashboard.HomeResponse) chatWork {
	work := wholeCheck()
	if roles := guessRoles(text); len(roles) > 0 {
		work = chatWork{scan: rescanWords.MatchString(text), tasks: tasksFor(roles...)}
	}
	ids := serverIDs(home)
	low := strings.ToLower(text)
	longest := 0
	for _, s := range home.Servers {
		for _, name := range []string{s.ID, s.Name} {
			// The longest name wins: "web-10" also contains "web-1".
			if len(name) > longest && strings.Contains(low, strings.ToLower(name)) {
				work.server, longest = s.ID, len(name)
			}
		}
	}
	return work.placed(ids)
}

func serverIDs(home dashboard.HomeResponse) []string {
	out := make([]string, 0, len(home.Servers))
	for _, s := range home.Servers {
		out = append(out, s.ID)
	}
	return out
}

// onServer keeps what the console knows about one server. An empty id keeps everything.
func onServer(home dashboard.HomeResponse, id string) dashboard.HomeResponse {
	if id == "" {
		return home
	}
	out := home
	out.Servers, out.Alerts, out.Intrusions, out.Decoys, out.Missed, out.Checked = nil, nil, nil, nil, nil, 0
	for _, s := range home.Servers {
		if s.ID == id {
			out.Servers = append(out.Servers, s)
			if s.Why == "" {
				out.Checked = 1
			}
		}
	}
	for _, a := range home.Alerts {
		if a.Host == id {
			out.Alerts = append(out.Alerts, a)
		}
	}
	for _, x := range home.Intrusions {
		if x.Host == id {
			out.Intrusions = append(out.Intrusions, x)
		}
	}
	for _, x := range home.Decoys {
		if x.Host == id {
			out.Decoys = append(out.Decoys, x)
		}
	}
	return out
}

func cutRunes(s string, limit int) string {
	if text := []rune(s); len(text) > limit {
		return string(text[:limit-1]) + "…"
	}
	return s
}
