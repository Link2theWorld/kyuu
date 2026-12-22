package forensics

import (
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Signals of a script file in a web root.
const (
	signalUploadDir     = "upload_or_temp_directory"
	signalImageDir      = "image_or_media_directory"
	signalCacheDir      = "cache_directory"
	signalOwner         = "owned_by_web_server_user"
	signalLateChange    = "changed_after_neighbours"
	signalToolName      = "generated_tool_name"
	signalNameFamily    = "numbered_name_family"
	signalHiddenFile    = "hidden_file"
	signalRequestExec   = "request_input_to_command"
	signalDecodedCode   = "decoded_code_execution"
	signalExecAndInput  = "command_call_and_request_input"
	signalDatabaseLog   = "database_log_content"
	signalClassOrBinary = "code_loading_call"
)

// Score thresholds and windows. They separate one weak trait, which ordinary sites show, from traits
// that occur together; they are starting values and not measured on a labelled set.
const (
	webScriptMedium   = 2
	webScriptHigh     = 3
	webScriptCritical = 5

	// A release writes many scripts at once. Five others within an hour is the smallest group that
	// was taken as one deployment.
	deployClusterSize   = 5
	deployClusterWindow = int64(3600)
	// A script counts as late when it changed a week after three quarters of its neighbours.
	lateChangeSeconds = int64(7 * 24 * 3600)
	minNeighbours     = 5
	// Variants of one short stem written within a week.
	nameFamilySeconds = int64(7 * 24 * 3600)
	// Web-server-owned scripts are an exception, not the layout, up to 5 files or 2 percent, and at
	// most one in ten.
	maxWebOwnedFiles = 5
	silentIndexBytes = 512
)

// hostMarkers maps a content marker to the script family it applies to.
var hostMarkers = map[string]string{
	"php_request_to_exec": "php", "php_request_to_assert": "php", "php_decode_to_eval": "php",
	"php_request_callable": "php", "php_exec_call": "php", "php_eval_call": "php", "php_request_input": "php",
	"jsp_process": "jsp", "jsp_request_input": "jsp", "jsp_class_load": "jsp",
	"asp_process": "asp", "asp_request_input": "asp", "asp_eval_request": "asp", "asp_assembly_load": "asp",
	"cfm_execute": "cfm", "cfm_request_input": "cfm",
	"database_log_header": "any",
}

func scriptFamily(name string) string {
	switch ext := strings.TrimPrefix(strings.ToLower(path.Ext(name)), "."); ext {
	case "php", "php3", "php4", "php5", "php6", "php7", "php8", "phtml", "phar":
		return "php"
	case "jsp", "jspx":
		return "jsp"
	case "asp", "aspx", "ashx":
		return "asp"
	case "cfm", "war":
		return ext
	default:
		return ""
	}
}

var (
	uploadDirNames = stringSet("upload", "uploads", "uploadfile", "uploadfiles", "userfiles", "attachment",
		"attachments", "avatar", "avatars", "tmp", "temp")
	imageDirNames = stringSet("image", "images", "img", "imgs", "media", "files")
	// Template engines write compiled scripts here.
	cacheDirNames = stringSet("cache", "caches", "templates_c", "views", "compiled", "twig", "smarty")
	// Below these directories "images", "files" or "tmp" belong to shipped code.
	codeDirNames = stringSet("plugins", "mu-plugins", "modules", "vendor", "themes", "includes", "wp-includes",
		"wp-admin", "src", "app", "lib", "libs", "library", "libraries", "components", "packages", "core",
		"extensions", "tests", "web-inf")
	// Also common names for a whole site below a shared default root such as /var/www.
	projectDirNames = stringSet("app", "src", "core")
	// Written by the application itself during setup.
	generatedScriptNames = stringSet("wp-config.php", "configuration.php", "settings.php", "localsettings.php",
		"config.php", "config.inc.php", "object-cache.php", "advanced-cache.php", "db.php",
		"wp-cache-config.php", "wordfence-waf.php")
	defaultWebUsers = stringSet("www-data", "apache", "nginx", "www", "http", "httpd", "tomcat", "tomcat8",
		"tomcat9", "tomcat10", "wwwrun", "caddy")

	monthDayNameRe = regexp.MustCompile(`^[a-z]{1,4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[a-z]?$`)
	counterNameRe  = regexp.MustCompile(`^([a-z]{1,3})[0-9]{1,4}[a-z]?$`)
	toolNameRe     = regexp.MustCompile(`^(?:artx[0-9_-][a-z0-9_-]*|artex-probe-[a-z0-9_-]+|pwn(?:ed)?[0-9_-]*)$`)
)

func stringSet(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// webServerUsers returns the accounts that web server and PHP worker processes run as, plus the
// distribution defaults.
func webServerUsers(processes []ProcessRecord) map[string]bool {
	out := make(map[string]bool, len(defaultWebUsers))
	for u := range defaultWebUsers {
		out[u] = true
	}
	for _, p := range processes {
		if p.UID == 0 || p.User == "" || p.User == "root" {
			continue
		}
		switch canonicalProcessName(p) {
		case "nginx", "apache2", "php-fpm", "caddy", "tomcat":
			out[p.User] = true
		case "java":
			if strings.Contains(p.Args, "catalina") {
				out[p.User] = true
			}
		}
	}
	return out
}

// scriptLocation classifies the directories below a web root: the last matching name decides.
func scriptLocation(rel []string, sharedRoot bool) (string, int) {
	for i := len(rel) - 1; i >= 0; i-- {
		signal, weight := "", 0
		switch {
		case cacheDirNames[rel[i]]:
			return signalCacheDir, 0
		case uploadDirNames[rel[i]]:
			signal, weight = signalUploadDir, 2
		case rel[i] == "files" && i >= 2 && rel[i-2] == "sites", rel[i] == "app" && i >= 1 && rel[i-1] == "storage":
			signal, weight = signalUploadDir, 2
		case imageDirNames[rel[i]]:
			signal, weight = signalImageDir, 1
		default:
			continue
		}
		for j := 0; j < i; j++ {
			if !codeDirNames[rel[j]] || (rel[j] == "app" && j > 0 && rel[j-1] == "storage") {
				continue
			}
			if j == 0 && sharedRoot && projectDirNames[rel[j]] {
				continue
			}
			return "", 0
		}
		return signal, weight
	}
	return "", 0
}

type rootIndex struct {
	mtimes, ctimes []int64 // of scripts outside upload, image and cache directories
	allM, allC     []int64
	deploys        []int64
	webOwned       int
	total          int
	families       map[string][]int64
	archives       map[string]bool // web applications that Tomcat unpacked from a WAR next to them
	dirM, dirC     map[string][]int64
}

func countWithin(sorted []int64, t, window int64) int {
	lo := sort.Search(len(sorted), func(i int) bool { return sorted[i] >= t-window })
	hi := sort.Search(len(sorted), func(i int) bool { return sorted[i] > t+window })
	return hi - lo
}

// deployed reports whether other scripts, or deployment files, changed at about the same time.
func (r *rootIndex) deployed(sorted []int64, t int64, counted bool) bool {
	if t <= 0 {
		return false
	}
	for _, d := range r.deploys {
		if d >= t-deployClusterWindow && d <= t+deployClusterWindow {
			return true
		}
	}
	n := countWithin(sorted, t, deployClusterWindow)
	if counted {
		n--
	}
	return n >= deployClusterSize
}

func lateAgainst(neighbours []int64, t int64) bool {
	if len(neighbours) <= minNeighbours || t <= 0 {
		return false
	}
	return t > neighbours[(len(neighbours)*3)/4]+lateChangeSeconds
}

func scoreWebScripts(files []webFile, roots []WebRoot, webUsers map[string]bool) []WebScript {
	// The longest root path that contains the file is its root.
	byLength := append([]WebRoot(nil), roots...)
	sort.SliceStable(byLength, func(i, j int) bool { return len(byLength[i].Path) > len(byLength[j].Path) })
	index := make(map[string]*rootIndex)
	for i := range files {
		f := &files[i]
		shared := false
		for _, r := range byLength {
			if strings.HasPrefix(f.Path, r.Path+"/") {
				f.Root, shared = r.Path, r.Source == "default"
				if index[r.Path] == nil {
					index[r.Path] = &rootIndex{
						deploys: r.deploys, families: make(map[string][]int64), archives: make(map[string]bool),
						dirM: make(map[string][]int64), dirC: make(map[string][]int64),
					}
				}
				break
			}
		}
		if f.Root == "" {
			continue
		}
		dir := strings.ToLower(path.Dir(strings.TrimPrefix(f.Path, f.Root)))
		if dir != "/" {
			f.rel = strings.Split(strings.Trim(dir, "/"), "/")
		}
		f.location, f.weight = scriptLocation(f.rel, shared)
		idx := index[f.Root]
		idx.total++
		if webUsers[f.Owner] {
			idx.webOwned++
		}
		d := path.Dir(f.Path)
		idx.allM, idx.allC = append(idx.allM, f.mtime), append(idx.allC, f.ctime)
		idx.dirM[d], idx.dirC[d] = append(idx.dirM[d], f.mtime), append(idx.dirC[d], f.ctime)
		if f.location == "" {
			idx.mtimes, idx.ctimes = append(idx.mtimes, f.mtime), append(idx.ctimes, f.ctime)
		}
		if scriptFamily(f.base) == "war" && len(f.rel) == 0 {
			idx.archives[scriptStem(f.base)] = true
		}
		if m := counterNameRe.FindStringSubmatch(scriptStem(f.base)); m != nil {
			idx.families[m[1]] = append(idx.families[m[1]], f.mtime)
		}
	}
	for _, idx := range index {
		for _, s := range [][]int64{idx.mtimes, idx.ctimes, idx.allM, idx.allC} {
			sortInt64s(s)
		}
		for _, m := range []map[string][]int64{idx.dirM, idx.dirC} {
			for _, s := range m {
				sortInt64s(s)
			}
		}
	}

	var out []WebScript
	for i := range files {
		f := &files[i]
		if f.Root == "" || f.Size == 0 {
			continue
		}
		scoreWebScript(f, index[f.Root], webUsers)
		if f.Score >= webScriptMedium {
			out = append(out, f.WebScript)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Path < out[j].Path
	})
	if len(out) > maxHostWebScripts {
		out = out[:maxHostWebScripts]
	}
	return out
}

func sortInt64s(s []int64) { sort.Slice(s, func(i, j int) bool { return s[i] < s[j] }) }

func scriptStem(base string) string { return strings.TrimSuffix(base, path.Ext(base)) }

func scoreWebScript(f *webFile, idx *rootIndex, webUsers map[string]bool) {
	add := func(signal string, weight int) {
		f.Signals = append(f.Signals, signal)
		f.Score += weight
	}
	counted := f.location == ""
	deployedM := idx.deployed(idx.mtimes, f.mtime, counted)
	deployedC := idx.deployed(idx.ctimes, f.ctime, counted)

	marks := make(map[string]bool, len(f.Markers))
	for _, m := range f.Markers {
		marks[m] = true
	}
	content := scoreScriptContent(marks, add)
	f.CommandContent = content == webScriptHigh

	name := scoreScriptName(f, idx, deployedM, add)
	if strings.HasPrefix(f.base, ".") {
		add(signalHiddenFile, 1)
	}

	// An application may ship scripts in these directories; then they arrive with the release.
	silentIndex := scriptStem(f.base) == "index" && f.Size <= silentIndexBytes && content == 0
	switch {
	case f.location == "" || silentIndex || (deployedM && deployedC):
	case f.location == signalCacheDir:
		if f.CommandContent || name > 0 {
			add(signalCacheDir, 1)
		}
	default:
		add(f.location, f.weight)
	}

	// Tomcat writes uploaded WAR files and unpacks them as its own user.
	unpacked := scriptFamily(f.base) == "war" || (len(f.rel) > 0 && idx.archives[f.rel[0]])
	if webUsers[f.Owner] && !unpacked && !generatedScriptNames[f.base] && !silentIndex && f.location != signalCacheDir &&
		idx.webOwned <= max(maxWebOwnedFiles, idx.total/50) && idx.webOwned*10 <= idx.total {
		add(signalOwner, 2)
	}

	d := path.Dir(f.Path)
	nm, nc := idx.dirM[d], idx.dirC[d]
	if len(nm) <= minNeighbours {
		nm, nc = idx.allM, idx.allC
	}
	if (lateAgainst(nm, f.mtime) && !deployedM) || (lateAgainst(nc, f.ctime) && !deployedC) {
		add(signalLateChange, 1)
	}

	// Place, owner and age describe where a file came from. Without content or a name they do not
	// show what it does.
	if content == 0 && name == 0 && f.Score > webScriptMedium {
		f.Score = webScriptMedium
	}
}

func scoreScriptContent(marks map[string]bool, add func(string, int)) int {
	hit := func(signal string, weight int) int {
		add(signal, weight)
		return weight
	}
	phpInput, jspInput, aspInput := marks["php_request_input"], marks["jsp_request_input"], marks["asp_request_input"]
	switch {
	case marks["database_log_header"]:
		return hit(signalDatabaseLog, webScriptHigh)
	case marks["php_request_to_exec"], marks["php_request_to_assert"], marks["php_request_callable"],
		marks["php_decode_to_eval"] && phpInput,
		marks["jsp_process"] && jspInput, marks["jsp_class_load"] && jspInput,
		marks["asp_eval_request"], marks["asp_process"] && aspInput, marks["asp_assembly_load"] && aspInput,
		marks["cfm_execute"] && marks["cfm_request_input"]:
		return hit(signalRequestExec, webScriptHigh)
	case marks["php_decode_to_eval"]:
		return hit(signalDecodedCode, 2)
	case marks["jsp_class_load"]:
		return hit(signalClassOrBinary, 2)
	case (marks["php_exec_call"] || marks["php_eval_call"]) && phpInput:
		return hit(signalExecAndInput, 1)
	case marks["jsp_process"], marks["asp_process"], marks["asp_assembly_load"], marks["cfm_execute"]:
		return hit(signalClassOrBinary, 1)
	}
	return 0
}

// scoreScriptName scores names that attack tools generate: a short stem with a month and day or a
// counter. One such name alone stays below the reporting threshold unless the date in it is the day
// the file was written.
func scoreScriptName(f *webFile, idx *rootIndex, deployed bool, add func(string, int)) int {
	stem := scriptStem(f.base)
	if toolNameRe.MatchString(stem) {
		add(signalToolName, 2)
		return 2
	}
	if deployed {
		return 0
	}
	score := 0
	if m := monthDayNameRe.FindStringSubmatch(stem); m != nil {
		score = 1
		if writtenOnMonthDay(f.ModifiedAt, m[1], m[2]) || writtenOnMonthDay(f.ChangedAt, m[1], m[2]) {
			score = 2
		}
		add(signalToolName, score)
	}
	if m := counterNameRe.FindStringSubmatch(stem); m != nil && score < 2 {
		near := 0
		for _, t := range idx.families[m[1]] {
			if t >= f.mtime-nameFamilySeconds && t <= f.mtime+nameFamilySeconds {
				near++
			}
		}
		if near >= 2 {
			add(signalNameFamily, 1)
			score++
		}
	}
	return score
}

// writtenOnMonthDay allows one day either way for the time zone of the writer.
func writtenOnMonthDay(t time.Time, month, day string) bool {
	if t.IsZero() {
		return false
	}
	mm, _ := strconv.Atoi(month)
	dd, _ := strconv.Atoi(day)
	for _, d := range []int{-1, 0, 1} {
		c := t.AddDate(0, 0, d)
		if int(c.Month()) == mm && c.Day() == dd {
			return true
		}
	}
	return false
}
