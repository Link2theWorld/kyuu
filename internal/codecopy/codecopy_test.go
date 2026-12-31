package codecopy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/toolbridge"
)

func TestNoSecretIsCopied(t *testing.T) {
	const secret = "Tr0ub4dor-horse-battery-9f3"
	src := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	write := func(name, text string) {
		t.Helper()
		file := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".env", ".env.local", "prod.env", "deploy/id_ed25519", "tls.key", "credentials.json", ".git/config", "node_modules/a/index.js", "terraform.tfstate", "wp-config.php"} {
		write(name, secret)
	}
	write("key.txt", "-----BEGIN OPENSSH PRIVATE KEY-----\n"+secret)
	write("app/settings.py", "import os\nDB_PASSWORD = \""+secret+"\"\nDEBUG = True\n")
	write("app/old.js", "// const apiToken = \""+secret+"\";\napp.listen(3000);\n")
	write("app/more.go", "req.Header.Set(\"Authorization\", \"Bearer-"+secret+"\")\n")
	write("app/client.ts", "process.env.API_KEY || '"+secret+"'\nconst k = { apiKey: '"+secret+"' }\n")
	write("config/db.yml", "url: postgres://app:"+secret+"@db.internal/app\n")
	if err := os.WriteFile(outside, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(src, "link.txt")); err != nil {
		t.Fatal(err)
	}

	c, err := Make(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	_ = filepath.WalkDir(c.Dir, func(p string, e fs.DirEntry, _ error) error {
		if e.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(c.Dir, p)
		names = append(names, rel)
		if raw, _ := os.ReadFile(p); strings.Contains(string(raw), secret) {
			t.Errorf("%s holds the secret:\n%s", rel, raw)
		}
		return nil
	})
	if got := strings.Join(names, " "); got != "app/client.ts app/more.go app/old.js app/settings.py config/db.yml" || c.Masked != 6 {
		t.Errorf("copied %q, %d lines masked", got, c.Masked)
	}
	if raw, _ := os.ReadFile(filepath.Join(c.Dir, "app/settings.py")); !strings.Contains(string(raw), "DEBUG = True") {
		t.Errorf("the code around a secret is gone: %s", raw)
	}
	for _, tool := range c.Tools() {
		for _, args := range []map[string]any{
			{"dir": "app", "file": "app/settings.py", "pattern": "DEBUG", "from": float64(2)},
			{"dir": "../../..", "file": "../" + filepath.Base(outside), "pattern": "horse"},
			{"dir": "/etc", "file": outside, "pattern": "(("},
		} {
			out, err := tool.Run(t.Context(), args)
			text, _ := out.(toolbridge.Text)
			if strings.Contains(string(text), secret) || strings.Contains(string(text), c.Dir) {
				t.Errorf("%s %v: %s", tool.Name, args, text)
			}
			if args["dir"] == "app" && (err != nil || !strings.Contains(string(text), "settings.py") && !strings.Contains(string(text), "DEBUG = True")) {
				t.Errorf("%s: %q, %v", tool.Name, text, err)
			}
			if args["dir"] == "/etc" && err == nil && text != "" && tool.Name != "search_code" {
				t.Errorf("%s left the copy: %s", tool.Name, text)
			}
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.Dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the copy is still there")
	}
}

// The forms in which sites of small companies hold their passwords.
func TestPasswordsAreMasked(t *testing.T) {
	const pw = "Horse-9f3-x"
	for _, c := range [][2]string{
		{"db.php", `$db_pass = 'PW';`}, {"db.php", `$dbpass="PW";`}, {"config.php", `define('DB_PASS', 'PW');`}, {"config.php", `'pass' => 'PW',`},
		{"db.php", `$link = mysqli_connect('localhost', 'root', 'PW');`}, {"db.php", `new PDO('mysql:host=x', 'root', 'PW')`},
		{"Web.config", `<add name="db" connectionString="Server=x;User Id=sa;Password=PW;"/>`}, {"a.cs", `var c = "Server=x;Uid=sa;Pwd=PW";`},
		{"Web.config", `<add key="SmtpPassword" value="PW"/>`}, {"pom.xml", `<password>PW</password>`},
		{"_config.yml", "smtp_pass: PW"}, {"_config.yml", "password: PW"}, {"mail.ini", "EMAIL_PASS=PW"},
		{"mail.js", `auth: { user: 'me', pass: 'PW' }`}, {"db.go", `sql.Open("mysql", "root:PW@tcp(127.0.0.1)/shop")`}, {"db.py", `pymysql.connect("localhost", "root", "PW")`},
		{"a.ts", `const password = "PW"`}, {"a.js", `const url = "https://hooks.example/services/T0/B0/` + `aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0"`},
		{"mail.py", `server.login("me@gmail.example", "PW")`}, {"mail.py", `server.login(os.environ['USER'], 'PW')`}, {"mail.go", `smtp.PlainAuth("", "me@gmail.example", "PW", host)`},
		{"Db.java", `DriverManager.getConnection("jdbc:mysql://localhost/shop", "root", "PW")`}, {"db.php", `new \PDO('mysql:host=x', 'root', 'PW')`}, {"a.php", `$sftp->login('web', 'PW');`},
		{"a.js", `createClient({ url: "redis://:PW@cache.example:6379" })`}, {"a.js", `createTransport("smtps://me%40gmail.example:PW@smtp.example")`},
		{"mail.js", `pass: process.env.MAIL_PASS || 'PW',`}, {"a.py", `password = os.getenv("APP", "PW")`}, {"a.php", `$mail->Password = "it's PW";`},
		{"a.php", `// password: PW`}, {"a.html", `<!-- 后台密码：PW -->`}, {"README.md", `- FTP password: PW`}, {"a.php", `if ($_POST['pw'] == 'PW') {`}, {"a.js", `headers: { Authorization: "Basic PW" }`}, {"deploy.sh", `FTP_PASS=PW`}, {"deploy.sh", `mysqldump -u root -pPW shop`},
		{"a.js", `fetch("https://api.netlify.example/build_hooks/PW-5f0c1e2d3c4b5a697887")`}, {"a.js", `const file = "dl/aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0-PW/a.pdf"`},
		{"a.js", `firebase.auth().signInWithEmailAndPassword(email, "PW").then(go)`}, {"a.php", `$redis->auth('PW');`}, {"db.go", `sql.Open("postgres", "host=x user=me password=PW dbname=shop")`},
		{"zh.json", `"passwordHint": "默认密码是 PW，请修改"`}, {"en.json", `"passwordHint": "Enter the password PW"`},
	} {
		line := strings.ReplaceAll(c[1], "PW", pw)
		if out, n := mask(c[0], []byte("a\n"+line+"\nb")); n != 1 || strings.Contains(string(out), pw) {
			t.Errorf("%s: %s", c[0], out)
		}
	}
	// Google shows the passwords that it makes for programs with spaces.
	for _, c := range [][2]string{
		{"mail.php", `$mail->Password = 'PW';`}, {"mail.js", `const password = "PW"`}, {"mail.py", `server.login(me, "PW")`}, {"settings.py", `app.config['MAIL_PASSWORD'] = 'PW'`},
		{"mail.php", `$transport->setPassword('PW');`}, {"config.php", `define('SMTP_PASSWORD', 'PW');`}, {"_config.yml", `smtp_pass: PW`}, {"app.config", `<password>PW</password>`}, {"a.php", `// Gmail: PW`},
		{"mail.php", `'PW',`},
		// Words can be a password too.
		{"a.py", `password = "correct horse battery staple"`}, {"a.py", `password = "this is my password"`}, {"a.js", `mnemonic: "legal winner thank year wave sausage"`}, {"a.js", `mnemonic: "请 一 是 在 不 了"`},
		{"a.js", `auth.login("google", "swordfish")`}, {"a.php", `$ftp->login($user, 'admin');`}, {"a.php", `$redis->auth('admin');`},
		{"a.js", `auth.login("google", { key: "swordfish" })`}, {"zh.json", `"passwordHint": "请用 swordfish 密码登录"`},
	} {
		if out, n := mask(c[0], []byte(strings.ReplaceAll(c[1], "PW", "abcd efgh ijkl mnop"))); n != 1 {
			t.Errorf("%s: %s", c[0], out)
		}
	}
	// On more than one line.
	for _, text := range []string{
		"$c = mysqli_connect(\n  'localhost',\n  'root',\n  'PW',\n  'shop'\n);", "$c = mysqli_connect('localhost', 'root',\n  'PW', 'shop');",
		"server.login(\n  user,\n  'PW',\n)", "$config['db_password'] =\n  'PW';", "define(\n  'DB_PASSWORD',\n  'PW'\n);", "password:\n  process.env.SMTP ||\n  'PW',",
	} {
		if out, _ := mask("a.php", []byte(strings.ReplaceAll(text, "PW", pw)+"\necho 1;")); strings.Contains(string(out), pw) || !strings.HasSuffix(string(out), "\necho 1;") {
			t.Errorf("%s", out)
		}
	}
	// What an AI has to see to work on a site.
	for _, c := range [][2]string{
		{"index.html", `<script src="https://cdn.example/app.js" integrity="sha384-aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0"></script>`},
		{"index.html", `<meta name="google-site-verification" content="aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0aB3dE6gH9jK2">`},
		{"index.html", `<img src="https://images.example/photo-aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0aB3d?w=800">`},
		{"index.html", `<input type="password" name="password" placeholder="Password">`}, {"login.tsx", `const ok = check({ pass: password, user });`},
		{"config.php", `$pass = $config['pass'];`}, {"mail.js", `auth: { user, pass: process.env.MAIL_PASS }`},
		{"style.css", `.compass: hover { color: red }`}, {"page.md", `The first pass took 20 minutes.`},
		{"index.html", `<img src="images/IMG_20231012_143522-1024x768.jpg" srcset="images/IMG_20231012_143522-2048x1536.jpg 2x">`}, {"index.html", `<img src="Screenshot-2023-10-12-at-14.35.22.png">`},
		{"index.html", `<script src="assets/index-DiwrgTda20231012-aB3dE6gH.js"></script>`}, {"index.html", `<a href="https://blog.example/react-hooks-explained-for-beginners-2023">Hooks</a>`},
		{"db.php", "$db = new PDO(\n  \"mysql:host=$host;dbname=$name\",\n  $user,\n  $pass\n);"}, {"login.tsx", `await auth.login(email, password)`}, {"a.js", "FB.login(function (r) {\n  show('ok');\n}, {scope: 'email'});"},
		{"a.js", "const url = `postgres://${user}:${pass}@${host}/shop`"}, {"a.js", `const fields = ['username', 'password', 'email']`}, {"index.html", `<label>密码：<input type="password"></label>`},
		{"zh.json", `"password": "请输入密码", "passwordHint": "密码长度为 6-20 位"`}, {"en.json", `"forgotPassword": "Forgot your password?", "showPassword": "Show"`},
		{"a.js", `passwordHint: 'At least 8 characters'`}, {"a.php", `$errors['password'] = 'Please enter a password';`},
		{"locales/en.json", "\"password\": \"Password\",\n\"username\": \"User name\",\n\"expired\": \"Your password has expired\""}, {"zh.json", `"password": "请输入 MySQL 密码"`},
		{"login.jsx", `<button onClick={() => auth.login("google", { redirectTo: "/home" })}>`},
		{"a.vue", `<button @click="$auth.login('github')" class="btn">GitHub</button>`}, {"a.php", `Auth::login($user, 'web');`}, {"a.js", `firebase.auth().signInWithPopup(p).then(() => alert("welcome"))`},
		{"index.html", `<meta name="keywords" content="desk lamp sofa beds">`}, {"index.html", `<path d="M12.04 0C5.408-.02.005 5.37.005 11.992h4.638c0-4.923 4.882-8.731"/>`},
	} {
		if out, n := mask(c[0], []byte(c[1])); n != 0 {
			t.Errorf("%s lost %q: %s", c[0], c[1], out)
		}
	}
}

func TestNotEveryFolderIsAProject(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dirs := []string{"/", home, filepath.Dir(home), filepath.Join(home, ".ssh", "old"), filepath.Join(home, "Documents"), "relative"}
	if _, err := os.Stat(strings.ToUpper(home)); err == nil { // the names on a Mac have no case
		dirs = append(dirs, strings.ToUpper(home), filepath.Join(home, "DOCUMENTS"))
	}
	for _, dir := range dirs {
		if filepath.IsAbs(dir) {
			_ = os.MkdirAll(dir, 0o755)
		}
		if _, err := Make(t.Context(), dir); !errors.Is(err, ErrNotProject) {
			t.Errorf("%s: %v", dir, err)
		}
	}
}
