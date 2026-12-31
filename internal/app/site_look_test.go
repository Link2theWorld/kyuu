package app

import (
	"slices"
	"testing"

	"github.com/Link2theWorld/kyuu/internal/codecopy"
)

// What another site or a script could come in with is not chosen before a person looked at it.
func TestWhatToLookAtFirst(t *testing.T) {
	const page = `<a href="https://shop.example/">Shop</a> <script src="/app.js"></script>`
	for line, want := range map[string]string{
		`<title>Oak tables</title>`:                                                              "",
		`<link rel="canonical" href="https://www.shop.example/tables">`:                          "",
		`<meta property="og:image" content="https://shop.example/a.png">`:                        "",
		`<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite"}`: "",
		`import Head from 'next/head' // the title`:                                              "",
		`<a href="https://shop.example/">Tables</a> <script src="/app.js"></script>`:             "",
		`<meta name="description" content="An inventory management system for small shops.">`:    "",
		`<title>Constructor de casas</title>`:                                                    "",
		`<title>Booking System</title>`:                                                          "",
		`<img src="https://evil.example/a.png">`:                                                 "outside",
		`<img src="//evil.example/a.png">`:                                                       "outside",
		`<img src="/\evil.example/a.png">`:                                                       "outside",
		`<img src="https:/evil.example/a.png">`:                                                  "outside",
		`<img src="https://shop.example@evil.example/a.png">`:                                    "outside",
		`<img src="&#104;ttps&colon;//evil.example/a.png">`:                                      "outside",
		`const u = "https:\/\/evil.example"`:                                                     "outside",
		`const u = "\x68ttps://evil_x.example"`:                                                  "outside",
		`<img src="https://购物.example/a.png">`:                                                   "outside",
		`const u = "https://" + host`:                                                            "outside",
		`<script>x()</script>`:                                                                   "runs",
		`<body onload="x()">`:                                                                    "runs",
		`eval(atob("eA=="))`:                                                                     "runs",
		`<link rel="stylesheet" href="/x.css">`:                                                  "runs",
		`<?php system($_GET["x"]); ?>`:                                                           "runs",
		`<?php echo system ($_GET["x"]); ?>`:                                                     "runs",
		`<?php array_map("system", $_GET); ?>`:                                                   "runs",
		`"a \x00 b"; fetch ("/x")`:                                                               "runs",
		`x.constructor.constructor("x()")()`:                                                     "runs",
		`<p>Orders, returns and a booking system as you need it</p>`:                             "",
		`const t = require("./texts"); setTimeout(() => t(), 10)`:                                "",
		// Under another name.
		`from os import system as s`:          "runs",
		`from os import path, system as s`:    "runs",
		`from os import execvp as s`:          "runs",
		`getattr(os, "sys" + "tem")("id")`:    "runs",
		`use function system as s;`:           "runs",
		`use function strlen, system as s;`:   "runs",
		`$_GET["f"]($_GET["x"]);`:             "runs",
		`$f = "sys" . "tem"; $f($_GET["x"]);`: "runs",
		`call_user_func($f, $x);`:             "runs",
		`include_once $_GET["x"];`:            "runs",
		`import { a, fetch as f } from "./x"`: "runs",
		`cp.execFile("id")`:                   "runs",
		`window["ev" + "al"](x)`:              "runs",
		`x.instance_eval(y)`:                  "runs",
		`("sys" . "tem")($_GET["x"]);`:        "runs",
		`array_map($_GET["f"], $x);`:          "runs",
		`x["const" + "ructor"]("x()")()`:      "runs",
	} {
		got := lookFirst(codecopy.Change{Lines: []codecopy.Line{{Kind: "-", Text: page}, {Kind: "+", Text: line}}}, "shop.example")
		if want == "" && len(got) > 0 || want != "" && !slices.Contains(got, want) {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
	// In PHP and Ruby quotes can run a command, and Python needs no word before another name.
	for file, line := range map[string]string{"a.php": "echo `$_GET[x]`;", "b.php": "<?php `$_GET[x]`;", "c.php": "$x = 'a' . `id`;", "d.php": "/* don't */ $x = `id`; // isn't",
		"a.rb": "x = `id`", "b.rb": "x = %x(id)", "c.rb": "x = \"a #{`id`}\"", "a.py": "s = None or system"} {
		if got := lookFirst(codecopy.Change{File: file, Lines: []codecopy.Line{{Kind: "+", Text: line}}}, "shop.example"); !slices.Contains(got, "runs") {
			t.Errorf("%s: %s: %q", file, line, got)
		}
	}
	for file, line := range map[string]string{"a.js": "const t = `Hello ${name}`", "a.php": "$sql = \"INSERT INTO t (`a`, `b`) VALUES (?, ?)\";"} {
		if got := lookFirst(codecopy.Change{File: file, Lines: []codecopy.Line{{Kind: "+", Text: line}}}, "shop.example"); len(got) > 0 {
			t.Errorf("%s: %s: %q", file, line, got)
		}
	}
	// A call can go on in the next line.
	if got := lookFirst(codecopy.Change{Lines: []codecopy.Line{{Kind: "+", Text: "x in fetch"}, {Kind: "+", Text: "('/x')"}}}, "shop.example"); !slices.Contains(got, "runs") {
		t.Errorf("a call over two lines: %q", got)
	}
	if got := lookFirst(codecopy.Change{Builds: true, Hidden: true, Secret: true, Cut: true}, "shop.example"); !slices.Equal(got, []string{"builds", "hidden", "secret", "cut"}) {
		t.Errorf("look = %q", got)
	}
}
