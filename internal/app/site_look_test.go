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
	} {
		got := lookFirst(codecopy.Change{Lines: []codecopy.Line{{Kind: "-", Text: page}, {Kind: "+", Text: line}}}, "shop.example")
		if want == "" && len(got) > 0 || want != "" && !slices.Contains(got, want) {
			t.Errorf("%s: %q, want %q", line, got, want)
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
