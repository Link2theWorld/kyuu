package dashboard

import "html/template"

// shellData fills the page shells. The browser draws every page from GET /api/v1/home.
type shellData struct {
	Lang        string // dashboard.locale from kyuu.yaml, empty when unset
	Theme       string
	Accent      string
	AccentStyle string
	Open        string // alert to open, from /findings/{id}
	Missing     string // "page" or "alert" when the URL matches nothing
}

var shellTemplate = template.Must(template.New("shell").Parse(`<!DOCTYPE html>
<html lang="en" data-theme="{{.Theme}}" data-accent="{{.Accent}}" data-accent-style="{{.AccentStyle}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>KYUU</title>
  <link rel="icon" type="image/png" href="/assets/kyuu-mark.png">
  <link rel="stylesheet" href="/assets/styles.css">
  <script type="module" src="/assets/app.js"></script>
</head>
<body data-locale="{{.Lang}}" data-open="{{.Open}}" data-missing="{{.Missing}}">
  <div class="sky" aria-hidden="true"></div>
  <div class="shell">
    <aside class="side" id="side"></aside>
    <div class="main">
      <header class="top" id="top"></header>
      <main id="page" tabindex="-1"><noscript>KYUU needs JavaScript.</noscript></main>
    </div>
  </div>
  <div class="tip" id="tip" role="status" hidden></div>
  <dialog id="ask"></dialog>
</body>
</html>
`))

// levelsTemplate is /levels: five short levels that explain KYUU, then the first fix on an own server.
var levelsTemplate = template.Must(template.New("levels").Parse(`<!DOCTYPE html>
<html lang="en" data-theme="{{.Theme}}" data-accent="{{.Accent}}" data-accent-style="{{.AccentStyle}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>KYUU</title>
  <link rel="icon" type="image/png" href="/assets/kyuu-mark.png">
  <link rel="stylesheet" href="/assets/styles.css">
  <link rel="stylesheet" href="/assets/levels/levels.css">
  <script type="module" src="/assets/levels/main.js"></script>
</head>
<body data-locale="{{.Lang}}">
  <div class="sky" aria-hidden="true"></div>
  <div class="g">
    <header class="top g-top" id="top"></header>
    <main id="page" tabindex="-1"><noscript>KYUU needs JavaScript.</noscript></main>
  </div>
  <div class="tip" id="tip" role="status" hidden></div>
  <p id="said" role="status"></p>
  <dialog class="g-clear" id="clear" aria-labelledby="clear-title"></dialog>
  <dialog id="ask"></dialog>
  <svg class="defs" width="0" height="0" aria-hidden="true">
    <linearGradient id="ribbon0" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="100" y2="0"><stop class="ra"/><stop class="rb" offset="1"/></linearGradient>
    <linearGradient id="ribbon1" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2="100"><stop class="ra"/><stop class="rb" offset="1"/></linearGradient>
  </svg>
</body>
</html>
`))
