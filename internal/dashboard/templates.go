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
	SignIn      string // "token", or "none" when no token is set, or "shell" when an account that can log in would do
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
      <div class="line" id="line" hidden></div>
      <main id="page" tabindex="-1"><noscript>KYUU needs JavaScript.</noscript></main>
    </div>
  </div>
  <div class="tip" id="tip" role="status" hidden></div>
  <div class="trouble" id="trouble" role="alert" hidden></div>
  <dialog id="ask" aria-labelledby="ask-title"></dialog>
</body>
</html>
`))

// signInTemplate stands in for every page until the visitor has a session.
var signInTemplate = template.Must(template.New("signin").Parse(`<!DOCTYPE html>
<html lang="en" data-theme="{{.Theme}}" data-accent="{{.Accent}}" data-accent-style="{{.AccentStyle}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>KYUU</title>
  <link rel="icon" type="image/png" href="/assets/kyuu-mark.png">
  <link rel="stylesheet" href="/assets/styles.css">
  <script type="module" src="/assets/signin.js"></script>
</head>
<body class="signin" data-locale="{{.Lang}}" data-sign-in="{{.SignIn}}">
  <div class="sky" aria-hidden="true"></div>
  <header class="top" id="top"></header>
  <main id="page"><noscript>KYUU needs JavaScript.</noscript></main>
</body>
</html>
`))

// levelsTemplate is /levels: five nights of picture questions that explain KYUU, then the first fix on an own server.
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
  <dialog id="ask"></dialog>
</body>
</html>
`))
