package target

import (
	"strings"
	"testing"
)

func TestClassifyErrorPage(t *testing.T) {
	tests := []struct {
		name            string
		status          int
		body            string
		kind, framework string
	}{
		{"django 404", 404, `<title>Page not found at /x</title><p>Using the URLconf defined in <code>shop.urls</code>, Django tried these URL patterns</p><p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.</p>`, errorDebugPage, "django"},
		{"django 500", 500, `<h1>ValueError at /</h1><table><tr><th>Django Version:</th><td>5.2</td></tr><tr><th>Exception Type:</th><td>ValueError</td></tr></table>`, errorDebugPage, "django"},
		{"laravel ignition", 500, `<html><title>Undefined variable</title><script>window.data = {"framework_version":"12.0","solutions":[]}</script><!-- Illuminate\View\ViewException --> <div id="app">Ignition Laravel</div>`, errorDebugPage, "laravel"},
		{"symfony", 500, `<title>Boom (500 Internal Server Error)</title><h1>Symfony Exception</h1><div class="exception-summary"></div>`, errorDebugPage, "symfony"},
		{"rails routing", 404, `<title>Action Controller: Exception caught</title><h1>Routing Error</h1><p><code>Rails.root: /srv/shop</code></p>`, errorDebugPage, "rails"},
		{"werkzeug", 500, `<title>ValueError // Werkzeug Debugger</title><script src="?__debugger__=yes&amp;cmd=resource&amp;f=debugger.js"></script><script>var CONSOLE_MODE = false, EVALEX = true, SECRET = "x";</script>`, errorDebugPage, "werkzeug"},
		{"asp.net yellow page", 500, `<h1>Server Error in '/' Application.</h1><b>Source Error:</b><code>Line 12</code><b>Stack Trace:</b><hr><b>Version Information:</b> Microsoft .NET Framework Version:4.0.30319`, errorDebugPage, "aspnet"},
		{"asp.net version", 404, `<h1>Server Error in '/' Application.</h1><h2>The resource cannot be found.</h2><b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8`, errorVersionBanner, "aspnet"},
		{"asp.net core", 500, `<h1>An unhandled exception occurred while processing the request.</h1><li>Stack</li><li>Query</li><li>Cookies</li><li>Headers</li>`, errorDebugPage, "aspnet_core"},
		{"spring trace", 500, `<h1>Whitelabel Error Page</h1><div>java.lang.IllegalStateException: x
	at com.shop.web.CartController.view(CartController.java:42)
	at org.springframework.web.method.support.InvocableHandlerMethod.doInvoke(InvocableHandlerMethod.java:205)</div>`, errorStackTrace, "spring"},
		{"express", 400, `<pre>URIError: Failed to decode param &#39;%&#39;<br> &nbsp; &nbsp;at decode_param (/srv/shop/node_modules/express/lib/router/layer.js:172:12)<br> &nbsp; &nbsp;at Layer.match (/srv/shop/node_modules/express/lib/router/layer.js:123:27)</pre>`, errorStackTrace, "express"},
		{"node json", 500, `{"error":"boom","stack":"Error: boom\n    at handler (/home/deploy/app/index.js:10:5)\n    at run (/home/deploy/app/run.js:3:1)"}`, errorStackTrace, "node"},
		{"python", 500, "Traceback (most recent call last):\n  File \"/srv/app/main.py\", line 10, in view\nValueError", errorStackTrace, "python"},
		{"php", 500, "<b>Fatal error</b>: Uncaught Error in /var/www/html/index.php:12\nStack trace:\n#0 /var/www/html/index.php(12): run()\n#1 {main}", errorStackTrace, "php"},
		{"go", 500, "panic: boom\n\ngoroutine 7 [running]:\nmain.handler()\n\t/srv/app/main.go:21 +0x1d", errorStackTrace, "go"},
		{"path only", 500, `<p>Unable to open template /var/www/shop/views/home.php</p>`, errorPathDisclosure, "unknown"},

		{"plain 404", 404, "404 page not found", "", ""},
		{"nginx 404", 404, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>", "", ""},
		{"express without trace", 404, "<pre>Cannot GET /x</pre>", "", ""},
		{"whitelabel without trace", 404, `<h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error</p><div>There was an unexpected error (type=Not Found, status=404).</div>`, "", ""},
		{"link that looks like a path", 404, `<a href="/home/alice/index.php">Back</a><script src="/srv/www/app.js"></script>`, "", ""},
		{"documentation page", 200, `<p>You're seeing this error because you have DEBUG = True in your Django settings</p>`, "", ""},
		{"docs 404 naming a framework", 404, `<h1>Not found</h1><p>Try the Laravel, Django, or Werkzeug debugger guides.</p><p>Search for "stack trace".</p>`, "", ""},
		{"api error", 404, `{"error":"not_found","message":"look at the docs at https://docs.example.com/guide.js:10"}`, "", ""},
		{"empty", 500, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sig, found := classifyErrorPage(tt.status, []byte(tt.body))
			if found != (tt.kind != "") || sig.kind != tt.kind || (found && sig.framework != tt.framework) {
				t.Fatalf("found = %v signal = %+v, want %q %q", found, sig, tt.kind, tt.framework)
			}
			for _, p := range sig.paths {
				if strings.Contains(p, "deploy") {
					t.Fatalf("path %q holds a user name", p)
				}
			}
			if tt.name == "werkzeug" && !sig.interactive {
				t.Fatal("interactive console not reported")
			}
		})
	}
}

func TestClassifyErrorPageIsLinear(t *testing.T) {
	for _, unit := range []string{"at /a", "<", "File \"", "#0 /a", "/var/www/", "at a.b(", "/home/x/", "<script>"} {
		classifyErrorPage(500, []byte(strings.Repeat(unit, maxErrorPageBytes/len(unit))))
	}
}
