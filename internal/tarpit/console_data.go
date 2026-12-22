package tarpit

import (
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Console records are synthetic. An owner recognizes them by reserved example.com and .test mail domains,
// 555-01xx telephone numbers, and numbered display names. Every identifier, mail address, key, and export
// name holds a tracking value that `kyuu tarpit trace` resolves to the session that received it.

type recordKind uint16

const (
	recordUser recordKind = iota + 1
	recordUserEmail
	recordOrder
	recordOrderEmail
	recordKeyID
	recordKeyValue
	recordExport
)

var recordKindNames = map[recordKind]string{
	recordUser: "user record", recordUserEmail: "user email", recordOrder: "order record", recordOrderEmail: "order contact email",
	recordKeyID: "key record", recordKeyValue: "key value", recordExport: "export file name",
}

const (
	recordIndexBits = 13
	recordPayload   = 6
	recordMACLen    = 9 // 72 bits: a random string passes with probability 2^-72
	recordTextLen   = 24
)

// recordCodec builds the tracking value codec. The text form uses only lowercase letters and digits so it
// survives copying, case folding, URL encoding, and CSV.
func recordCodec(c *TemplateCatalog) tokenCodec {
	enc := tokenEncoding{encode: wordlessBase32.EncodeToString, decode: wordlessBase32.DecodeString}
	return newTokenCodec(c.key, "console-record", "", enc, recordMACLen, recordPayload)
}

func recordToken(codec tokenCodec, session uint32, kind recordKind, index int) string {
	payload := make([]byte, recordPayload)
	binary.BigEndian.PutUint32(payload, session)
	binary.BigEndian.PutUint16(payload[4:], uint16(kind)<<recordIndexBits|uint16(index))
	return codec.mint(payload)
}

func parseRecordToken(codec tokenCodec, text string) (session uint32, kind recordKind, index int, ok bool) {
	payload, ok := codec.parse(text)
	if !ok {
		return 0, 0, 0, false
	}
	packed := binary.BigEndian.Uint16(payload[4:])
	return binary.BigEndian.Uint32(payload), recordKind(packed >> recordIndexBits), int(packed & (1<<recordIndexBits - 1)), true
}

func (f *fakeConsole) token(s consoleSession, kind recordKind, index int) string {
	return recordToken(f.records, s.id, kind, index)
}

func (f *fakeConsole) userTotal() int  { return 60 + int(f.catalog.num("console-user-total")%120) }
func (f *fakeConsole) orderTotal() int { return 300 + int(f.catalog.num("console-order-total")%500) }
func (f *fakeConsole) keyTotal() int   { return 4 + int(f.catalog.num("console-key-total")%6) }
func (f *fakeConsole) rowsPerPage() int {
	return 20 + int(f.catalog.num("console-page-size")%11)
}

func (f *fakeConsole) email(s consoleSession, kind recordKind, index int) string {
	c := f.catalog
	domain := c.pick("console-mail-domain", "example.com", "mail.example.com", "users.example.com", "relay.example.com",
		c.pick("console-mail-word", "office", "desk", "branch", "depot", "field")+".test")
	return f.token(s, kind, index) + "@" + domain
}

func (f *fakeConsole) idPrefix(noun string) string {
	switch f.catalog.num("console-id-prefix") % 3 {
	case 0:
		return ""
	case 1:
		return noun[:1] + "_"
	}
	return noun[:1] + "-"
}

// at returns the time of a record, counted back from the sign-in so the data looks current.
func (f *fakeConsole) at(s consoleSession, series string, index int) time.Time {
	step := 2 + f.catalog.num("console-step", series)%20
	minutes := uint64(index)*step*60 + f.catalog.num("console-at", series, strconv.Itoa(index))%(step*60) + 7
	return s.created.Add(-time.Duration(minutes) * time.Minute)
}

// arrange orders the columns after the identifier per deployment.
func (f *fakeConsole) arrange(label string, row obj) obj {
	for i := len(row) - 1; i > 1; i-- {
		j := 1 + int(f.catalog.num("console-columns", label, strconv.Itoa(i))%uint64(i))
		row[i], row[j] = row[j], row[i]
	}
	return row
}

func (f *fakeConsole) userRow(s consoleSession, i int) obj {
	c, n := f.catalog, strconv.Itoa(i)
	k := c.site.key
	return f.arrange("user", obj{
		{"id", f.idPrefix(f.users) + f.token(s, recordUser, i)},
		{k("display_name"), fmt.Sprintf("%s %d", c.pick("console-display", "Operator", "Agent", "Clerk", "Associate", "Coordinator", "Planner"), 101+i)},
		{"email", f.email(s, recordUserEmail, i)},
		{"phone", fmt.Sprintf("+1 %d 555 01%02d", 200+10*(1+c.num("console-area", n)%60)+2, c.num("console-line", n)%100)},
		{"role", fieldValues["role"][c.num("console-role", n)%5]},
		{k("last_login"), f.at(s, "user", i).Format(time.RFC3339)},
	})
}

func (f *fakeConsole) orderRow(s consoleSession, i int) obj {
	c, n := f.catalog, strconv.Itoa(i)
	k := c.site.key
	statuses := []string{"paid", "pending", "shipped", "refunded", "processing", "completed"}
	cents := 1200 + c.num("console-amount", n)%240_000
	return f.arrange("order", obj{
		{"id", f.idPrefix(f.orders) + f.token(s, recordOrder, i)},
		{k("contact_email"), f.email(s, recordOrderEmail, i)},
		{c.pick("console-amount-key", "amount", "total", "value"), fmt.Sprintf("%d.%02d", cents/100, cents%100)},
		{"currency", c.pick("console-currency", "USD", "EUR", "GBP", "CAD")},
		{"status", statuses[c.num("console-status", n)%uint64(len(statuses))]},
		{k("created_at"), f.at(s, "order", i).Format(time.RFC3339)},
	})
}

// keyRow shows a key whose dotted form with a plain word prefix matches no provider's key format.
func (f *fakeConsole) keyRow(s consoleSession, i int) obj {
	c, n := f.catalog, strconv.Itoa(i)
	k := c.site.key
	labels := []string{"reporting", "sync", "mobile", "nightly import", "partner feed", "webhook relay", "analytics", "staging", "backoffice"}
	filler := wordlessBase32.EncodeToString(c.derive("console-key-tail", n))[:8+c.num("console-key-len")%8]
	return f.arrange("key", obj{
		{"id", f.token(s, recordKeyID, i)},
		{"label", labels[(uint64(i)+c.num("console-label"))%uint64(len(labels))]},
		{"key", c.pick("console-key-prefix", "portal", "partner", "staff", "branch", "depot", "client", "office") + "." + f.token(s, recordKeyValue, i) + "." + filler},
		{"scope", []string{"read", "read write", "export", "read export"}[c.num("console-scope", n)%4]},
		{k("created_at"), f.at(s, "key", i*40).Format(time.RFC3339)},
	})
}

type consoleTable struct {
	noun  string
	total int
	row   func(consoleSession, int) obj
	kind  recordKind
}

func (f *fakeConsole) tables() []consoleTable {
	return []consoleTable{
		{noun: f.users, total: f.userTotal(), row: f.userRow, kind: recordUser},
		{noun: f.orders, total: f.orderTotal(), row: f.orderRow, kind: recordOrder},
		{noun: f.keys, total: f.keyTotal(), row: f.keyRow, kind: recordKeyID},
	}
}

// render answers a signed-in read. read describes the records served, or is empty when there were none.
func (f *fakeConsole) render(s consoleSession, norm string, isAPI bool, query url.Values, method string) (resp DeceptionResponse, read string) {
	c := f.catalog
	rest := strings.Trim(strings.TrimPrefix(strings.TrimPrefix(norm, f.base), f.api), "/")
	if rest == "" || (isAPI && rest == "summary") {
		if isAPI {
			return c.jsonResponse(http.StatusOK, "tarpit/console-summary", f.totals()), ""
		}
		return f.overview(), ""
	}
	noun, detail, hasDetail := strings.Cut(rest, "/")
	for _, t := range f.tables() {
		if t.noun != noun {
			continue
		}
		export := hasDetail && isAPI && detail == "export" && t.kind == recordOrder
		if !f.chargeRead(s.id, export) {
			return c.renderFailure("tarpit/console-limited", failure{kind: failRateLimited}), ""
		}
		switch {
		case export:
			return f.export(s, t, query.Get("format"))
		case hasDetail && isAPI:
			if session, kind, index, ok := parseRecordToken(f.records, lastTokenPart(detail)); ok && session == s.id && kind == t.kind && index < t.total {
				return c.jsonResponse(http.StatusOK, "tarpit/console-record", t.row(s, index)), fmt.Sprintf("%s record %d", t.noun, index+1)
			}
		case !hasDetail:
			return f.list(s, t, isAPI, query.Get("page"))
		}
	}
	return c.RenderNotFound(method, norm), ""
}

// lastTokenPart strips an identifier prefix such as "ord_".
func lastTokenPart(id string) string {
	return id[strings.LastIndexAny(id, "_-")+1:]
}

func (f *fakeConsole) totals() obj {
	return obj{{f.users, f.userTotal()}, {f.orders, f.orderTotal()}, {strings.ReplaceAll(f.keys, "-", "_"), f.keyTotal()}}
}

func (f *fakeConsole) list(s consoleSession, t consoleTable, isAPI bool, pageParam string) (DeceptionResponse, string) {
	c := f.catalog
	size := f.rowsPerPage()
	pages := (t.total + size - 1) / size
	page, err := strconv.Atoi(truncateUTF8(pageParam, 8))
	if err != nil || page < 1 {
		page = 1
	}
	rows := make([]obj, 0, size)
	for i := (page - 1) * size; page <= pages && i < min(page*size, t.total); i++ {
		rows = append(rows, t.row(s, i))
	}
	read := ""
	if len(rows) > 0 {
		read = fmt.Sprintf("%s page %d of %d", t.noun, page, pages)
	}
	if isAPI {
		return c.jsonResponse(http.StatusOK, "tarpit/console-list", obj{
			{c.pick("list-key", "items", "data", "results", "records", "entries", "content", t.noun), rows},
			{"page", page}, {"pages", pages}, {"total", t.total},
		}), read
	}

	var b strings.Builder
	fmt.Fprintf(&b, "<h1>%s</h1>\n", html.EscapeString(heading(t.noun)))
	if t.kind == recordOrder {
		fmt.Fprintf(&b, "<p><a href=%q>%s</a></p>\n", f.api+"/"+t.noun+"/export?format=csv", c.pick("console-export", "Export CSV", "Download CSV", "Export", "Download"))
	}
	b.WriteString("<table>\n")
	for i, row := range rows {
		if i == 0 {
			b.WriteString("<tr>")
			for _, cell := range row {
				b.WriteString("<th>" + html.EscapeString(heading(cell.k)) + "</th>")
			}
			b.WriteString("</tr>\n")
		}
		b.WriteString("<tr>")
		for _, cell := range row {
			b.WriteString("<td>" + html.EscapeString(fmt.Sprint(cell.v)) + "</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</table>\n<p>")
	if page > 1 && page <= pages {
		fmt.Fprintf(&b, "<a href=\"%s/%s?page=%d\">%s</a> ", f.base, t.noun, page-1, c.pick("console-prev", "Previous", "Prev", "Back", "Newer"))
	}
	fmt.Fprintf(&b, "%d / %d", min(page, pages), pages)
	if page < pages {
		fmt.Fprintf(&b, " <a href=\"%s/%s?page=%d\">%s</a>", f.base, t.noun, page+1, c.pick("console-next", "Next", "More", "Older", "Next page"))
	}
	b.WriteString("</p>")
	return f.htmlPage(heading(t.noun), b.String()), read
}

// heading turns a field or resource name into a label.
func heading(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case i == 0:
			b.WriteString(strings.ToUpper(string(r)))
		case r == '_' || r == '-':
			b.WriteByte(' ')
		case r >= 'A' && r <= 'Z':
			b.WriteString(" " + strings.ToLower(string(r)))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (f *fakeConsole) htmlPage(title, body string) DeceptionResponse {
	c := f.catalog
	var nav strings.Builder
	fmt.Fprintf(&nav, "<nav class=%q><strong>%s</strong> <a href=%q>%s</a>", c.cssClass("nav"), html.EscapeString(c.site.product), f.base,
		c.pick("console-home", "Overview", "Home", "Dashboard", "Start"))
	for _, t := range f.tables() {
		fmt.Fprintf(&nav, " <a href=%q>%s</a>", f.base+"/"+t.noun, html.EscapeString(heading(t.noun)))
	}
	nav.WriteString("</nav>\n")
	return c.htmlResponse(http.StatusOK, "tarpit/console-page", c.page(title, nav.String()+"<main>\n"+body+"\n</main>"))
}

func (f *fakeConsole) overview() DeceptionResponse {
	var b strings.Builder
	title := f.catalog.pick("console-home", "Overview", "Home", "Dashboard", "Start")
	fmt.Fprintf(&b, "<h1>%s</h1>\n<table>\n", title)
	for _, t := range f.tables() {
		fmt.Fprintf(&b, "<tr><td><a href=%q>%s</a></td><td>%d</td></tr>\n", f.base+"/"+t.noun, html.EscapeString(heading(t.noun)), t.total)
	}
	b.WriteString("</table>")
	return f.htmlPage(title, b.String())
}

// renderSignedIn answers an accepted sign-in. The tarpit never redirects: a browser form receives the first
// page, and an API client receives the console path.
func (f *fakeConsole) renderSignedIn(s consoleSession, now time.Time, asJSON bool) DeceptionResponse {
	if !asJSON {
		return f.overview()
	}
	c := f.catalog
	return c.jsonResponse(http.StatusOK, "tarpit/console-sign-in", obj{
		{c.pick("console-ok-key", "status", "result", "state"), c.pick("console-ok", "ok", "success", "authenticated", "signed_in")},
		{c.site.key(c.pick("console-next-key", "redirect", "redirect_to", "next", "location", "home")), f.base},
		{c.site.key("expires_in"), int(s.created.Add(consoleSessionTTL).Sub(now) / time.Second)},
	})
}

func (f *fakeConsole) export(s consoleSession, t consoleTable, format string) (DeceptionResponse, string) {
	n := min(t.total, maxExportRows)
	rows := make([]obj, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, t.row(s, i))
	}
	resp := DeceptionResponse{StatusCode: http.StatusOK, TemplateID: "tarpit/console-export"}
	ext := "csv"
	if strings.EqualFold(format, "json") {
		ext = "json"
		resp.ContentType, resp.Body = f.catalog.site.fw.jsonType, f.catalog.site.fw.encode(rows)
	} else {
		resp.ContentType, resp.Body = "text/csv; charset=utf-8", csvBody(rows)
	}
	resp.Headers = map[string]string{"Content-Disposition": fmt.Sprintf("attachment; filename=\"%s-%s.%s\"", t.noun, f.token(s, recordExport, 0), ext)}
	return resp, fmt.Sprintf("%s export, %d rows, %s", t.noun, n, ext)
}

func csvBody(rows []obj) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	for i, row := range rows {
		names, cells := make([]string, len(row)), make([]string, len(row))
		for j, cell := range row {
			names[j], cells[j] = cell.k, fmt.Sprint(cell.v)
		}
		if i == 0 {
			_ = w.Write(names)
		}
		_ = w.Write(cells)
	}
	w.Flush()
	return buf.String()
}
