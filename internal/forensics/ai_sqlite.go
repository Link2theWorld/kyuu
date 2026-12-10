package forensics

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var errAINotSQLite = errors.New("not_sqlite")

var sqliteMagic = []byte("SQLite format 3\x00")

type chatUIUser struct {
	ID    string
	Email string
	Role  string
}

// chatUIRow is one tool or function row. Content and Specs are attacker-controlled text that is
// only pattern-matched and hashed; it is never stored, executed, or interpreted.
type chatUIRow struct {
	Table      string
	ID         string
	UserID     string
	Name       string
	Type       string
	Content    string
	ContentLen int
	Partial    bool
	Specs      string
	CreatedAt  *time.Time
	UpdatedAt  *time.Time
	Active     bool
}

type chatUIData struct {
	Users     map[string]chatUIUser
	HaveUsers bool
	Rows      []chatUIRow
	Notes     []string
}

// openReadOnlySQLite opens path through a file: URI with mode=ro and the driver's query_only guard.
// immutable=1 is added when no WAL file accompanies the copy, so SQLite creates no side files.
func openReadOnlySQLite(path string, immutable bool) (*sql.DB, error) {
	q := url.Values{}
	q.Set("mode", "ro")
	if immutable {
		q.Set("immutable", "1")
	}
	q.Set("_query_only", "1")
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// readChatUIDatabase writes a decoded database copy into a private temporary directory, reads it
// read-only, and removes the directory before returning.
func readChatUIDatabase(main, wal []byte) (chatUIData, error) {
	if len(main) < 100 || !bytes.HasPrefix(main, sqliteMagic) {
		return chatUIData{}, errAINotSQLite
	}
	dir, err := os.MkdirTemp("", "kyuu-ai-db-")
	if err != nil {
		return chatUIData{}, errors.New("temp_dir_error")
	}
	defer os.RemoveAll(dir)
	dbPath := filepath.Join(dir, "copy.db")
	if err := os.WriteFile(dbPath, main, 0o600); err != nil {
		return chatUIData{}, errors.New("temp_write_error")
	}
	if len(wal) > 0 {
		if err := os.WriteFile(dbPath+"-wal", wal, 0o600); err != nil {
			return chatUIData{}, errors.New("temp_write_error")
		}
	}
	return readChatUIDatabaseFile(dbPath, len(wal) > 0)
}

// copyChatUIDatabaseFile copies a local database (and its -wal file) into a private temporary
// directory. The caller removes the returned directory.
func copyChatUIDatabaseFile(src string, maxBytes int64) (string, string, bool, error) {
	dir, err := os.MkdirTemp("", "kyuu-ai-export-")
	if err != nil {
		return "", "", false, errors.New("temp_dir_error")
	}
	dbPath := filepath.Join(dir, "copy.db")
	if err := copyBoundedFile(src, dbPath, maxBytes); err != nil {
		os.RemoveAll(dir)
		return "", "", false, err
	}
	hasWAL := false
	if st, err := os.Stat(src + "-wal"); err == nil && st.Mode().IsRegular() && st.Size() > 0 {
		if err := copyBoundedFile(src+"-wal", dbPath+"-wal", maxBytes); err != nil {
			os.RemoveAll(dir)
			return "", "", false, err
		}
		hasWAL = true
	}
	return dir, dbPath, hasWAL, nil
}

func copyBoundedFile(src, dst string, maxBytes int64) error {
	in, err := os.Open(src)
	if err != nil {
		return errors.New("unreadable")
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("temp_write_error")
	}
	n, err := io.Copy(out, io.LimitReader(in, maxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.New("copy_error")
	}
	if n > maxBytes {
		return errors.New("file_over_cap")
	}
	return nil
}

func readChatUIDatabaseFile(dbPath string, hasWAL bool) (chatUIData, error) {
	db, err := openReadOnlySQLite(dbPath, !hasWAL)
	if err != nil {
		return chatUIData{}, err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	data := chatUIData{Users: make(map[string]chatUIUser)}
	userCols, err := sqliteTableColumns(ctx, db, "user")
	if err != nil {
		return chatUIData{}, err
	}
	if userCols["id"] {
		if err := queryChatUIUsers(ctx, db, userCols, &data); err != nil {
			return chatUIData{}, err
		}
		data.HaveUsers = true
	}
	tables := 0
	for _, table := range []string{"tool", "function"} {
		cols, err := sqliteTableColumns(ctx, db, table)
		if err != nil {
			return chatUIData{}, err
		}
		if !cols["id"] {
			continue
		}
		tables++
		if err := queryChatUICode(ctx, db, table, cols, &data); err != nil {
			return chatUIData{}, err
		}
	}
	if tables == 0 {
		data.Notes = append(data.Notes, "no_tool_or_function_table")
	}
	return data, nil
}

func sqliteTableColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var name sql.NullString
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		if name.Valid {
			cols[strings.ToLower(name.String)] = true
		}
	}
	return cols, rows.Err()
}

func sqliteColExpr(cols map[string]bool, name, expr string) string {
	if cols[name] {
		return expr
	}
	return "NULL"
}

func queryChatUIUsers(ctx context.Context, db *sql.DB, cols map[string]bool, data *chatUIData) error {
	q := fmt.Sprintf(`SELECT CAST("id" AS TEXT), %s, %s FROM "user" LIMIT 10000`,
		sqliteColExpr(cols, "email", `substr(CAST("email" AS TEXT), 1, 320)`),
		sqliteColExpr(cols, "role", `substr(CAST("role" AS TEXT), 1, 32)`))
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, email, role sql.NullString
		if err := rows.Scan(&id, &email, &role); err != nil {
			return err
		}
		if !id.Valid {
			continue
		}
		data.Users[id.String] = chatUIUser{ID: id.String, Email: email.String, Role: role.String}
	}
	return rows.Err()
}

func queryChatUICode(ctx context.Context, db *sql.DB, table string, cols map[string]bool, data *chatUIData) error {
	var total int
	if err := db.QueryRowContext(ctx, fmt.Sprintf(`SELECT count(*) FROM "%s"`, table)).Scan(&total); err != nil {
		return err
	}
	order := "rowid"
	if cols["created_at"] {
		order = `"created_at"`
	}
	typeExpr := `'tool'`
	activeExpr := `'1'`
	specsExpr := "NULL"
	if table == "function" {
		typeExpr = sqliteColExpr(cols, "type", `substr(CAST("type" AS TEXT), 1, 32)`)
		activeExpr = sqliteColExpr(cols, "is_active", `CAST("is_active" AS TEXT)`)
	} else {
		specsExpr = sqliteColExpr(cols, "specs", fmt.Sprintf(`substr(CAST("specs" AS TEXT), 1, %d)`, aiMaxSpecsBytes))
	}
	q := fmt.Sprintf(`SELECT substr(CAST("id" AS TEXT), 1, 256), %s, %s, %s, %s, %s, %s, %s, %s, %s FROM "%s" ORDER BY %s DESC LIMIT %d`,
		sqliteColExpr(cols, "user_id", `substr(CAST("user_id" AS TEXT), 1, 256)`),
		sqliteColExpr(cols, "name", `substr(CAST("name" AS TEXT), 1, 256)`),
		typeExpr,
		sqliteColExpr(cols, "content", fmt.Sprintf(`substr(CAST("content" AS TEXT), 1, %d)`, aiMaxCodeBytes)),
		sqliteColExpr(cols, "content", `length(CAST("content" AS BLOB))`),
		specsExpr,
		sqliteColExpr(cols, "created_at", `CAST("created_at" AS TEXT)`),
		sqliteColExpr(cols, "updated_at", `CAST("updated_at" AS TEXT)`),
		activeExpr,
		table, order, aiMaxRowsPerTable)
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, userID, name, typ, content, contentLen, specs, created, updated, active sql.NullString
		if err := rows.Scan(&id, &userID, &name, &typ, &content, &contentLen, &specs, &created, &updated, &active); err != nil {
			return err
		}
		n++
		length, _ := strconv.Atoi(strings.TrimSpace(contentLen.String))
		row := chatUIRow{
			Table:      table,
			ID:         id.String,
			UserID:     userID.String,
			Name:       name.String,
			Type:       typ.String,
			Content:    content.String,
			ContentLen: length,
			Specs:      specs.String,
			CreatedAt:  aiParseTimeValue(created.String),
			UpdatedAt:  aiParseTimeValue(updated.String),
			Active:     aiTruthyString(active.String),
		}
		row.Partial = length > len(row.Content)
		data.Rows = append(data.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if total > n {
		data.Notes = append(data.Notes, fmt.Sprintf("%s_rows=%d analyzed=%d", table, total, n))
	}
	return nil
}

// parseChatUISQLiteRows decodes the hex-encoded AI_ROW records produced by the collector's
// sqlite3 fallback for databases that were not shipped.
func parseChatUISQLiteRows(raw [][]string) chatUIData {
	data := chatUIData{Users: make(map[string]chatUIUser)}
	specs := make(map[string]string)
	counts := make(map[string]int)
	for _, r := range raw {
		if len(r) == 0 {
			continue
		}
		switch r[0] {
		case "user":
			if len(r) < 4 {
				continue
			}
			id := aiHexText(r[1])
			if id == "" {
				continue
			}
			data.Users[id] = chatUIUser{ID: id, Email: aiHexText(r[2]), Role: aiHexText(r[3])}
			data.HaveUsers = true
		case "tool", "function":
			if len(r) < 9 || counts[r[0]] >= aiMaxRowsPerTable {
				continue
			}
			counts[r[0]]++
			length, _ := strconv.Atoi(strings.TrimSpace(r[6]))
			row := chatUIRow{
				Table:      r[0],
				ID:         aiHexText(r[1]),
				UserID:     aiHexText(r[2]),
				Name:       aiHexText(r[3]),
				Type:       aiHexText(r[4]),
				CreatedAt:  aiParseTimeValue(aiHexText(r[5])),
				ContentLen: length,
				Content:    aiHexText(r[7]),
				Active:     aiTruthyString(aiHexText(r[8])),
			}
			row.Partial = length > len(row.Content)
			data.Rows = append(data.Rows, row)
		case "tool_specs":
			if len(r) < 4 {
				continue
			}
			specs[aiHexText(r[1])] = aiHexText(r[3])
		}
	}
	for i := range data.Rows {
		if data.Rows[i].Table == "tool" {
			data.Rows[i].Specs = specs[data.Rows[i].ID]
		}
	}
	return data
}

func aiHexText(s string) string {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return string(b)
}

func aiTruthyString(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "t", "yes", "y", "on":
		return true
	default:
		return false
	}
}

func chatUIReadErrorStatus(err error) string {
	if errors.Is(err, errAINotSQLite) {
		return "not_sqlite"
	}
	return "read_error"
}

func chatUIItemType(row chatUIRow) string {
	if row.Table == "tool" {
		return "tool"
	}
	switch t := strings.ToLower(strings.TrimSpace(row.Type)); t {
	case "pipe", "filter", "action":
		return t
	default:
		return "function"
	}
}

// chatUIRowsToArtifacts converts tool and function rows into artifacts with indicators,
// bounded excerpts, hosts, a content SHA-256, and masked creator details.
func chatUIRowsToArtifacts(data chatUIData, location, origin string, policy AIServicePolicy) []AIServiceArtifact {
	out := make([]AIServiceArtifact, 0, len(data.Rows))
	for _, row := range data.Rows {
		a := AIServiceArtifact{
			Service:          AIServiceChatUI,
			Kind:             AIArtifactCode,
			Origin:           origin,
			Location:         location,
			ItemID:           aiClean(row.ID, 128),
			Name:             aiClean(row.Name, 128),
			ItemType:         chatUIItemType(row),
			CreatedAt:        row.CreatedAt,
			UpdatedAt:        row.UpdatedAt,
			CreatorID:        aiClean(row.UserID, 128),
			Active:           row.Active,
			ContentBytes:     row.ContentLen,
			ContentTruncated: row.Partial,
		}
		if a.ContentBytes == 0 {
			a.ContentBytes = len(row.Content)
		}
		if row.Content != "" {
			a.ContentSHA256 = aiContentSHA256(row.Content)
		}
		switch {
		case !data.HaveUsers:
			a.CreatorStatus = AICreatorUnverified
		default:
			if u, ok := data.Users[row.UserID]; ok {
				a.CreatorStatus = AICreatorListed
				a.CreatorEmail = maskEmail(u.Email)
				a.CreatorRole = aiClean(u.Role, 32)
			} else {
				a.CreatorStatus = AICreatorUnlisted
			}
		}
		inds, excerpts, hosts := analyzeAICode(row.Content, policy)
		if fps := secretFingerprints(row.Specs); len(fps) > 0 {
			set := indicatorSet(inds)
			set[aiIndSecretsInSpecs] = true
			inds = orderedIndicators(set)
			a.Fingerprints = fps
		}
		a.Indicators, a.Excerpts, a.Hosts = inds, excerpts, hosts
		if a.ContentTruncated {
			a.Detail = "content_sha256 covers the collected prefix"
		}
		out = append(out, a)
	}
	return out
}
