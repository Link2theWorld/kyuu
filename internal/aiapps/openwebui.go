package aiapps

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Item types accepted by DisableItem.
const (
	ItemTool     = "tool"
	ItemFunction = "function"
)

// How DisableItem took an item out of service (Backup.Method).
const (
	// MethodToggle flipped is_active (functions; tools on Open WebUI >= 0.13).
	MethodToggle = "toggle"
	// MethodDelete deleted a tool after a full backup (Open WebUI 0.5.x-0.7.x).
	MethodDelete = "delete"
)

// BackupVersion is the current Backup schema version.
const BackupVersion = 1

const (
	appOpenWebUI = "open-webui"
	maxIDBytes   = 256
	maxNameBytes = 256

	// Fixed Open WebUI error details (backend/open_webui/constants.py), compared
	// to classify errors; they are never copied into our errors.
	owuiNotFound         = "We could not find what you're looking for :/"
	owuiAccessProhibited = "You do not have permission to access this resource. Please contact your administrator for assistance."
	owuiAPIKeyNotAllowed = "Use of API key is not enabled in the environment."
	owuiIDTaken          = "Uh-oh! This id is already registered. Please choose another id string."
)

// OpenWebUI changes tools and functions on one Open WebUI instance. It is safe
// for concurrent use.
type OpenWebUI struct {
	t        *transport
	instance string
}

// NewOpenWebUI validates cfg and returns a client. cfg.APIKey must belong to an
// admin: an API key (sk-...) where API keys may reach /api/v1, otherwise an
// admin session token.
func NewOpenWebUI(cfg Config) (*OpenWebUI, error) {
	t, err := newTransport(appOpenWebUI, cfg, nil)
	if err != nil {
		return nil, err
	}
	return &OpenWebUI{t: t, instance: t.base.String()}, nil
}

// Backup records what DisableItem changed, so RestoreItem can undo it. It is
// plain JSON and can be stored and restored later.
//
// SENSITIVE: a Backup of a deleted tool (Method "delete") holds the tool's
// full Python source, metadata, access control and admin valves, and valves
// often hold the tool's own credentials. Store it like a secret (for example
// in the vault), never log it and never copy it into errors, tickets or
// notifications. fmt and log/slog print only a redacted summary;
// encoding/json writes everything.
type Backup struct {
	Version   int    `json:"version"`
	App       string `json:"app"`
	Instance  string `json:"instance,omitempty"` // base URL the backup was taken from; RestoreItem refuses another instance
	ItemType  string `json:"item_type"`          // "tool" or "function"
	ID        string `json:"id"`
	Method    string `json:"method"`     // MethodToggle or MethodDelete
	Changed   bool   `json:"changed"`    // a write was sent; false means the item was already inactive
	WasActive bool   `json:"was_active"` // is_active before DisableItem (true for deleted tools)
	// Name is the display name reported by the server, truncated. It is
	// attacker-controlled text: escape it before showing it.
	Name    string        `json:"name,omitempty"`
	TakenAt time.Time     `json:"taken_at"`
	Tool    *ToolSnapshot `json:"tool,omitempty"` // Method "delete" only
}

// ToolSnapshot is everything Open WebUI needs to recreate a deleted tool.
//
// SENSITIVE: holds the tool's source code and its admin valves (often
// credentials). See Backup.
type ToolSnapshot struct {
	Name          string          `json:"name"`
	Content       string          `json:"content"`
	ContentSHA256 string          `json:"content_sha256"` // hex SHA-256 of Content; safe to log
	Meta          json.RawMessage `json:"meta"`
	Specs         json.RawMessage `json:"specs,omitempty"` // informational: Open WebUI recomputes specs from Content
	AccessControl json.RawMessage `json:"access_control"`  // null = public, {} = owner only, or read/write lists
	Valves        json.RawMessage `json:"valves,omitempty"`
	// OwnerUserID, CreatedAt and UpdatedAt are kept for the record. Open WebUI
	// has no API to set them, so a restored tool is owned by the restoring admin.
	OwnerUserID string `json:"owner_user_id,omitempty"`
	CreatedAt   int64  `json:"created_at,omitempty"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
}

// String returns a summary without tool source or valves.
func (b Backup) String() string {
	s := fmt.Sprintf("aiapps.Backup{app=%s item=%s id=%q method=%s changed=%t was_active=%t",
		b.App, b.ItemType, b.ID, b.Method, b.Changed, b.WasActive)
	if b.Tool != nil {
		s += " tool=" + b.Tool.String()
	}
	return s + "}"
}

// GoString keeps %#v redacted.
func (b Backup) GoString() string { return b.String() }

// Format keeps every fmt verb redacted.
func (b Backup) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue keeps log/slog output redacted.
func (b Backup) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("app", b.App),
		slog.String("item_type", b.ItemType),
		slog.String("id", b.ID),
		slog.String("method", b.Method),
		slog.Bool("changed", b.Changed),
		slog.Bool("was_active", b.WasActive),
	}
	if b.Tool != nil {
		attrs = append(attrs, slog.String("content_sha256", b.Tool.ContentSHA256))
	}
	return slog.GroupValue(attrs...)
}

// String returns a summary without source or valves.
func (s ToolSnapshot) String() string {
	return fmt.Sprintf("{content_sha256=%s content_bytes=%d valves=%t}", s.ContentSHA256, len(s.Content), len(s.Valves) > 0)
}

// GoString keeps %#v redacted.
func (s ToolSnapshot) GoString() string { return "aiapps.ToolSnapshot" + s.String() }

// Format keeps every fmt verb redacted.
func (s ToolSnapshot) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.GoString()) }

// LogValue keeps log/slog output redacted.
func (s ToolSnapshot) LogValue() slog.Value {
	return slog.GroupValue(slog.String("content_sha256", s.ContentSHA256), slog.Int("content_bytes", len(s.Content)))
}

// DisableItem takes a tool or function out of service and returns what
// RestoreItem needs to undo it.
//
// Functions, and tools on Open WebUI >= 0.13, are switched off (is_active
// false). Tools without a switch (0.5.x-0.7.x) are backed up in full and then
// deleted; if the backup is incomplete nothing is deleted. An item that is
// already inactive is left alone (Backup.Changed false).
//
// When err is non-nil and the returned Backup has a non-empty ID, a write may
// have reached the server: keep the Backup and pass it to RestoreItem to undo.
func (c *OpenWebUI) DisableItem(ctx context.Context, itemType, id string) (Backup, error) {
	if err := c.checkItem("disable item", itemType, id); err != nil {
		return Backup{}, err
	}
	if itemType == ItemFunction {
		f, err := c.getFunction(ctx, id)
		if err != nil {
			return Backup{}, err
		}
		return c.disableByToggle(ctx, ItemFunction, id, f.Name, *f.IsActive)
	}
	return c.disableTool(ctx, id)
}

// RestoreItem undoes DisableItem: it switches the item back on, or recreates
// a deleted tool under the same id with its access control and valves, then
// checks the result. It is safe to retry. It does nothing when DisableItem
// changed nothing, and refuses to overwrite a different tool that now uses
// the id (ErrConflict).
//
// Restoring re-enables code Open WebUI runs on the server; recreating a tool
// executes its module code while loading.
func (c *OpenWebUI) RestoreItem(ctx context.Context, b Backup) error {
	if err := c.checkBackup(b); err != nil {
		return err
	}
	if !b.Changed {
		return nil
	}
	if b.Method == MethodDelete {
		return c.restoreDeletedTool(ctx, b)
	}
	active, err := c.isActive(ctx, b.ItemType, b.ID)
	if err != nil {
		return err
	}
	if active == b.WasActive {
		return nil
	}
	now, err := c.toggle(ctx, b.ItemType, b.ID)
	if err != nil {
		return err
	}
	if now != b.WasActive {
		return c.t.fail(toggleOp(b.ItemType, b.ID), 0, ErrNotApplied, "is_active did not return to its original value (changed concurrently?)")
	}
	return nil
}

func (c *OpenWebUI) disableByToggle(ctx context.Context, itemType, id, name string, active bool) (Backup, error) {
	b := c.newBackup(itemType, id, MethodToggle, name)
	b.WasActive = active
	if !active {
		return b, nil
	}
	b.Changed = true
	now, err := c.toggle(ctx, itemType, id)
	if err != nil {
		return b, err
	}
	if now {
		return b, c.t.fail(toggleOp(itemType, id), 0, ErrNotApplied, "still active after toggle (changed concurrently?)")
	}
	return b, nil
}

func (c *OpenWebUI) disableTool(ctx context.Context, id string) (Backup, error) {
	raw, err := c.getTool(ctx, id)
	if err != nil {
		return Backup{}, err
	}
	name := rawString(raw, "name")
	op := fmt.Sprintf("disable tool %q", id)
	if active, ok, err := rawBool(raw, "is_active"); err != nil {
		return Backup{}, c.t.fail(op, 0, ErrBadResponse, "is_active is not a boolean")
	} else if ok {
		return c.disableByToggle(ctx, ItemTool, id, name, active) // Open WebUI >= 0.13
	}
	if _, ok := raw["access_grants"]; ok {
		return Backup{}, c.t.fail(op, 0, ErrUnsupported,
			"tool access lives in access_grants and tools have no switch (Open WebUI 0.8-0.12); refusing to delete a tool this client cannot fully restore")
	}
	if _, ok := raw["access_control"]; !ok {
		return Backup{}, c.t.fail(op, 0, ErrUnsupported, "unrecognised tool response; refusing to delete")
	}
	if !isCanonicalToolID(id) {
		return Backup{}, c.t.fail(op, 0, ErrUnsupported,
			"tool id is not a lowercase ASCII identifier, so it could not be recreated under the same id; refusing to delete")
	}
	snap, why := newToolSnapshot(raw)
	if why != "" {
		return Backup{}, c.t.fail(op, 0, ErrBadResponse, why+"; refusing to delete without a full backup")
	}
	if snap.Valves, err = c.getToolValves(ctx, id); err != nil {
		return Backup{}, err
	}
	b := c.newBackup(ItemTool, id, MethodDelete, name)
	b.WasActive = true
	b.Tool = snap
	b.Changed = true
	if err := c.deleteTool(ctx, id); err != nil {
		return b, err
	}
	if _, err := c.getTool(ctx, id); err == nil {
		return b, c.t.fail(op, 0, ErrNotApplied, "tool still present after delete")
	} else if !errors.Is(err, ErrNotFound) {
		return b, err
	}
	return b, nil
}

func (c *OpenWebUI) restoreDeletedTool(ctx context.Context, b Backup) error {
	op := fmt.Sprintf("restore tool %q", b.ID)
	switch raw, err := c.getTool(ctx, b.ID); {
	case err == nil:
		// A previous RestoreItem may have recreated it; anything else is not ours.
		if field := toolMismatch(raw, b.Tool); field != "" {
			return c.t.fail(op, 0, ErrConflict, "another tool now uses this id (differs in "+field+"); not overwriting")
		}
	case errors.Is(err, ErrNotFound):
		if err := c.createTool(ctx, b.ID, b.Tool); err != nil {
			return err
		}
	default:
		return err
	}
	if len(b.Tool.Valves) > 0 {
		if err := c.updateToolValves(ctx, b.ID, b.Tool.Valves); err != nil {
			return err
		}
	}
	raw, err := c.getTool(ctx, b.ID)
	if err != nil {
		return err
	}
	if field := toolMismatch(raw, b.Tool); field != "" {
		return c.t.fail(op, 0, ErrNotApplied, "recreated tool differs from the backup in "+field)
	}
	if usesAccessGrants(raw) {
		// Upgraded to 0.8+ since the backup: create ignored access_control.
		return c.t.fail(op, 0, ErrUnsupported,
			"tool recreated, but this Open WebUI (0.8+) ignores access_control: the tool stays private to the restoring admin until its access is set by hand")
	}
	return nil
}

func (c *OpenWebUI) newBackup(itemType, id, method, name string) Backup {
	return Backup{
		Version:  BackupVersion,
		App:      appOpenWebUI,
		Instance: c.instance,
		ItemType: itemType,
		ID:       id,
		Method:   method,
		Name:     truncateUTF8(name, maxNameBytes),
		TakenAt:  time.Now().UTC(),
	}
}

func (c *OpenWebUI) checkItem(op, itemType, id string) error {
	if itemType != ItemTool && itemType != ItemFunction {
		return c.t.fail(op, 0, ErrInvalidArgument, `item type must be "tool" or "function"`)
	}
	if !isItemID(id) {
		return c.t.fail(op, 0, ErrInvalidArgument, "id must be a Python identifier of at most 256 bytes")
	}
	return nil
}

func (c *OpenWebUI) checkBackup(b Backup) error {
	invalid := func(why string) error { return c.t.fail("restore item", 0, ErrInvalidBackup, why) }
	switch {
	case b.Version != BackupVersion:
		return invalid("unsupported backup version")
	case b.App != appOpenWebUI:
		return invalid("backup is not for open-webui")
	case b.Instance != "" && b.Instance != c.instance:
		return invalid("backup was taken from a different Open WebUI instance")
	case b.ItemType != ItemTool && b.ItemType != ItemFunction, !isItemID(b.ID):
		return invalid("bad item type or id")
	}
	switch b.Method {
	case MethodToggle:
		if b.Tool != nil {
			return invalid("toggle backup carries a tool snapshot")
		}
	case MethodDelete:
		if b.ItemType != ItemTool || b.Tool == nil || !isCanonicalToolID(b.ID) {
			return invalid("delete backup needs a tool id and snapshot")
		}
		if why := b.Tool.validate(); why != "" {
			return invalid(why)
		}
	default:
		return invalid("unknown method")
	}
	return nil
}

func (s *ToolSnapshot) validate() string {
	sum := sha256.Sum256([]byte(s.Content))
	switch {
	case s.Content == "":
		return "tool snapshot has no content"
	case !utf8.ValidString(s.Name) || !utf8.ValidString(s.Content):
		return "tool snapshot is not valid UTF-8"
	case s.ContentSHA256 != hex.EncodeToString(sum[:]):
		return "tool content does not match content_sha256"
	case jsonKind(s.Meta) != '{' || !json.Valid(s.Meta):
		return "tool meta must be a JSON object"
	case !nullOrKind(s.AccessControl, '{'):
		return "tool access_control must be null or an object"
	case !nullOrKind(s.Valves, '{'):
		return "tool valves must be null or an object"
	case !nullOrKind(s.Specs, '['):
		return "tool specs must be null or an array"
	}
	return ""
}

func nullOrKind(b json.RawMessage, kind byte) bool {
	if len(b) == 0 || isJSONNull(b) {
		return true
	}
	return jsonKind(b) == kind && json.Valid(b)
}

// newToolSnapshot copies the fields needed to recreate a tool from a GET
// /api/v1/tools/id/{id} response, or says why the backup would be incomplete.
func newToolSnapshot(raw map[string]json.RawMessage) (*ToolSnapshot, string) {
	s := &ToolSnapshot{}
	if json.Unmarshal(raw["name"], &s.Name) != nil {
		return nil, "tool name missing from response"
	}
	if json.Unmarshal(raw["content"], &s.Content) != nil || s.Content == "" {
		return nil, "tool content missing from response"
	}
	var ok bool
	if jsonKind(raw["meta"]) != '{' {
		return nil, "tool meta missing from response"
	}
	if s.Meta, ok = compactJSON(raw["meta"]); !ok {
		return nil, "tool meta is not valid JSON"
	}
	if !nullOrKind(raw["access_control"], '{') {
		return nil, "tool access_control is not null or an object"
	}
	if s.AccessControl, ok = compactJSON(raw["access_control"]); !ok {
		return nil, "tool access_control is not valid JSON"
	}
	if specs, present := raw["specs"]; present && nullOrKind(specs, '[') {
		s.Specs, _ = compactJSON(specs)
	}
	s.OwnerUserID = rawString(raw, "user_id")
	_ = json.Unmarshal(raw["created_at"], &s.CreatedAt)
	_ = json.Unmarshal(raw["updated_at"], &s.UpdatedAt)
	sum := sha256.Sum256([]byte(s.Content))
	s.ContentSHA256 = hex.EncodeToString(sum[:])
	return s, ""
}

// toolMismatch names the first restorable field in which a tool differs from
// the snapshot, or returns "" when they match. Content may differ only by the
// import rewriting Open WebUI applies on create. Access control is compared
// only where the server still stores it as access_control (before 0.8).
func toolMismatch(raw map[string]json.RawMessage, s *ToolSnapshot) string {
	content := rawString(raw, "content")
	switch {
	case rawString(raw, "name") != s.Name:
		return "name"
	case content != s.Content && content != owuiReplaceImports(s.Content):
		return "content"
	case usesAccessGrants(raw):
		return ""
	case !jsonEqual(raw["access_control"], s.AccessControl):
		return "access_control"
	}
	return ""
}

// usesAccessGrants reports a tool from Open WebUI >= 0.8, which keeps access
// in a grants table instead of access_control.
func usesAccessGrants(raw map[string]json.RawMessage) bool {
	_, grants := raw["access_grants"]
	_, legacy := raw["access_control"]
	return grants && !legacy
}

// owuiReplaceImports mirrors open_webui.utils.plugin.replace_imports, which
// Open WebUI runs on tool source in create (0.5-0.7 checked). Source saved
// through the API has already been through it, so it is then a no-op.
func owuiReplaceImports(s string) string {
	for _, r := range [...][2]string{
		{"from utils", "from open_webui.utils"},
		{"from apps", "from open_webui.apps"},
		{"from main", "from open_webui.main"},
		{"from config", "from open_webui.config"},
	} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	return s
}

// jsonEqual compares two JSON values; missing and null are equal.
func jsonEqual(a, b json.RawMessage) bool {
	var va, vb any
	if len(a) > 0 && json.Unmarshal(a, &va) != nil {
		return false
	}
	if len(b) > 0 && json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// --- HTTP calls -----------------------------------------------------------

func functionPath(id, suffix string) string {
	return "/api/v1/functions/id/" + url.PathEscape(id) + suffix
}

func toolPath(id, suffix string) string { return "/api/v1/tools/id/" + url.PathEscape(id) + suffix }

func toggleOp(itemType, id string) string { return fmt.Sprintf("toggle %s %q", itemType, id) }

// request sends one call and turns any non-2xx status into an *Error.
func (c *OpenWebUI) request(ctx context.Context, op, method, path string, payload any) (int, []byte, error) {
	status, body, err := c.t.do(ctx, op, method, path, nil, payload)
	if err != nil {
		return status, nil, err
	}
	if !isSuccess(status) {
		return status, nil, c.statusError(op, status, body)
	}
	return status, body, nil
}

func (c *OpenWebUI) statusError(op string, status int, body []byte) error {
	e := &Error{App: appOpenWebUI, Op: op, Status: status, Kind: statusKind(status)}
	var v struct {
		Detail any `json:"detail"`
	}
	_ = json.Unmarshal(body, &v)
	detail, _ := v.Detail.(string)
	switch detail {
	case owuiNotFound:
		// 0.5.x-0.6.x answer 401 for unknown tools and functions; 0.7+ tools use 404.
		e.Kind = ErrNotFound
	case owuiAccessProhibited:
		e.Kind, e.Detail = ErrForbidden, "the credential does not belong to an admin user"
	case owuiAPIKeyNotAllowed:
		e.Kind, e.Detail = ErrForbidden,
			"Open WebUI refuses API keys here: enable API keys and turn off API key endpoint restrictions, or use an admin session token (required on 0.5.0-0.5.1)"
	case owuiIDTaken:
		e.Kind, e.Detail = ErrConflict, "id already registered"
	}
	return e
}

type owuiFunction struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	IsActive *bool  `json:"is_active"`
}

func (c *OpenWebUI) getFunction(ctx context.Context, id string) (owuiFunction, error) {
	op := fmt.Sprintf("get function %q", id)
	var f owuiFunction
	status, body, err := c.request(ctx, op, http.MethodGet, functionPath(id, ""), nil)
	if err != nil {
		return f, err
	}
	if isJSONNull(body) || json.Unmarshal(body, &f) != nil || f.ID != id || f.IsActive == nil {
		return f, c.t.fail(op, status, ErrBadResponse, "expected a function with id and is_active")
	}
	return f, nil
}

// getTool returns the top-level fields of a tool, as raw JSON.
func (c *OpenWebUI) getTool(ctx context.Context, id string) (map[string]json.RawMessage, error) {
	op := fmt.Sprintf("get tool %q", id)
	status, body, err := c.request(ctx, op, http.MethodGet, toolPath(id, ""), nil)
	if err != nil {
		return nil, err
	}
	if isJSONNull(body) {
		// 0.5.x-0.6.x return null when the tool exists but the caller may not read it.
		return nil, c.t.fail(op, status, ErrForbidden, "tool exists but this credential may not read it")
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil || raw == nil || rawString(raw, "id") != id {
		return nil, c.t.fail(op, status, ErrBadResponse, "expected a tool object with the requested id")
	}
	return raw, nil
}

func (c *OpenWebUI) isActive(ctx context.Context, itemType, id string) (bool, error) {
	if itemType == ItemFunction {
		f, err := c.getFunction(ctx, id)
		if err != nil {
			return false, err
		}
		return *f.IsActive, nil
	}
	raw, err := c.getTool(ctx, id)
	if err != nil {
		return false, err
	}
	active, ok, err := rawBool(raw, "is_active")
	if err != nil || !ok {
		return false, c.t.fail(fmt.Sprintf("get tool %q", id), 0, ErrUnsupported, "tool reports no is_active switch")
	}
	return active, nil
}

// toggle flips is_active and returns the new value.
func (c *OpenWebUI) toggle(ctx context.Context, itemType, id string) (bool, error) {
	op := toggleOp(itemType, id)
	path := functionPath(id, "/toggle")
	if itemType == ItemTool {
		path = toolPath(id, "/toggle")
	}
	status, body, err := c.request(ctx, op, http.MethodPost, path, nil)
	if err != nil {
		return false, err
	}
	var v struct {
		ID       string `json:"id"`
		IsActive *bool  `json:"is_active"`
	}
	if isJSONNull(body) || json.Unmarshal(body, &v) != nil || v.ID != id || v.IsActive == nil {
		return false, c.t.fail(op, status, ErrBadResponse, "expected the toggled item with is_active")
	}
	return *v.IsActive, nil
}

// getToolValves returns the tool's admin valves, or nil when none are set.
func (c *OpenWebUI) getToolValves(ctx context.Context, id string) (json.RawMessage, error) {
	op := fmt.Sprintf("get tool valves %q", id)
	status, body, err := c.request(ctx, op, http.MethodGet, toolPath(id, "/valves"), nil)
	if err != nil {
		return nil, err
	}
	if isJSONNull(body) {
		return nil, nil
	}
	valves, ok := compactJSON(body)
	if !ok || jsonKind(valves) != '{' {
		return nil, c.t.fail(op, status, ErrBadResponse, "valves are not a JSON object")
	}
	if bytes.Equal(valves, []byte("{}")) {
		return nil, nil
	}
	return valves, nil
}

func (c *OpenWebUI) deleteTool(ctx context.Context, id string) error {
	op := fmt.Sprintf("delete tool %q", id)
	status, body, err := c.request(ctx, op, http.MethodDelete, toolPath(id, "/delete"), nil)
	if err != nil {
		return err
	}
	var deleted bool
	if json.Unmarshal(body, &deleted) != nil {
		return c.t.fail(op, status, ErrBadResponse, "expected a boolean")
	}
	if !deleted {
		return c.t.fail(op, status, ErrNotApplied, "server reported the tool was not deleted")
	}
	return nil
}

func (c *OpenWebUI) createTool(ctx context.Context, id string, s *ToolSnapshot) error {
	op := fmt.Sprintf("create tool %q", id)
	form := struct {
		ID            string          `json:"id"`
		Name          string          `json:"name"`
		Content       string          `json:"content"`
		Meta          json.RawMessage `json:"meta"`
		AccessControl json.RawMessage `json:"access_control"`
	}{ID: id, Name: s.Name, Content: s.Content, Meta: s.Meta, AccessControl: s.AccessControl}
	if len(form.AccessControl) == 0 {
		form.AccessControl = json.RawMessage("null")
	}
	status, body, err := c.request(ctx, op, http.MethodPost, "/api/v1/tools/create", form)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusBadRequest && e.Kind == ErrUnexpectedStatus {
			e.Detail = "Open WebUI rejected the tool (its code may fail to load on this server)"
		}
		return err
	}
	if rawString(decodeObject(body), "id") != id {
		return c.t.fail(op, status, ErrBadResponse, "created tool has a different id")
	}
	return nil
}

func (c *OpenWebUI) updateToolValves(ctx context.Context, id string, valves json.RawMessage) error {
	op := fmt.Sprintf("restore tool valves %q", id)
	_, _, err := c.request(ctx, op, http.MethodPost, toolPath(id, "/valves/update"), valves)
	return err
}

// --- helpers ----------------------------------------------------------------

func decodeObject(body []byte) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	_ = json.Unmarshal(body, &m)
	return m
}

func rawString(raw map[string]json.RawMessage, key string) string {
	var s string
	_ = json.Unmarshal(raw[key], &s)
	return s
}

// rawBool reads an optional boolean field.
func rawBool(raw map[string]json.RawMessage, key string) (value, present bool, err error) {
	v, ok := raw[key]
	if !ok {
		return false, false, nil
	}
	var b *bool
	if err := json.Unmarshal(v, &b); err != nil || b == nil {
		return false, true, ErrBadResponse
	}
	return *b, true, nil
}

// isItemID accepts what Open WebUI's create endpoints accept (Python
// str.isidentifier: a letter or underscore, then letters, digits, marks or
// connector punctuation). Path separators, dots, percent signs and other
// punctuation can never appear.
func isItemID(id string) bool {
	if id == "" || len(id) > maxIDBytes || !utf8.ValidString(id) {
		return false
	}
	for i, r := range id {
		switch {
		case r == '_', unicode.IsLetter(r), unicode.Is(unicode.Nl, r):
		case i > 0 && (unicode.Is(unicode.Nd, r) || unicode.Is(unicode.Mn, r) ||
			unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Pc, r)):
		default:
			return false
		}
	}
	return true
}

// isCanonicalToolID accepts ids that Open WebUI's create endpoint stores
// unchanged (it lowercases ids), which deletion requires: ^[a-z_][a-z0-9_]*$.
func isCanonicalToolID(id string) bool {
	if id == "" || len(id) > maxIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c != '_' && (c < 'a' || c > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
