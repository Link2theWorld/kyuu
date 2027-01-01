package dashboard

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Link2theWorld/kyuu/internal/store"
)

const maxLabelRunes = 40

// addLabels fills in what a person calls the servers and sites, and at which provider each server is. A choice of the
// person comes first, then the names of the server, then the reverse DNS of its address.
func (s *Server) addLabels(ctx context.Context, h *HomeResponse, addresses map[string]string) error {
	servers, err := s.cfg.Store.AssetLabels(ctx, store.LabelServer)
	if err != nil {
		return err
	}
	sites, err := s.cfg.Store.AssetLabels(ctx, store.LabelSite)
	if err != nil {
		return err
	}
	for i := range h.Servers {
		x := &h.Servers[i]
		l := servers[x.ID]
		x.Name, x.ProviderSet = l.Name, l.Provider != ""
		x.Address = escapeUntrustedField(addresses[x.ID], 64)
		x.Provider = firstNonEmpty(l.Provider, providerIn(l.Name), providerIn(x.ID))
		if x.Provider == "" && !h.Sample {
			x.Provider = s.providerOf(addresses[x.ID])
		}
	}
	for i := range h.Sites {
		x := &h.Sites[i]
		x.Name, x.Picture = sites[x.ID].Name, s.pictureTaken(x.ID)
	}
	return nil
}

// handleAPILabel names a server or a site, POST /api/v1/labels.
func (s *Server) handleAPILabel(w http.ResponseWriter, r *http.Request) {
	if !s.allowMutation(w, r) {
		return
	}
	var req struct {
		Kind     string `json:"kind"`
		ID       string `json:"id"`
		Name     string `json:"name"`
		Provider string `json:"provider"`
	}
	if err := decodeOptionalJSONBody(w, r, &req); err != nil {
		s.writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := requestAuditActor(r)
	home, err := s.buildHome(r.Context(), actor)
	if err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, s.bundle.msg(KeyErrorLoadFailed))
		return
	}
	label := store.AssetLabel{Kind: req.Kind, Asset: req.ID, Name: strings.Join(strings.Fields(req.Name), " "), Provider: req.Provider}
	if err := checkLabel(&label, home); err != nil {
		s.writeCodedError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.recordConsoleLedger("dashboard.asset.label", label.Kind+" "+label.Asset, actor, map[string]string{"name": label.Name, "provider": label.Provider}); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "Audit ledger write failed")
		return
	}
	if err := s.cfg.Store.SetAssetLabel(r.Context(), label); err != nil {
		s.writeJSONError(w, http.StatusInternalServerError, "The name was not saved")
		return
	}
	s.writeHomeAfterChange(w, r)
}

// checkLabel refuses a name that another asset of the kind has: a person approves actions on a server by its name.
func checkLabel(l *store.AssetLabel, home HomeResponse) error {
	type asset struct{ id, name string }
	var all []asset
	switch l.Kind {
	case store.LabelServer:
		for _, x := range home.Servers {
			all = append(all, asset{x.ID, x.Name})
		}
		if l.Provider != "" && !knownProvider(l.Provider) {
			return errors.New("unknown provider")
		}
	case store.LabelSite:
		for _, x := range home.Sites {
			all = append(all, asset{x.ID, x.Name})
		}
		l.Provider = ""
	}
	if !slices.ContainsFunc(all, func(x asset) bool { return x.id == l.Asset }) {
		return errors.New("unknown server or site")
	}
	if l.Name == l.Asset {
		l.Name = ""
	}
	if l.Name == "" {
		return nil
	}
	odd := strings.ContainsFunc(l.Name, func(r rune) bool { return !unicode.IsPrint(r) }) || escapeUntrustedField(l.Name, 2*maxLabelRunes) != l.Name
	if odd || utf8.RuneCountInString(l.Name) > maxLabelRunes {
		return &CodedError{Code: CodeBadLabel, Err: errors.New("the name is too long or has characters that KYUU does not take")}
	}
	if slices.ContainsFunc(all, func(x asset) bool {
		return x.id != l.Asset && (strings.EqualFold(x.id, l.Name) || strings.EqualFold(x.name, l.Name))
	}) {
		return &CodedError{Code: CodeNameTaken, Err: errors.New("another one has this name")}
	}
	return nil
}
