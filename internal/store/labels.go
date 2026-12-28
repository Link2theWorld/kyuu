package store

import (
	"context"
	"fmt"
)

// labelsMigrationVersion is outside the sequential range, like honeypotsMigrationVersion.
const labelsMigrationVersion = 1070

func init() {
	migrations = append(migrations, migration{
		version: labelsMigrationVersion,
		sql: `
CREATE TABLE IF NOT EXISTS asset_labels (
	kind     TEXT NOT NULL,
	asset    TEXT NOT NULL,
	name     TEXT NOT NULL DEFAULT '',
	provider TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (kind, asset)
);
`,
	})
}

// Kinds of labelled assets.
const (
	LabelServer = "server"
	LabelSite   = "site"
)

// AssetLabel is what a person says about a server or a site. An empty field leaves it to KYUU.
type AssetLabel struct {
	Kind     string
	Asset    string // the ID of the server or the domain
	Name     string
	Provider string // of the server
}

// SetAssetLabel stores what a person says about an asset. A label that says nothing is removed.
func (s *Store) SetAssetLabel(ctx context.Context, l AssetLabel) error {
	query, args := `INSERT OR REPLACE INTO asset_labels (kind, asset, name, provider) VALUES (?, ?, ?, ?)`, []any{l.Kind, l.Asset, l.Name, l.Provider}
	if l.Name == "" && l.Provider == "" {
		query, args = `DELETE FROM asset_labels WHERE kind = ? AND asset = ?`, args[:2]
	}
	if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("store: label %s: %w", l.Kind, err)
	}
	return nil
}

// AssetLabels returns the labels of one kind by asset.
func (s *Store) AssetLabels(ctx context.Context, kind string) (map[string]AssetLabel, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, asset, name, provider FROM asset_labels WHERE kind = ?`, kind)
	if err != nil {
		return nil, fmt.Errorf("store: list labels: %w", err)
	}
	defer rows.Close()
	out := make(map[string]AssetLabel)
	for rows.Next() {
		var l AssetLabel
		if err := rows.Scan(&l.Kind, &l.Asset, &l.Name, &l.Provider); err != nil {
			return nil, err
		}
		out[l.Asset] = l
	}
	return out, rows.Err()
}
