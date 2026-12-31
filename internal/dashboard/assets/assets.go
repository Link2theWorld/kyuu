// Package assets holds the files of the web console. Messages take their wording from the copy tables here too, see
// internal/wording.
package assets

import "embed"

//go:embed *.css *.js *.png providers/*.png providers/*.svg levels/*.css levels/*.js levels/art/*.webp
var FS embed.FS
