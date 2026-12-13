// Package assets holds the site's images, embedded in the app.
package assets

import (
	_ "embed"
)

// Ghost is the site's ghost, shown on the home page.
//
//go:embed ghost.svg
var Ghost []byte

// Favicon is the icon browsers show for the site.
//
//go:embed favicon.svg
var Favicon []byte
