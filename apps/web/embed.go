package main

import "embed"

// files holds the site's pages and static files, built into the app. The
// pages package lists those it serves, and at which path.
//
//go:embed assets public src/pages/views
var files embed.FS
