package main

import "embed"

// The pages package selects which embedded files to serve.
//
//go:embed assets public src/pages/views
var files embed.FS
