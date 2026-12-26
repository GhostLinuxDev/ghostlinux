// Package terminal makes text from an app safe to show in a terminal.
package terminal

import (
	"strings"
	"unicode"
)

// Clean strips terminal controls except tabs from untrusted output.
func Clean(line string) string {
	return strings.Map(func(r rune) rune {
		if r != '\t' && unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(line, "?"))
}
