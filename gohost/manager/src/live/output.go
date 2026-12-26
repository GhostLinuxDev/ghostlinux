package live

import (
	"encoding/json"
	"strings"
)

// maxOutput keeps an event within the collector's size limit.
const maxOutput = 900

// Keep the tail of the output where crash details usually appear.
func withOutput(attributes map[string]json.RawMessage, lines []string) map[string]json.RawMessage {
	if len(lines) == 0 {
		return attributes
	}
	output := strings.ToValidUTF8(strings.Join(lines, "\n"), "?")
	if len(output) > maxOutput {
		output = strings.ToValidUTF8(output[len(output)-maxOutput:], "")
	}
	// Encoding a string cannot fail.
	data, _ := json.Marshal(output)
	if attributes == nil {
		attributes = map[string]json.RawMessage{}
	}
	attributes["output"] = data
	return attributes
}
