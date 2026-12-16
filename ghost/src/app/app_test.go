package app

import "testing"

func TestLogsOutput(t *testing.T) {
	for command, want := range map[string]bool{"deploy": true, "status": true, "enrol": true, "build": false, "passphrase": false} {
		if logsOutput(command) != want {
			t.Errorf("%s: logged %v, want %v", command, !want, want)
		}
	}
}
