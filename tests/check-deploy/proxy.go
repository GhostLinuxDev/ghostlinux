package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Expect a dedicated UID and GID, no extra groups or privilege gains, and only
// proxy and TLS files.
const confinedProxy = "Proxy: running as UID 65533, GID 65533, groups [], no_new_privs 1, in a root of [etc proxy tls]"

const confinedManager = "Manager: running as UID 65532, GID 65532, groups [], no_new_privs 1, in a root of [etc manager store]"

// proxyReport matches each report, however the proxy was confined.
var proxyReport = regexp.MustCompile(`Proxy: running as [^\n]*`)

// Check every proxy start in the console history.
func expectConfinedProxy(console string) error {
	data, err := os.ReadFile(console)
	if err != nil {
		return err
	}
	if bytes.Contains(data, []byte("GoHost proxy: confine the proxy")) {
		return fmt.Errorf("GoHost failed to confine the proxy; see %s", filepath.Base(console))
	}

	if !bytes.Contains(data, []byte(confinedManager)) {
		return fmt.Errorf("missing manager confinement report in %s", filepath.Base(console))
	}
	reports := proxyReport.FindAll(data, -1)
	if len(reports) == 0 {
		return fmt.Errorf("the proxy did not report how it runs; see %s", filepath.Base(console))
	}
	for _, report := range reports {
		if string(bytes.TrimSpace(report)) != confinedProxy {
			return fmt.Errorf("the proxy reported %q, want %q", report, confinedProxy)
		}
	}
	return nil
}
