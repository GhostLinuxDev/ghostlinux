package bootdisk

import (
	"slices"
	"strings"
)

// Some hosts use the volume name as the space-padded SCSI page 0x80 serial.
func unitSerial(page []byte) (string, bool) {
	const header, pageCode = 4, 0x80
	if len(page) < header || page[1] != pageCode {
		return "", false
	}
	length := int(page[3])
	if length == 0 || header+length > len(page) {
		return "", false
	}
	serial := cleanIdentifier(page[header : header+length])
	return serial, serial != ""
}

// SCSI page 0x83 carries ASCII or UTF-8 vendor-specific names (type 0) and T10 IDs
// (type 1, skip the eight-byte vendor prefix). DigitalOcean supplies a type 0
// volume name instead of a serial.
func deviceNames(page []byte) []string {
	const header, pageCode = 4, 0x83
	if len(page) < header || page[1] != pageCode {
		return nil
	}
	end := min(header+(int(page[2])<<8|int(page[3])), len(page))
	var names []string
	for at := header; at+4 <= end; {
		codeSet, kind, length := page[at]&0x0f, page[at+1]&0x0f, int(page[at+3])
		id := page[at+4 : min(at+4+length, end)]
		at += 4 + length
		if codeSet != 2 && codeSet != 3 {
			continue
		}
		name := ""
		switch kind {
		case 0:
			name = cleanIdentifier(id)
		case 1:
			if len(id) > 8 {
				name = cleanIdentifier(id[8:])
			}
		}
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// cleanIdentifier trims the spaces and NULs that pad a SCSI identifier.
func cleanIdentifier(id []byte) string {
	return strings.TrimSpace(strings.TrimRight(string(id), "\x00"))
}
