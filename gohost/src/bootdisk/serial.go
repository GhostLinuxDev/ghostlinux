package bootdisk

import (
	"slices"
	"strings"
)

// unitSerial returns the serial number in a SCSI disk's answer to an inquiry
// for its Unit Serial Number page, 0x80: a header of four bytes, whose last
// is the serial's length, then the serial in ASCII, padded with spaces. Some
// hosts give an attached volume its name as its serial.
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

// deviceNames returns the names in a SCSI disk's answer to an inquiry for
// its Device Identification page, 0x83: a header of four bytes, whose last
// two are the length of what follows, then designators, each a header of
// four bytes, whose last is the designator's length. A name is a designator
// in ASCII or UTF-8 that is vendor specific, of type 0, or a T10 vendor ID,
// of type 1, less its vendor's eight bytes. DigitalOcean answers no inquiry
// for a serial number, and gives a volume's name here, as a vendor-specific
// designator: Ubuntu calls the disk of volume-ghost
// /dev/disk/by-id/scsi-0DO_Volume_volume-ghost, where the 0 is its type.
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
