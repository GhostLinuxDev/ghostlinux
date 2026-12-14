package app

import "strings"

// unitSerial returns the serial number in a SCSI disk's answer to an inquiry
// for its Unit Serial Number page, 0x80: a header of four bytes, whose last
// is the serial's length, then the serial in ASCII, padded with spaces. A
// host gives an attached volume its name as its serial: DigitalOcean's
// volume-ghost is the serial of the disk Ubuntu calls
// /dev/disk/by-id/scsi-0DO_Volume_volume-ghost.
func unitSerial(page []byte) (string, bool) {
	const header, pageCode = 4, 0x80
	if len(page) < header || page[1] != pageCode {
		return "", false
	}
	length := int(page[3])
	if length == 0 || header+length > len(page) {
		return "", false
	}
	serial := strings.TrimSpace(strings.TrimRight(string(page[header:header+length]), "\x00"))
	return serial, serial != ""
}
