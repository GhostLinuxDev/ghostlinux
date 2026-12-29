package fixture

import (
	"bytes"
	"compress/gzip"
	"fmt"
)

// FileArchive packages a single file for appending to a Linux initramfs.
func FileArchive(path string, fileMode uint32, contents []byte) ([]byte, error) {
	var archive bytes.Buffer
	entry := func(name string, mode uint32, data []byte) {
		links := 0
		if name != "TRAILER!!!" {
			links = 1
		}
		// newc fields are inode, mode, UID, GID, links, time, size, device
		// and rdev pairs, NUL-inclusive name length and unused checksum.
		fmt.Fprintf(&archive, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			0, mode, 0, 0, links, 0, len(data), 0, 0, 0, 0, len(name)+1, 0)
		archive.WriteString(name)
		archive.WriteByte(0)
		// The header with its name, and the data, each end on 4 bytes.
		for archive.Len()%4 != 0 {
			archive.WriteByte(0)
		}
		archive.Write(data)
		for archive.Len()%4 != 0 {
			archive.WriteByte(0)
		}
	}
	entry(path, fileMode, contents)
	entry("TRAILER!!!", 0, nil)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, err := writer.Write(archive.Bytes())
	if err != nil {
		return nil, err
	}
	err = writer.Close()
	if err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}
