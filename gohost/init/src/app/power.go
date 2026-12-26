//go:build linux

package app

import (
	"encoding/binary"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"
)

func watchPowerButton(shutdown func()) {
	const devices = "/run/dev"
	if err := syscall.Mount("devtmpfs", devices, "devtmpfs", syscall.MS_NOSUID|syscall.MS_NOEXEC, "mode=0700"); err != nil {
		log.Printf("GoHost init: mount power event devices: %v", err)
		return
	}
	events, err := filepath.Glob(devices + "/input/event*")
	if err != nil || len(events) == 0 {
		log.Print("GoHost init: no input event devices for ACPI shutdown")
		return
	}
	for _, path := range events {
		go readPowerEvents(path, shutdown)
	}
}

func readPowerEvents(path string, shutdown func()) {
	file, err := os.Open(path)
	if err != nil {
		log.Printf("GoHost init: open %s: %v", path, err)
		return
	}
	defer file.Close()

	// Linux x86-64 input_event contains two 64-bit timestamp fields,
	// a 16-bit type, a 16-bit code, and a 32-bit value.
	const evKey, keyPower, pressed = 1, 116, 1
	var event [24]byte
	for {
		if _, err := io.ReadFull(file, event[:]); err != nil {
			log.Printf("GoHost init: read %s: %v", path, err)
			return
		}
		if binary.LittleEndian.Uint16(event[16:18]) == evKey &&
			binary.LittleEndian.Uint16(event[18:20]) == keyPower &&
			binary.LittleEndian.Uint32(event[20:24]) == pressed {
			log.Print("GoHost init: ACPI power button pressed")
			shutdown()
			return
		}
	}
}
