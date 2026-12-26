package bootdisk

import (
	"slices"
	"testing"
)

// designator is one designator of a Device Identification page.
func designator(codeSet, kind byte, id string) []byte {
	return append([]byte{codeSet, kind, 0, byte(len(id))}, id...)
}

// identificationPage is a Device Identification page of the designators.
func identificationPage(designators ...[]byte) []byte {
	body := slices.Concat(designators...)
	return append([]byte{0, 0x83, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestUnitSerial(t *testing.T) {
	page := func(code byte, serial string) []byte {
		return append([]byte{0, code, 0, byte(len(serial))}, serial...)
	}
	for _, test := range []struct {
		name string
		page []byte
		want string
	}{
		{"a volume's name", page(0x80, "volume-ghost"), "volume-ghost"},
		{"padded with spaces", page(0x80, "  volume-ghost    "), "volume-ghost"},
		{"with room left in the buffer", append(page(0x80, "volume-ghost"), make([]byte, 40)...), "volume-ghost"},
		{"another page", page(0x83, "volume-ghost"), ""},
		{"no serial", page(0x80, ""), ""},
		{"only spaces", page(0x80, "    "), ""},
		{"a length past the answer", []byte{0, 0x80, 0, 200, 'v', 'o'}, ""},
		{"too short", []byte{0, 0x80}, ""},
	} {
		got, ok := unitSerial(test.page)
		if got != test.want || ok != (test.want != "") {
			t.Errorf("%s: got %q, %v; want %q", test.name, got, ok, test.want)
		}
	}
}

func TestDeviceNames(t *testing.T) {
	tests := []struct {
		name string
		page []byte
		want []string
	}{
		{"DigitalOcean's vendor-specific name", identificationPage(designator(2, 0, "volume-ghost")), []string{"volume-ghost"}},
		{"a T10 vendor ID", identificationPage(designator(2, 1, "DO      volume-ghost")), []string{"volume-ghost"}},
		{"a binary NAA beside the name", identificationPage(designator(1, 3, "\x60\x01\x02\x03\x04\x05\x06\x07"), designator(2, 0, "volume-ghost")), []string{"volume-ghost"}},
		{"the same name twice", identificationPage(designator(2, 0, "volume-ghost"), designator(3, 0, "volume-ghost ")), []string{"volume-ghost"}},
		{"a T10 vendor ID that is only a vendor", identificationPage(designator(2, 1, "DO      ")), nil},
		{"a designator longer than the page", append([]byte{0, 0x83, 0, 8}, 2, 0, 0, 200, 'a', 'b', 'c', 'd'), []string{"abcd"}},
		{"another page", append([]byte{0, 0x80, 0, 4}, "abcd"...), nil},
		{"too short", []byte{0, 0x83}, nil},
	}
	for _, test := range tests {
		got := deviceNames(test.page)
		if !slices.Equal(got, test.want) {
			t.Errorf("%s: got %q, want %q", test.name, got, test.want)
		}
	}
}
