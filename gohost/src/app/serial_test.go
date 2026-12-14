package app

import "testing"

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
