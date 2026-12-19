package release

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A Version is a release's version, YYYY.MM.N, such as 2026.04.3, the third
// release of April 2026. Versions compare as numbers: year, then month, then
// N, never as text. From 2027 N has at least two digits, as in 2027.01.03, so
// that lists sorted as text are in order too.
type Version struct {
	Year  int
	Month int
	N     int
}

// ParseVersion reads a version written YYYY.MM.N: a four-digit year, a
// two-digit month and N from 1, padded to two digits from 2027 and with no
// leading zeros before. Only the form String writes is read, so a version has
// one name. Its Git tag, such as r2026.04.3, is refused: everything but the tag
// writes it without the r.
func ParseVersion(text string) (Version, error) {
	invalid := fmt.Errorf("invalid release version %q: want YYYY.MM.N", text)
	parts := strings.Split(text, ".")
	if len(parts) != 3 || len(parts[0]) != 4 || len(parts[1]) != 2 {
		return Version{}, invalid
	}
	year, err := digits(parts[0])
	if err != nil || year < 1000 {
		return Version{}, invalid
	}
	month, err := digits(parts[1])
	if err != nil || month < 1 || month > 12 {
		return Version{}, invalid
	}
	n, err := digits(parts[2])
	if err != nil || n < 1 {
		return Version{}, invalid
	}
	version := Version{Year: year, Month: month, N: n}
	if version.String() != text {
		return Version{}, fmt.Errorf("invalid release version %q: want %s", text, version)
	}
	return version, nil
}

// digits reads a number written only in the digits 0 to 9, so that no sign
// or space is taken.
func digits(text string) (int, error) {
	if text == "" || len(text) > 9 {
		return 0, errors.New("not a number")
	}
	for _, c := range text {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
	}
	return strconv.Atoi(text)
}

// IsZero reports whether v is no version.
func (v Version) IsZero() bool { return v == Version{} }

// paddedFrom is the first year whose versions pad N to two digits. Releases
// before it keep the names they were tagged and signed with.
const paddedFrom = 2027

// String returns the version as YYYY.MM.N, with N padded to two digits from
// 2027.
func (v Version) String() string {
	if v.Year >= paddedFrom {
		return fmt.Sprintf("%04d.%02d.%02d", v.Year, v.Month, v.N)
	}
	return fmt.Sprintf("%04d.%02d.%d", v.Year, v.Month, v.N)
}

// Tag returns the version's Git tag, such as r2026.04.3.
func (v Version) Tag() string { return "r" + v.String() }

// Compare returns -1 if v is older than other, 0 if they are the same and +1
// if v is newer.
func (v Version) Compare(other Version) int {
	return cmp.Or(cmp.Compare(v.Year, other.Year), cmp.Compare(v.Month, other.Month), cmp.Compare(v.N, other.N))
}

// MarshalText writes the version as YYYY.MM.N.
func (v Version) MarshalText() ([]byte, error) {
	if v.IsZero() {
		return nil, errors.New("no release version")
	}
	return []byte(v.String()), nil
}

// UnmarshalText reads a version written YYYY.MM.N.
func (v *Version) UnmarshalText(text []byte) error {
	version, err := ParseVersion(string(text))
	if err != nil {
		return err
	}
	*v = version
	return nil
}

// compareGhost compares two versions of ghost, written vMAJOR.MINOR.PATCH,
// as numbers.
func compareGhost(a, b string) (int, error) {
	x, err := parseGhost(a)
	if err != nil {
		return 0, err
	}
	y, err := parseGhost(b)
	if err != nil {
		return 0, err
	}
	for i := range x {
		c := cmp.Compare(x[i], y[i])
		if c != 0 {
			return c, nil
		}
	}
	return 0, nil
}

// parseGhost reads a version of ghost written vMAJOR.MINOR.PATCH, with no
// leading zeros and no pre-release or build suffix.
func parseGhost(text string) ([3]int, error) {
	invalid := fmt.Errorf("invalid ghost version %q: want vMAJOR.MINOR.PATCH", text)
	numbers, found := strings.CutPrefix(text, "v")
	if !found {
		return [3]int{}, invalid
	}
	parts := strings.Split(numbers, ".")
	if len(parts) != 3 {
		return [3]int{}, invalid
	}
	var version [3]int
	for i, part := range parts {
		n, err := digits(part)
		if err != nil || (len(part) > 1 && part[0] == '0') {
			return [3]int{}, invalid
		}
		version[i] = n
	}
	return version, nil
}
