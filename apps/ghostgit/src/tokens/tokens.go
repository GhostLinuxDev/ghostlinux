// Package tokens reads ghostgit's accounts: tokens sent as the password of
// HTTP Basic, each held in the app's config as one line,
//
//	GIT_TOKEN_<name>=sha256:<hex>:push=*:read=website,tools:expires=2027-12-31:admin
//
// with the SHA-256 hash of the token, never the token itself. read and push
// take repository names, or * for all, and push includes read. admin allows
// creating repositories. expires is the last day, in UTC, the token works.
// The name after GIT_TOKEN_ names the token in logs.
package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Prefix starts the name of each config line that holds a token.
const Prefix = "GIT_TOKEN_"

// Token is one account.
type Token struct {
	Name  string
	hash  [sha256.Size]byte
	Read  []string
	Push  []string
	Admin bool
	// Expires is the first moment the token no longer works, or zero.
	Expires time.Time
}

// namePattern is what a token's name may hold: it is part of a variable's
// name, and appears in logs.
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

// repoPattern is what a repository named in a right may hold, as well as *.
var repoPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(/[a-z0-9][a-z0-9_-]*)?$`)

// Parse reads the tokens among config's names and values, and returns an
// error naming the first line it can't read. Other names are ignored.
func Parse(config map[string]string) ([]Token, error) {
	var names []string
	for name := range config {
		if strings.HasPrefix(name, Prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var tokens []Token
	for _, name := range names {
		token, err := parseLine(strings.TrimPrefix(name, Prefix), config[name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		tokens = append(tokens, token)
	}
	return tokens, nil
}

func parseLine(name, value string) (Token, error) {
	token := Token{Name: name}
	if !namePattern.MatchString(name) {
		return token, errors.New("a token's name has only letters, digits and underscores")
	}
	fields := strings.Split(value, ":")
	if len(fields) < 2 || fields[0] != "sha256" {
		return token, errors.New("the value starts sha256:<hex>")
	}
	hash, err := hex.DecodeString(fields[1])
	if err != nil || len(hash) != sha256.Size {
		return token, errors.New("the hash is not 64 hexadecimal digits")
	}
	copy(token.hash[:], hash)
	for _, field := range fields[2:] {
		key, list, _ := strings.Cut(field, "=")
		switch key {
		case "read", "push":
			repos := strings.Split(list, ",")
			for _, repo := range repos {
				if repo != "*" && !repoPattern.MatchString(repo) {
					return token, fmt.Errorf("%q is not a repository name", repo)
				}
			}
			if key == "read" {
				token.Read = append(token.Read, repos...)
			} else {
				token.Push = append(token.Push, repos...)
			}
		case "expires":
			day, err := time.Parse(time.DateOnly, list)
			if err != nil {
				return token, fmt.Errorf("expires is a date such as 2027-12-31: %w", err)
			}
			token.Expires = day.AddDate(0, 0, 1)
		case "admin":
			if list != "" {
				return token, errors.New("admin takes no value")
			}
			token.Admin = true
		default:
			return token, fmt.Errorf("%q is not read=, push=, expires= or admin", field)
		}
	}
	return token, nil
}

// Find returns the token whose hash is that of secret, if one is there and
// has not expired at now. It compares every hash in constant time.
//
// A secret is 256 random bits from New, not a password someone chose, so it
// cannot be guessed from its hash and needs no slow one such as argon2.
func Find(tokens []Token, secret string, now time.Time) (Token, bool) {
	hash := sha256.Sum256([]byte(secret))
	found := -1
	for i := range tokens {
		if subtle.ConstantTimeCompare(hash[:], tokens[i].hash[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return Token{}, false
	}
	token := tokens[found]
	if !token.Expires.IsZero() && !now.Before(token.Expires) {
		return Token{}, false
	}
	return token, true
}

// CanRead reports whether the token may clone and fetch repo.
func (t Token) CanRead(repo string) bool {
	return allows(t.Read, repo) || allows(t.Push, repo)
}

// CanPush reports whether the token may push to repo.
func (t Token) CanPush(repo string) bool {
	return allows(t.Push, repo)
}

func allows(repos []string, repo string) bool {
	return slices.Contains(repos, "*") || slices.Contains(repos, repo)
}

// New makes a random 256-bit token and returns it with the config line that
// holds its hash, for name and rights such as "push=*".
func New(name, rights string) (secret, line string, err error) {
	random := make([]byte, 32)
	_, err = rand.Read(random)
	if err != nil {
		return "", "", err
	}
	secret = "ggt_" + base64.RawURLEncoding.EncodeToString(random)
	hash := sha256.Sum256([]byte(secret))
	value := "sha256:" + hex.EncodeToString(hash[:])
	if rights != "" {
		value += ":" + rights
	}
	_, err = parseLine(name, value)
	if err != nil {
		return "", "", err
	}
	return secret, Prefix + name + "=" + value, nil
}

// ValidRepo reports whether name is a repository's name: lower case letters,
// digits, - and _, with at most one / for one level of folders. Nothing else
// reaches git as a path.
func ValidRepo(name string) bool {
	return len(name) <= 100 && repoPattern.MatchString(name)
}
