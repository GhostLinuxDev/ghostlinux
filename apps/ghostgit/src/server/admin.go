package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ghostlinuxdev/ghostlinux/apps/ghostgit/src/tokens"
)

// newRepo is the body of a request to create a repository.
type newRepo struct {
	Name string `json:"name"`
	// Branch is the default branch, which clones check out. It defaults to
	// main.
	Branch string `json:"branch"`
	// Public allows anyone to read the repository without a token.
	Public bool `json:"public"`
	// DenyForcePush refuses a push that would drop commits from a branch.
	DenyForcePush bool `json:"deny_force_push"`
}

// branchPattern is what a default branch's name may hold. git checks it
// again before it is used.
var branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)

// HandleCreateRepo creates an empty bare repository, for a token with the
// admin right. It never replaces one that exists.
func HandleCreateRepo(w http.ResponseWriter, r *http.Request) {
	token, signedIn, ok := identify(w, r)
	if !ok {
		return
	}
	if !signedIn {
		challenge(w)
		return
	}
	if !token.Admin {
		http.Error(w, "this token may not create repositories", http.StatusForbidden)
		return
	}
	var request newRepo
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&request)
	if err != nil {
		http.Error(w, "the body is not a repository: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !tokens.ValidRepo(request.Name) {
		http.Error(w, "a name has lower case letters, digits, - and _, and at most one /", http.StatusBadRequest)
		return
	}
	if request.Branch == "" {
		request.Branch = "main"
	}
	if !branchPattern.MatchString(request.Branch) || strings.Contains(request.Branch, "..") || strings.HasSuffix(request.Branch, ".lock") {
		http.Error(w, "the branch's name is not one git takes", http.StatusBadRequest)
		return
	}
	noteRepo(r, request.Name, "create")
	dir := repoDir(request.Name)
	_, err = os.Stat(dir)
	if err == nil {
		http.Error(w, request.Name+" exists", http.StatusConflict)
		return
	}
	err = createRepo(r, dir, request)
	if err != nil {
		slog.Error("could not create a repository", "repo", request.Name, "error", err.Error())
		http.Error(w, "could not create the repository", http.StatusInternalServerError)
		return
	}
	slog.Info("created a repository", "repo", request.Name, "branch", request.Branch, "public", request.Public, "token", token.Name)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{"name": request.Name, "path": "/" + request.Name + ".git", "branch": request.Branch, "public": request.Public})
}

// createRepo makes the repository in a hidden folder beside dir and renames
// it into place once it is set up, so that no request sees half of one.
func createRepo(r *http.Request, dir string, request newRepo) error {
	parent := filepath.Dir(dir)
	err := os.MkdirAll(parent, 0o755)
	if err != nil {
		return err
	}
	random := make([]byte, 8)
	_, err = rand.Read(random)
	if err != nil {
		return err
	}
	// A name starting with a dot is never a repository's.
	temp := filepath.Join(parent, ".new-"+hex.EncodeToString(random))
	defer os.RemoveAll(temp)

	ctx := r.Context()
	output, err := gitCommand(ctx, "", "check-ref-format", "--branch", request.Branch).CombinedOutput()
	if err != nil {
		return fmt.Errorf("check the branch: %v: %s", err, output)
	}
	// No template, so the repository has no sample hooks: a node has no
	// shell to run them.
	output, err = gitCommand(ctx, "", "init", "--bare", "--quiet", "--template=", "--initial-branch="+request.Branch, temp).CombinedOutput()
	if err != nil {
		return fmt.Errorf("git init: %v: %s", err, output)
	}
	settings := [][2]string{
		// Every object a push sends is checked as it arrives.
		{"receive.fsckObjects", "true"},
		// Maintenance after a push finishes before the push is answered,
		// rather than outliving the request.
		{"maintenance.autoDetach", "false"},
		{"receive.denyNonFastForwards", fmt.Sprint(request.DenyForcePush)},
	}
	for _, setting := range settings {
		output, err = gitCommand(ctx, "", "--git-dir="+temp, "config", setting[0], setting[1]).CombinedOutput()
		if err != nil {
			return fmt.Errorf("git config %s: %v: %s", setting[0], err, output)
		}
	}
	if request.Public {
		err = os.WriteFile(filepath.Join(temp, "git-daemon-export-ok"), nil, 0o644)
		if err != nil {
			return err
		}
	}
	return os.Rename(temp, dir)
}
