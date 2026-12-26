package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	// Branch defaults to main.
	Branch string `json:"branch"`
	// Public allows anyone to read the repository without a token.
	Public bool `json:"public"`
	// DenyForcePush refuses a push that would drop commits from a branch.
	DenyForcePush bool `json:"deny_force_push"`
	// ObjectFormat defaults to sha256. Git cannot change it later or accept
	// pushes from a repository with a different format.
	ObjectFormat string `json:"object_format"`
}

var branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)

// HandleCreateRepo lets admins create a bare repository without replacing one.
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
	if request.ObjectFormat == "" {
		request.ObjectFormat = "sha256"
	}
	if request.ObjectFormat != "sha1" && request.ObjectFormat != "sha256" {
		http.Error(w, "the object format is sha1 or sha256", http.StatusBadRequest)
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
	slog.Info("created a repository", "repo", request.Name, "branch", request.Branch, "public", request.Public, "object_format", request.ObjectFormat, "token", token.Name)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]any{"name": request.Name, "path": "/" + request.Name + ".git", "branch": request.Branch, "public": request.Public, "object_format": request.ObjectFormat})
}

// createRepo renames the finished repository into place atomically.
func createRepo(r *http.Request, dir string, request newRepo) error {
	parent := filepath.Dir(dir)
	err := os.MkdirAll(parent, 0o755)
	if err != nil {
		return err
	}
	temp, err := hiddenName(parent, ".new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)

	ctx := r.Context()
	output, err := gitCommand(ctx, "", "check-ref-format", "--branch", request.Branch).CombinedOutput()
	if err != nil {
		return fmt.Errorf("check the branch: %v: %s", err, output)
	}
	// Skip sample hooks because nodes have no shell.
	output, err = gitCommand(ctx, "", "init", "--bare", "--quiet", "--template=", "--initial-branch="+request.Branch, "--object-format="+request.ObjectFormat, temp).CombinedOutput()
	if err != nil {
		return fmt.Errorf("git init: %v: %s", err, output)
	}
	settings := [][2]string{
		// Every object a push sends is checked as it arrives.
		{"receive.fsckObjects", "true"},
		// Finish maintenance before replying to the push.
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

// HandleDeleteRepo lets admins delete repositories without branches or tags.
func HandleDeleteRepo(w http.ResponseWriter, r *http.Request) {
	token, signedIn, ok := identify(w, r)
	if !ok {
		return
	}
	if !signedIn {
		challenge(w)
		return
	}
	if !token.Admin {
		http.Error(w, "this token may not delete repositories", http.StatusForbidden)
		return
	}
	name := r.PathValue("name")
	if !tokens.ValidRepo(name) {
		http.NotFound(w, r)
		return
	}
	noteRepo(r, name, "delete")
	dir := repoDir(name)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		http.NotFound(w, r)
		return
	}
	err = deleteEmptyRepo(r, dir)
	if errors.Is(err, errNotEmpty) {
		http.Error(w, name+" has branches or tags: only an empty repository can be deleted", http.StatusConflict)
		return
	}
	if err != nil {
		slog.Error("could not delete a repository", "repo", name, "error", err.Error())
		http.Error(w, "could not delete the repository", http.StatusInternalServerError)
		return
	}
	slog.Info("deleted an empty repository", "repo", name, "token", token.Name)
	w.WriteHeader(http.StatusNoContent)
}

// errNotEmpty is the error of deleting a repository with refs.
var errNotEmpty = errors.New("the repository has refs")

// deleteEmptyRepo hides the repository before checking refs to prevent concurrent
// pushes, restoring it if any refs exist.
func deleteEmptyRepo(r *http.Request, dir string) error {
	temp, err := hiddenName(filepath.Dir(dir), ".delete-")
	if err != nil {
		return err
	}
	err = os.Rename(dir, temp)
	if err != nil {
		return err
	}
	output, err := gitCommand(r.Context(), "", "--git-dir="+temp, "for-each-ref", "--count=1", "--format=%(refname)").Output()
	if err == nil && len(strings.TrimSpace(string(output))) == 0 {
		return os.RemoveAll(temp)
	}
	restoreErr := os.Rename(temp, dir)
	if restoreErr != nil {
		return fmt.Errorf("could not put %s back from %s: %w", dir, temp, restoreErr)
	}
	if err != nil {
		return fmt.Errorf("git for-each-ref: %w", err)
	}
	return errNotEmpty
}

func hiddenName(parent, prefix string) (string, error) {
	random := make([]byte, 8)
	_, err := rand.Read(random)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, prefix+hex.EncodeToString(random)), nil
}
