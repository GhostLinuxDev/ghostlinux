// Package github uses gh to fetch CI artifacts and manage GitHub releases.
package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// releaseWorkflow is the workflow that builds a release's files in CI.
const releaseWorkflow = "release-hashes.yml"

// Project is the GitHub repository for ghost upgrade --release.
const Project = "GhostLinuxDev/ghostlinux"

// ChannelsRelease is the fixed release that holds the channel files.
const ChannelsRelease = "channels"

// Releases uses Repo or the Git remote gh finds in Dir.
type Releases struct {
	Dir, Repo string
}

func (g Releases) gh(args ...string) (string, error) {
	if g.Repo != "" {
		args = append(args, "--repo", g.Repo)
	}
	cmd := exec.Command("gh", args...)
	cmd.Dir = g.Dir
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if errors.Is(err, exec.ErrNotFound) {
		return "", errors.New("ghost release needs gh, GitHub's command line tool, signed in to the project's repository")
	}
	if err != nil {
		return stdout.String(), fmt.Errorf("gh %s %s: %w: %s", args[0], args[1], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// CIRelease fetches release/ and log/release-hashes.log for a tag and commit.
func (g Releases) CIRelease(tag, commit, dir string) error {
	output, err := g.gh("run", "list", "--workflow", releaseWorkflow, "--branch", tag, "--limit", "20",
		"--json", "databaseId,headSha,status,conclusion")
	if err != nil {
		return err
	}
	var runs []struct {
		ID         int64  `json:"databaseId"`
		HeadSHA    string `json:"headSha"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
	}
	err = json.Unmarshal([]byte(output), &runs)
	if err != nil {
		return fmt.Errorf("gh run list: %w", err)
	}
	waiting := false
	for _, run := range runs {
		if run.HeadSHA != commit {
			continue
		}
		if run.Status != "completed" {
			waiting = true
			continue
		}
		if run.Conclusion != "success" {
			continue
		}
		_, err = g.gh("run", "download", fmt.Sprint(run.ID), "--name", "release-"+tag, "--dir", dir)
		return err
	}
	if waiting {
		return fmt.Errorf("CI is still building %s; try again when its %s run has finished", tag, releaseWorkflow)
	}
	return fmt.Errorf("CI has no successful %s run for %s; push the tag and wait for it", releaseWorkflow, tag)
}

// Download returns false if the release or file is missing.
func (g Releases) Download(tag, name, dir string) (bool, error) {
	_, err := g.gh("release", "download", tag, "--pattern", name, "--dir", dir, "--clobber")
	if err != nil {
		message := err.Error()
		if strings.Contains(message, "release not found") || strings.Contains(message, "no assets") {
			return false, nil
		}
		return false, err
	}
	_, err = os.Stat(filepath.Join(dir, name))
	return err == nil, nil
}

// Publish creates missing releases and replaces assets only with replace.
func (g Releases) Publish(tag string, files []string, replace bool) error {
	_, err := g.gh("release", "view", tag, "--json", "tagName")
	if err != nil && !strings.Contains(err.Error(), "release not found") {
		return err
	}
	if err != nil {
		args := []string{"release", "create", tag, "--title", tag}
		if tag == ChannelsRelease {
			// Channel releases never become latest.
			args = append(args, "--notes", "The channel files, each naming the release its channel points at, signed.", "--latest=false")
		} else {
			args = append(args, "--verify-tag", "--notes", "Ghost Linux "+strings.TrimPrefix(tag, "r")+": the kernel and GoHost. ghost upgrade --release checks each file against the signed manifest.json.")
		}
		_, err = g.gh(args...)
		if err != nil {
			return err
		}
	}
	args := append([]string{"release", "upload", tag}, files...)
	if replace {
		args = append(args, "--clobber")
	}
	_, err = g.gh(args...)
	return err
}
