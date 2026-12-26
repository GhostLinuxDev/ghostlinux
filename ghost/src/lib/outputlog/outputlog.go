// Package outputlog records ghost command output in the app folder.
package outputlog

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AppFolder may contain node logs and should stay out of Git.
func AppFolder(dir string) string {
	return filepath.Join(dir, "build", "log")
}

// Log mirrors terminal output to a file. Its zero value disables copying.
type Log struct {
	file           *os.File
	stdout, stderr *os.File
	copies         sync.WaitGroup
}

// Start mirrors stdout and stderr to a fresh ghost-<command>.log, excluding
// passphrase prompts. Log failures only warn.
func (l *Log) Start(folder string, args []string) {
	err := l.open(folder, args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ghost: keeping no log of this command:", err)
	}
}

func (l *Log) open(folder string, args []string) error {
	err := os.MkdirAll(folder, 0700)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(folder, "ghost-"+args[0]+".log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(file, "ghost %s, at %s\n", strings.Join(args, " "), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		file.Close()
		return err
	}
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		file.Close()
		return err
	}
	errRead, errWrite, err := os.Pipe()
	if err != nil {
		file.Close()
		outRead.Close()
		outWrite.Close()
		return err
	}
	l.file, l.stdout, l.stderr = file, os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outWrite, errWrite
	l.copy(outRead, l.stdout)
	l.copy(errRead, l.stderr)
	return nil
}

// copy writes all that is read from a pipe to the terminal and to the file.
func (l *Log) copy(from *os.File, terminal *os.File) {
	l.copies.Add(1)
	go func() {
		defer l.copies.Done()
		defer from.Close()
		// The terminal comes first, so that a full disk loses only the log.
		buffer := make([]byte, 32<<10)
		for {
			n, err := from.Read(buffer)
			if n > 0 {
				terminal.Write(buffer[:n])
				l.file.Write(buffer[:n])
			}
			if err != nil {
				if err != io.EOF {
					fmt.Fprintln(terminal, "ghost: stopped keeping a log:", err)
				}
				return
			}
		}
	}()
}

// Stop restores terminal output and waits for the log to drain.
func (l *Log) Stop() {
	if l.file == nil {
		return
	}
	outWrite, errWrite := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = l.stdout, l.stderr
	outWrite.Close()
	errWrite.Close()
	l.copies.Wait()
	l.file.Close()
	l.file = nil
}
