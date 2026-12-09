//go:build ignore

package main

import (
	"errors"
	"os"
)

// openPTY reports that Windows has no pseudo-terminal device; the step
// checks the console calls against a pipe only.
func openPTY() (*os.File, *os.File, string, error) {
	return nil, nil, "", errors.New("no pty on windows")
}

func setWinsize(*os.File, uint16, uint16) error { return errors.New("no pty on windows") }

func termState(*os.File) string { return "error" }
