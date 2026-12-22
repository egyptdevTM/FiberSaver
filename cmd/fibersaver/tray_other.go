//go:build !windows

package main

import "fmt"

func runTray(_ string, _ bool, _ string) error {
	return fmt.Errorf("native tray UI requires Windows")
}
