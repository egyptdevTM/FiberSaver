//go:build !dev

package main

import (
	"flag"

	"github.com/egyptdevTM/FiberSaver/internal/ipc"
)

const isDevBuild = false

func devVersionSuffix() string { return "" }

func devETWSessionName() string { return "" }

func registerDevServiceFlags(_ *flag.FlagSet) *bool {
	off := false
	return &off
}

func applyDevConfigDefaults(_ any) {}

func initDevLogger(_ string, _ bool) func() {
	return func() {}
}

func initDevTrayLogger() func() {
	return func() {}
}

func devLogEvent(_, _, _ string, _ map[string]any) {}

func devLogTrayStatus(_ *ipc.StatusPayload, _ error) {}

func runDevLogCommand(_ []string) (handled bool, code int) {
	return false, 0
}
