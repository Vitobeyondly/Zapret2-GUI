//go:build !windows

package main

import "os/exec"

func setup(cmd *exec.Cmd, raw string)     {}
func isAdmin() bool                       { return true }
func relaunchAdmin(exe string)            {}
func runWindow(url string) bool           { return false }
func shellOpen(target, args string) error { return nil }
func frameless(h uintptr)                 {}
func winCmd(a string)                     {}
func trayApply()                          {}
func singleInstance() bool                { return true }
func trayRemove()                         {}
func autostartSet(on bool) error          { return nil }
func startHidden() bool                   { return false }
