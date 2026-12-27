//go:build windows

package main

func maybeReexecUpdate(destFlag string, updateArgs []string) (ran bool, exitCode int) {
	return false, 0
}
