//go:build linux

package listen

// codeCheckDeferred: Linux checks a program's detached signature after
// accept, for the one connection.
const codeCheckDeferred = true
