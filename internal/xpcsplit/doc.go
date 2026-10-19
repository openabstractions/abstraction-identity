// Package xpcsplit is a macOS test fixture: an XPC server whose bootstrap
// replies come from one process and whose session replies come from another.
// The identity tests use it to show that a client confirmed to one server
// process instance refuses a session reply from another pid (ID-M8).
package xpcsplit
