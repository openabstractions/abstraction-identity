// Package noreplace moves files and directories to free names. Windows
// uses MoveFileEx with zero flags. Linux and macOS use exclusive rename,
// with a file-only hard-link fallback where the filesystem refuses the flag.
//
// The move selects its source by name. Callers own any checks on the object
// or its parents, and any flush after publication. If the fallback creates
// the link but cannot remove the source name, both names remain and the
// caller must inspect them before retrying or rolling back.
package noreplace
