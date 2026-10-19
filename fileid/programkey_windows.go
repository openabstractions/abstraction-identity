package fileid

import "context"

// programFileKey is the file identity of path when no component of path is a
// junction or symbolic link: the fileid walk opens each component with
// FILE_OPEN_REPARSE_POINT and refuses a link (RefuseLinks). A running
// program's folder, or a parent folder, can be moved and replaced by a
// junction while its image is mapped, so a path that holds a link gives no
// key, and the subject compares by name.
func programFileKey(path string) (string, error) {
	id, err := Resolve(context.Background(), Self, path, Options{Links: RefuseLinks})
	if err != nil {
		return "", err
	}
	return id.Key(), nil
}
