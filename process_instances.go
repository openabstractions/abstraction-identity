package identity

import "context"

// ProcessInstancesOfImage lists the processes of this process's account and
// desktop session that run the image file at path, or the image file whose
// file key (fileid.FileID.Key) is key when key is not empty. Each entry is a
// process instance: PID and creation time on Windows.
//
// found holds every process that was read and matches. A process of the
// image's file name that could not be read is left out of found, and err
// names it; found and err are then both set. A nil found with a non-nil
// err means the listing itself failed or this platform cannot list
// processes yet: the set is not known, which never means it is empty.
func ProcessInstancesOfImage(ctx context.Context, path string, key string) (found []Process, err error) {
	return processInstancesOfImage(ctx, path, key)
}
