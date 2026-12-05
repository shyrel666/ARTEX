//go:build windows

package evidence

// syncDir is a no-op on Windows because calling Sync (FlushFileBuffers) on a
// directory handle opened via os.Open returns ERROR_ACCESS_DENIED. The blob
// file itself is already flushed with f.Sync() before the atomic rename.
func syncDir(_ string) error {
	return nil
}
