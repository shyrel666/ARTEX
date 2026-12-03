package db

import (
	"errors"
	"testing"
)

func checkDBCleanup(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("database test cleanup: %v", err)
	}
}

func execDBCleanup(t *testing.T, d *DB, query string, args ...any) {
	t.Helper()
	_, err := d.Exec(query, args...)
	checkDBCleanup(t, err)
}

// Some tests explicitly delete the profile under test. The cleanup still
// removes it when an earlier assertion fails.
func deleteCleanupProfile(t *testing.T, d *DB, id int64) {
	t.Helper()
	if err := d.DeleteProfile(id); !errors.Is(err, ErrLLMProfileNotFound) {
		checkDBCleanup(t, err)
	}
}
