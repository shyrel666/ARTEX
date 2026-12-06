package server

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

func TestArchiveJournalRejectsMaliciousStageResume(t *testing.T) {
	cases := []struct {
		name    string
		journal func(dataDir, victim string) archiveStageJournal
	}{
		{
			name: "relative_dotdot_slash",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: filepath.Join(dataDir, "tasks", "42"), Relative: "files/../../escaped"},
					},
				}
			},
		},
		{
			name: "relative_dotdot_backslash",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: filepath.Join(dataDir, "tasks", "42"), Relative: `files\..\..\escaped`},
					},
				}
			},
		},
		{
			name: "relative_absolute_path",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: filepath.Join(dataDir, "tasks", "42"), Relative: filepath.Join(dataDir, "escaped")},
					},
				}
			},
		},
		{
			name: "relative_outside_files_prefix",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: filepath.Join(dataDir, "tasks", "42"), Relative: "other/tasks/42"},
					},
				}
			},
		},
		{
			name: "source_outside_data_dir",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: victim, Relative: filepath.Join("files", "tasks", "42")},
					},
				}
			},
		},
		{
			name: "source_other_task",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{Source: filepath.Join(dataDir, "tasks", "99"), Relative: filepath.Join("files", "tasks", "42")},
					},
				}
			},
		},
		{
			name: "source_wrong_exploration_transcript",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "42",
					Moves: []archiveFileMove{
						{
							Source:   filepath.Join(dataDir, "transcripts", "exp999-secret.jsonl"),
							Relative: filepath.Join("files", "transcripts", "exp999-secret.jsonl"),
						},
					},
				}
			},
		},
		{
			name: "archive_id_mismatch",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 999,
					TaskID:    "42",
				}
			},
		},
		{
			name: "task_id_traversal",
			journal: func(dataDir, victim string) archiveStageJournal {
				return archiveStageJournal{
					ArchiveID: 5,
					TaskID:    "../42",
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dataDir := filepath.Join(parent, "data")
			victim := filepath.Join(parent, "victim.txt")
			if err := os.WriteFile(victim, []byte("keep-victim"), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{
				filepath.Join(dataDir, "tasks", "42", "ok.txt"),
				filepath.Join(dataDir, "tasks", "99", "other.txt"),
				filepath.Join(dataDir, "transcripts", "exp999-secret.jsonl"),
			} {
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "5")
			if err := os.MkdirAll(stageRoot, 0o700); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(tc.journal(dataDir, victim))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}

			if _, err := stageTaskArchiveFiles(dataDir, 5, "42", 73); err == nil {
				t.Fatalf("expected error for malicious stage journal case %q", tc.name)
			}

			// Verify none of the target files were moved or modified.
			if got, err := os.ReadFile(victim); err != nil || string(got) != "keep-victim" {
				t.Fatalf("victim file disturbed: got=%q err=%v", got, err)
			}
			if _, err := os.Stat(filepath.Join(dataDir, "tasks", "99", "other.txt")); err != nil {
				t.Fatalf("other task file disturbed: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dataDir, "transcripts", "exp999-secret.jsonl")); err != nil {
				t.Fatalf("other exploration transcript disturbed: %v", err)
			}
		})
	}
}

func TestArchiveJournalRejectsMaliciousStageRecovery(t *testing.T) {
	t.Run("arbitrary_destination_overwrite", func(t *testing.T) {
		parent := t.TempDir()
		dataDir := filepath.Join(parent, "data")
		outsideTarget := filepath.Join(parent, "pwned.txt")

		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "7")
		stagedFile := filepath.Join(stageRoot, "payload", "files", "tasks", "42")
		if err := os.MkdirAll(filepath.Dir(stagedFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stagedFile, []byte("attacker"), 0o600); err != nil {
			t.Fatal(err)
		}
		j := archiveStageJournal{
			ArchiveID: 7,
			TaskID:    "42",
			Moves: []archiveFileMove{
				{Source: outsideTarget, Relative: filepath.Join("files", "tasks", "42")},
			},
		}
		raw, _ := json.Marshal(j)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}

		err := recoverTaskArchiveStages(dataDir, func(id int64) (*pgdb.TaskArchive, error) {
			return &pgdb.TaskArchive{ID: id, TaskID: 42, State: pgdb.ArchiveFailed}, nil
		})
		if err == nil {
			t.Fatal("expected recovery error for arbitrary outside source")
		}
		if _, statErr := os.Stat(outsideTarget); !os.IsNotExist(statErr) {
			t.Fatalf("outside target was written during rollback: %v", statErr)
		}
	})

	t.Run("non_numeric_staging_dir", func(t *testing.T) {
		dataDir := t.TempDir()
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "not-a-number")
		if err := os.MkdirAll(stageRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveStageJournal{ArchiveID: 7, TaskID: "42"}
		raw, _ := json.Marshal(j)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		err := recoverTaskArchiveStages(dataDir, func(id int64) (*pgdb.TaskArchive, error) {
			t.Fatalf("getArchive should not be called for non-numeric staging dir")
			return nil, nil
		})
		if err == nil {
			t.Fatal("expected error for non-numeric staging directory")
		}
	})

	t.Run("task_id_mismatch_with_db_row", func(t *testing.T) {
		dataDir := t.TempDir()
		stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "7")
		if err := os.MkdirAll(stageRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveStageJournal{ArchiveID: 7, TaskID: "42"}
		raw, _ := json.Marshal(j)
		if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		err := recoverTaskArchiveStages(dataDir, func(id int64) (*pgdb.TaskArchive, error) {
			return &pgdb.TaskArchive{ID: 7, TaskID: 99, State: pgdb.ArchiveFailed}, nil
		})
		if err == nil {
			t.Fatal("expected error when journal task_id differs from DB task_id")
		}
	})
}

func TestArchiveJournalRejectsMaliciousRestoreRecovery(t *testing.T) {
	cases := []struct {
		name    string
		journal func(dataDir, extracted, victim string) archiveRestoreJournal
	}{
		{
			name: "destination_outside_data_dir",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 11,
					TaskID:    42,
					Moves: []restoredArchivePath{
						{
							Source:      filepath.Join(extracted, "files", "tasks", "42"),
							Destination: victim,
						},
					},
				}
			},
		},
		{
			name: "source_traversal",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 11,
					TaskID:    42,
					Moves: []restoredArchivePath{
						{
							Source:      filepath.Join(extracted, "files", "..", "..", "escape"),
							Destination: filepath.Join(dataDir, "tasks", "42"),
						},
					},
				}
			},
		},
		{
			name: "destination_traversal",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 11,
					TaskID:    42,
					Moves: []restoredArchivePath{
						{
							Source:      filepath.Join(extracted, "files", "tasks", "42"),
							Destination: dataDir + `\tasks\..\secret`,
						},
					},
				}
			},
		},
		{
			name: "destination_other_task",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 11,
					TaskID:    42,
					Moves: []restoredArchivePath{
						{
							Source:      filepath.Join(extracted, "files", "tasks", "42"),
							Destination: filepath.Join(dataDir, "tasks", "99"),
						},
					},
				}
			},
		},
		{
			name: "non_positive_ids",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 0,
					TaskID:    -1,
				}
			},
		},
		{
			name: "invalid_transcript_name",
			journal: func(dataDir, extracted, victim string) archiveRestoreJournal {
				return archiveRestoreJournal{
					ArchiveID: 11,
					TaskID:    42,
					Moves: []restoredArchivePath{
						{
							Source:      filepath.Join(extracted, "files", "transcripts", "notexp.jsonl"),
							Destination: filepath.Join(dataDir, "transcripts", "notexp.jsonl"),
						},
					},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			dataDir := filepath.Join(parent, "data")
			victim := filepath.Join(parent, "victim.txt")
			if err := os.WriteFile(victim, []byte("keep-victim"), 0o600); err != nil {
				t.Fatal(err)
			}
			extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "11-malicious")
			if err := os.MkdirAll(extracted, 0o700); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(tc.journal(dataDir, extracted, victim))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(extracted, "restore-journal.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}

			// Malicious restore journals must be rejected BEFORE touching pg or the filesystem.
			if err := recoverTaskArchiveRestoreStages(dataDir, nil); err == nil {
				t.Fatalf("expected error for malicious restore journal %q", tc.name)
			}
			if got, err := os.ReadFile(victim); err != nil || string(got) != "keep-victim" {
				t.Fatalf("victim disturbed: got=%q err=%v", got, err)
			}
		})
	}
}

func TestArchiveJournalRejectsSymlinkMove(t *testing.T) {
	parent := t.TempDir()
	dataDir := filepath.Join(parent, "data")
	outsideDir := filepath.Join(parent, "outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks"), 0o755); err != nil {
		t.Fatal(err)
	}
	taskLink := filepath.Join(dataDir, "tasks", "42")
	if err := os.Symlink(outsideDir, taskLink); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}
	stageRoot := filepath.Join(taskArchiveRoot(dataDir), ".staging", "15")
	if err := os.MkdirAll(stageRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	j := archiveStageJournal{
		ArchiveID: 15,
		TaskID:    "42",
		Moves:     []archiveFileMove{{Source: taskLink, Relative: filepath.Join("files", "tasks", "42")}},
	}
	raw, _ := json.Marshal(j)
	if err := os.WriteFile(filepath.Join(stageRoot, "journal.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageTaskArchiveFiles(dataDir, 15, "42", 73); err == nil {
		t.Fatal("expected symlink source in journal to be rejected")
	}
}

func TestTaskArchiveBatch2BRejectsBackslashTraversalInTar(t *testing.T) {
	var compressed bytes.Buffer
	encoder, err := zstd.NewWriter(&compressed)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(encoder)
	content := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: `..\escape.txt`, Mode: 0o600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(t.TempDir(), "backslash.tar.zst")
	if err := os.WriteFile(pkg, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "extract")
	if err := extractTaskArchivePackage(pkg, "", dst); err == nil {
		t.Fatal("backslash traversal tar entry was accepted")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dst), "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("escaped file created outside extract dir: %v", err)
	}
}

func TestTaskArchiveBatch2BWindowsHandleReleaseRoundTrip(t *testing.T) {
	dataDir := t.TempDir()
	taskID := "88"
	expID := int64(101)
	nestedFile := filepath.Join(dataDir, "tasks", taskID, "sub", "deep", "report.bin")
	transcriptFile := filepath.Join(dataDir, "transcripts", "exp101-main.jsonl")
	wantNested := []byte("nested-binary-\x00\x01\x02-payload")
	wantTranscript := []byte("{\"role\":\"assistant\",\"content\":\"ok\"}\n")
	for p, b := range map[string][]byte{nestedFile: wantNested, transcriptFile: wantTranscript} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	stage, err := stageTaskArchiveFiles(dataDir, 3, taskID, expID)
	if err != nil {
		t.Fatalf("stageTaskArchiveFiles: %v", err)
	}
	archivePath := taskArchivePath(dataDir, 3, taskID)
	snap := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion,
		TaskID:        88,
		ExplorationID: expID,
	}
	_, _, sha, err := writeTaskArchivePackage(archivePath, stage.payload, snap)
	if err != nil {
		t.Fatalf("writeTaskArchivePackage: %v", err)
	}
	// On Windows this fails immediately if os.Root or any walked dir/file handle stays open.
	if err := stage.commit(); err != nil {
		t.Fatalf("stage.commit failed (leaked handle?): %v", err)
	}
	if _, err := os.Stat(stage.root); !os.IsNotExist(err) {
		t.Fatalf("staging root still exists after commit: %v", err)
	}

	extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "3-roundtrip")
	if err := extractTaskArchivePackage(archivePath, sha, extracted); err != nil {
		t.Fatalf("extractTaskArchivePackage: %v", err)
	}
	// Archive file itself must also be closed so rename/delete succeeds on Windows.
	stagedDel, moved, err := stageTaskArchivePackageDelete(archivePath, 3)
	if err != nil || !moved {
		t.Fatalf("stageTaskArchivePackageDelete after extract failed: moved=%v err=%v", moved, err)
	}
	if err := os.Remove(stagedDel); err != nil {
		t.Fatalf("remove staged archive failed: %v", err)
	}

	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 3, expID)
	if err != nil {
		t.Fatalf("installTaskArchiveFiles: %v", err)
	}
	if err := installed.commit(); err != nil {
		t.Fatalf("installed.commit failed (leaked handle?): %v", err)
	}

	if got, err := os.ReadFile(nestedFile); err != nil || !bytes.Equal(got, wantNested) {
		t.Fatalf("restored nestedFile mismatch: got=%x err=%v", got, err)
	}
	if got, err := os.ReadFile(transcriptFile); err != nil || !bytes.Equal(got, wantTranscript) {
		t.Fatalf("restored transcriptFile mismatch: got=%q err=%v", got, err)
	}
}

func TestTaskArchiveBatch2BPackableModeSkipsNonRegular(t *testing.T) {
	if _, ok := isPackableArchiveMode(0o600); !ok {
		t.Fatal("regular file mode should be packable")
	}
	if _, ok := isPackableArchiveMode(fs.ModeDir | 0o700); !ok {
		t.Fatal("dir mode should be packable")
	}
	for _, mode := range []fs.FileMode{
		fs.ModeSymlink,
		fs.ModeNamedPipe,
		fs.ModeSocket,
		fs.ModeDevice,
		fs.ModeCharDevice,
		fs.ModeIrregular,
	} {
		if _, ok := isPackableArchiveMode(mode); ok {
			t.Fatalf("expected non-regular mode %v to be skipped", mode)
		}
	}
}

func TestTaskArchiveBatch2BDetectsTOCTOUFileSwapAndCleansPartial(t *testing.T) {
	rootDir := t.TempDir()
	payload := filepath.Join(rootDir, "payload")
	target := filepath.Join(payload, "files", "tasks", "42", "swap.txt")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("original-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldHook := taskArchiveBeforeOpenHook
	t.Cleanup(func() { taskArchiveBeforeOpenHook = oldHook })
	swapped := false
	taskArchiveBeforeOpenHook = func(name string) {
		if name != "files/tasks/42/swap.txt" || swapped {
			return
		}
		swapped = true
		replacement := target + ".new"
		_ = os.WriteFile(replacement, []byte("swapped-content!"), 0o600)
		_ = os.Remove(target)
		_ = os.Rename(replacement, target)
	}

	archivePath := filepath.Join(rootDir, "out.tar.zst")
	snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, _, err := writeTaskArchivePackage(archivePath, payload, snap)
	if err == nil || !strings.Contains(err.Error(), "changed while it was packed") {
		t.Fatalf("expected TOCTOU file-change error, got: %v (swapped=%v)", err, swapped)
	}
	if _, statErr := os.Stat(archivePath + ".partial"); !os.IsNotExist(statErr) {
		t.Fatalf("partial archive file was not cleaned up (leaked handle?): %v", statErr)
	}
	if err := os.RemoveAll(payload); err != nil {
		t.Fatalf("failed to remove payload after error (leaked os.Root?): %v", err)
	}
}

func TestRecoverTaskArchiveRestoreVerifiesDBTaskAndExplorationID(t *testing.T) {
	m := openRouteTestManager(t)

	victim, err := m.pg.CreateTask("victim live task", "keep victim files", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	target, err := m.pg.CreateTask("cold target task", "archive me", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetPaused(target.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := m.pg.QueueTaskArchive(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Mark archive row as cold/restoring while leaving victim live.
	if _, err := m.pg.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, pgdb.Restoring); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET archived_at=now(), deleted_at=now() WHERE id=$1`, target.ID); err != nil {
		t.Fatal(err)
	}

	victimIDStr := strconv.FormatInt(victim.ID, 10)
	victimTaskFile := filepath.Join(m.dir, "tasks", victimIDStr, "secret.txt")
	victimTranscript := filepath.Join(m.dir, "transcripts", fmt.Sprintf("exp%d-main.jsonl", victim.ExplorationID))
	for _, p := range []string{victimTaskFile, victimTranscript} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("victim-intact"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("task_id_mismatch_aborts_and_preserves_scene", func(t *testing.T) {
		extracted := filepath.Join(taskArchiveRoot(m.dir), ".restore", fmt.Sprintf("%d-taskmismatch", archive.ID))
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(extracted) })
		journal := archiveRestoreJournal{
			ArchiveID: archive.ID,
			TaskID:    victim.ID, // Forged: archive belongs to target.ID, not victim.ID
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "tasks", victimIDStr),
				Destination: filepath.Join(m.dir, "tasks", victimIDStr),
			}},
		}
		raw, _ := json.Marshal(journal)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(m.dir, m.pg); err == nil {
			t.Fatal("expected error when restore journal task_id mismatches DB archive task_id")
		}
		if got, err := os.ReadFile(victimTaskFile); err != nil || string(got) != "victim-intact" {
			t.Fatalf("victim task file disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("mismatch scene was not preserved: %v", err)
		}
	})

	t.Run("exploration_id_mismatch_aborts_and_preserves_scene", func(t *testing.T) {
		extracted := filepath.Join(taskArchiveRoot(m.dir), ".restore", fmt.Sprintf("%d-expmismatch", archive.ID))
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(extracted) })
		transcriptName := filepath.Base(victimTranscript)
		journal := archiveRestoreJournal{
			ArchiveID: archive.ID,
			TaskID:    target.ID,
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "transcripts", transcriptName),
				Destination: victimTranscript, // Belongs to victim.ExplorationID, not target.ExplorationID
			}},
		}
		raw, _ := json.Marshal(journal)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(m.dir, m.pg); err == nil {
			t.Fatal("expected error when restore journal transcript mismatches DB exploration_id")
		}
		if got, err := os.ReadFile(victimTranscript); err != nil || string(got) != "victim-intact" {
			t.Fatalf("victim transcript disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("mismatch scene was not preserved: %v", err)
		}
	})

	t.Run("nonexistent_archive_and_task_aborts_and_preserves_scene", func(t *testing.T) {
		extracted := filepath.Join(taskArchiveRoot(m.dir), ".restore", "999999-ghost")
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(extracted) })
		transcriptName := filepath.Base(victimTranscript)
		journal := archiveRestoreJournal{
			ArchiveID: 999999,
			TaskID:    999998,
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "transcripts", transcriptName),
				Destination: victimTranscript,
			}},
		}
		raw, _ := json.Marshal(journal)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(m.dir, m.pg); err == nil {
			t.Fatal("expected error when archive and task do not exist in DB")
		}
		if got, err := os.ReadFile(victimTranscript); err != nil || string(got) != "victim-intact" {
			t.Fatalf("victim transcript disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("unverified scene was not preserved: %v", err)
		}
	})
}

func TestRestoreTaskArchivePreservesExtractedOnRollbackFailure(t *testing.T) {
	m := openRouteTestManager(t)
	s := newRouteTestServer(t, m)
	defer s.Close()

	task, err := m.pg.CreateTask("rollback fail test", "preserve scene", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskIDStr := strconv.FormatInt(task.ID, 10)
	taskFile := filepath.Join(m.dir, "tasks", taskIDStr, "note.txt")
	if err := os.MkdirAll(filepath.Dir(taskFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taskFile, []byte("important"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	queued, err := m.pg.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := m.pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != queued.ID {
		t.Fatalf("claim archive job: got=%+v err=%v", claimed, err)
	}
	if err := s.archiveTask(claimed); err != nil {
		t.Fatalf("archiveTask: %v", err)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(claimed.ID); err != nil {
		t.Fatal(err)
	}
	restoreJob, err := m.pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || restoreJob == nil {
		t.Fatalf("claim restore job: got=%+v err=%v", restoreJob, err)
	}

	// Corrupt DB restore state right before RestoreTaskArchive runs AND make
	// files.rollback() fail deterministically by recreating the extracted source path.
	oldHook := taskArchiveBeforeRestoreRollbackHook
	t.Cleanup(func() { taskArchiveBeforeRestoreRollbackHook = oldHook })
	var capturedExtracted string
	taskArchiveBeforeRestoreRollbackHook = func(extractedDir string) {
		capturedExtracted = extractedDir
		// Recreate move.Source so rollback fails with "restore rollback source exists".
		conflict := filepath.Join(extractedDir, "files", "tasks", taskIDStr)
		_ = os.MkdirAll(conflict, 0o700)
	}

	// Flip state away from restoring so DB RestoreTaskArchive fails after files are installed.
	// Wait: restoreTaskArchive checks IsTaskArchiveRestored (false), extracts, installs files,
	// then calls RestoreTaskArchive which checks state == Restoring.
	// Use a separate trigger: change state right inside the hook? No, DB restore runs BEFORE rollback!
	// Simply set state to ready AFTER claiming — restoreTaskArchive does not check job.State before RestoreTaskArchive!
	if _, err := m.pg.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, restoreJob.ID, pgdb.ArchiveReady); err != nil {
		t.Fatal(err)
	}

	err = s.restoreTaskArchive(restoreJob)
	if err == nil {
		t.Fatal("expected restoreTaskArchive to fail when DB state is not restoring")
	}
	if capturedExtracted == "" {
		t.Fatal("expected restore rollback hook to fire")
	}
	if _, statErr := os.Stat(filepath.Join(capturedExtracted, "restore-journal.json")); statErr != nil {
		t.Fatalf("restore-journal.json was deleted despite rollback failure: %v", statErr)
	}
	if _, statErr := os.Stat(taskFile); statErr != nil {
		t.Fatalf("partially installed file should still exist on disk until manual/startup recovery: %v", statErr)
	}
}

type archiveFakeDriver struct{}
type archiveFakeConn struct{}
type archiveFakeTx struct{}
type archiveFakeRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

var (
	registerArchiveFakeDriverOnce sync.Once
	archiveFakeMu                 sync.Mutex
	archiveFakeHandler            func(query string, args []driver.NamedValue) ([]string, [][]driver.Value, error)
	archiveFakeBeginHandler       func() (driver.Tx, error)
)

func (archiveFakeTx) Commit() error                          { return nil }
func (archiveFakeTx) Rollback() error                        { return nil }
func (archiveFakeDriver) Open(string) (driver.Conn, error)   { return archiveFakeConn{}, nil }
func (archiveFakeConn) Prepare(string) (driver.Stmt, error)  { return nil, errors.New("unused") }
func (archiveFakeConn) Close() error                         { return nil }
func (archiveFakeConn) Begin() (driver.Tx, error) {
	archiveFakeMu.Lock()
	h := archiveFakeBeginHandler
	archiveFakeMu.Unlock()
	if h != nil {
		return h()
	}
	return nil, errors.New("simulated db tx failure")
}
func (archiveFakeConn) ExecContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (archiveFakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	archiveFakeMu.Lock()
	h := archiveFakeHandler
	archiveFakeMu.Unlock()
	if h == nil {
		return &archiveFakeRows{cols: []string{"x"}}, nil
	}
	cols, rows, err := h(query, args)
	if err != nil {
		return nil, err
	}
	return &archiveFakeRows{cols: cols, rows: rows}, nil
}

func (r *archiveFakeRows) Columns() []string { return r.cols }
func (r *archiveFakeRows) Close() error      { return nil }
func (r *archiveFakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func openOfflineArchiveDB(t *testing.T, h func(query string, args []driver.NamedValue) ([]string, [][]driver.Value, error)) *pgdb.DB {
	t.Helper()
	registerArchiveFakeDriverOnce.Do(func() {
		sql.Register("artex_test_archive_fake", archiveFakeDriver{})
	})
	raw, err := sql.Open("artex_test_archive_fake", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	archiveFakeMu.Lock()
	prev := archiveFakeHandler
	archiveFakeHandler = h
	archiveFakeMu.Unlock()
	t.Cleanup(func() {
		archiveFakeMu.Lock()
		archiveFakeHandler = prev
		archiveFakeMu.Unlock()
	})
	return &pgdb.DB{DB: raw}
}

func TestRecoverTaskArchiveRestoreVerifiesDBIdentityOffline(t *testing.T) {
	pg := openOfflineArchiveDB(t, func(query string, args []driver.NamedValue) ([]string, [][]driver.Value, error) {
		q := strings.ToLower(query)
		if strings.Contains(q, "from task_archives") && strings.Contains(q, "exploration_id") {
			if len(args) == 1 && args[0].Value == int64(11) {
				return []string{"task_id", "exploration_id", "restored"}, [][]driver.Value{{int64(42), int64(73), false}}, nil
			}
			return []string{"task_id", "exploration_id", "restored"}, nil, nil
		}
		if strings.Contains(q, "from tasks") {
			return []string{"id"}, nil, nil // sql.ErrNoRows -> GetTask returns nil, nil
		}
		return []string{"x"}, nil, nil
	})

	t.Run("task_id_mismatch_preserves_scene", func(t *testing.T) {
		dataDir := t.TempDir()
		victimFile := filepath.Join(dataDir, "tasks", "99", "secret.txt")
		if err := os.MkdirAll(filepath.Dir(victimFile), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victimFile, []byte("keep-99"), 0o600); err != nil {
			t.Fatal(err)
		}
		extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "11-mismatch")
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveRestoreJournal{
			ArchiveID: 11,
			TaskID:    99, // DB says archive 11 belongs to task 42!
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "tasks", "99"),
				Destination: filepath.Join(dataDir, "tasks", "99"),
			}},
		}
		raw, _ := json.Marshal(j)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, pg); err == nil {
			t.Fatal("expected error for task_id mismatch")
		}
		if got, err := os.ReadFile(victimFile); err != nil || string(got) != "keep-99" {
			t.Fatalf("victim task file disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("restore-journal.json was not preserved: %v", err)
		}
	})

	t.Run("exploration_id_mismatch_preserves_scene", func(t *testing.T) {
		dataDir := t.TempDir()
		victimTranscript := filepath.Join(dataDir, "transcripts", "exp888-main.jsonl")
		if err := os.MkdirAll(filepath.Dir(victimTranscript), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victimTranscript, []byte("keep-exp888"), 0o600); err != nil {
			t.Fatal(err)
		}
		extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "11-wrongexp")
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveRestoreJournal{
			ArchiveID: 11,
			TaskID:    42,
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "transcripts", "exp888-main.jsonl"),
				Destination: victimTranscript, // DB says archive 11 belongs to exploration 73!
			}},
		}
		raw, _ := json.Marshal(j)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, pg); err == nil {
			t.Fatal("expected error for exploration_id mismatch")
		}
		if got, err := os.ReadFile(victimTranscript); err != nil || string(got) != "keep-exp888" {
			t.Fatalf("victim transcript disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("restore-journal.json was not preserved: %v", err)
		}
	})

	t.Run("missing_archive_and_task_preserves_scene", func(t *testing.T) {
		dataDir := t.TempDir()
		victimTranscript := filepath.Join(dataDir, "transcripts", "exp888-main.jsonl")
		if err := os.MkdirAll(filepath.Dir(victimTranscript), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victimTranscript, []byte("keep-exp888"), 0o600); err != nil {
			t.Fatal(err)
		}
		extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "999-ghost")
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveRestoreJournal{
			ArchiveID: 999,
			TaskID:    42,
			Moves: []restoredArchivePath{{
				Source:      filepath.Join(extracted, "files", "transcripts", "exp888-main.jsonl"),
				Destination: victimTranscript,
			}},
		}
		raw, _ := json.Marshal(j)
		journalPath := filepath.Join(extracted, "restore-journal.json")
		if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, pg); err == nil {
			t.Fatal("expected error for missing archive and task")
		}
		if got, err := os.ReadFile(victimTranscript); err != nil || string(got) != "keep-exp888" {
			t.Fatalf("victim transcript disturbed: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("restore-journal.json was not preserved: %v", err)
		}
	})

	t.Run("matching_identity_rolls_back_and_cleans_up", func(t *testing.T) {
		dataDir := t.TempDir()
		hotFile := filepath.Join(dataDir, "tasks", "42", "evidence.txt")
		hotTranscript := filepath.Join(dataDir, "transcripts", "exp73-main.jsonl")
		for _, p := range []string{hotFile, hotTranscript} {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("installed"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		extracted := filepath.Join(taskArchiveRoot(dataDir), ".restore", "11-ok")
		if err := os.MkdirAll(extracted, 0o700); err != nil {
			t.Fatal(err)
		}
		j := archiveRestoreJournal{
			ArchiveID:     11,
			TaskID:        42,
			ExplorationID: 73,
			Moves: []restoredArchivePath{
				{Source: filepath.Join(extracted, "files", "tasks", "42"), Destination: filepath.Join(dataDir, "tasks", "42")},
				{Source: filepath.Join(extracted, "files", "transcripts", "exp73-main.jsonl"), Destination: hotTranscript},
			},
		}
		raw, _ := json.Marshal(j)
		if err := os.WriteFile(filepath.Join(extracted, "restore-journal.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := recoverTaskArchiveRestoreStages(dataDir, pg); err != nil {
			t.Fatalf("valid restore recovery failed: %v", err)
		}
		if _, err := os.Stat(hotFile); !os.IsNotExist(err) {
			t.Fatalf("hot task file was not rolled back: %v", err)
		}
		if _, err := os.Stat(hotTranscript); !os.IsNotExist(err) {
			t.Fatalf("hot transcript was not rolled back: %v", err)
		}
		if _, err := os.Stat(extracted); !os.IsNotExist(err) {
			t.Fatalf("extracted dir was not cleaned up after successful rollback: %v", err)
		}
	})
}

func TestRestoreTaskArchivePreservesExtractedOnRollbackFailureOffline(t *testing.T) {
	dataDir := t.TempDir()
	payload := filepath.Join(t.TempDir(), "payload")
	taskFile := filepath.Join(payload, "files", "tasks", "42", "note.txt")
	if err := os.MkdirAll(filepath.Dir(taskFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(taskFile, []byte("important-note"), 0o600); err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(dataDir, 11, "42")
	snap := &pgdb.TaskArchiveSnapshot{
		FormatVersion: pgdb.TaskArchiveFormatVersion,
		TaskID:        42,
		ExplorationID: 73,
	}
	_, _, sha, err := writeTaskArchivePackage(archivePath, payload, snap)
	if err != nil {
		t.Fatal(err)
	}

	pg := openOfflineArchiveDB(t, func(query string, args []driver.NamedValue) ([]string, [][]driver.Value, error) {
		q := strings.ToLower(query)
		if strings.Contains(q, "from task_archives") && strings.Contains(q, "exploration_id") {
			return []string{"task_id", "exploration_id", "restored"}, [][]driver.Value{{int64(42), int64(73), false}}, nil
		}
		if strings.Contains(q, "from task_archives") {
			return []string{"restored"}, [][]driver.Value{{false}}, nil
		}
		return []string{"x"}, nil, nil
	})
	s := &Server{
		ctx: t.Context(),
		m:   &Manager{dir: dataDir, pg: pg},
	}
	job := &pgdb.TaskArchive{
		ID:          11,
		TaskID:      42,
		ArchivePath: archivePath,
		SHA256:      sha,
	}

	oldHook := taskArchiveBeforeRestoreRollbackHook
	t.Cleanup(func() { taskArchiveBeforeRestoreRollbackHook = oldHook })
	var capturedExtracted string
	taskArchiveBeforeRestoreRollbackHook = func(extractedDir string) {
		capturedExtracted = extractedDir
		// Recreate move.Source so rollback fails deterministically.
		_ = os.MkdirAll(filepath.Join(extractedDir, "files", "tasks", "42"), 0o700)
	}

	// Allow the outer WithEvidenceTx transaction, then fail RestoreTaskArchive's Begin.
	beginCount := 0
	archiveFakeMu.Lock()
	prevBegin := archiveFakeBeginHandler
	archiveFakeBeginHandler = func() (driver.Tx, error) {
		beginCount++
		if beginCount == 1 {
			return archiveFakeTx{}, nil
		}
		return nil, errors.New("simulated restore db failure")
	}
	archiveFakeMu.Unlock()
	t.Cleanup(func() {
		archiveFakeMu.Lock()
		archiveFakeBeginHandler = prevBegin
		archiveFakeMu.Unlock()
	})

	// RestoreTaskArchive calls pg.Begin() (2nd tx) which fails -> triggers files.rollback().
	err = s.restoreTaskArchive(job)
	if err == nil {
		t.Fatal("expected restoreTaskArchive to fail")
	}
	if capturedExtracted == "" {
		t.Fatalf("expected rollback hook to run; restoreTaskArchive err=%v", err)
	}
	if _, statErr := os.Stat(filepath.Join(capturedExtracted, "restore-journal.json")); statErr != nil {
		t.Fatalf("restore-journal.json was deleted despite rollback failure: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, "tasks", "42", "note.txt")); statErr != nil {
		t.Fatalf("installed task file should remain until startup recovery: %v", statErr)
	}
}
