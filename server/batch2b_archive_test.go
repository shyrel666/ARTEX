package server

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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

	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 3)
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
