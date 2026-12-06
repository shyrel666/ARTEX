package server

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

const (
	archiveDirMode  = 0o700
	archiveFileMode = 0o600
	maxArchiveFiles = 1_000_000
	maxArchiveBytes = int64(1 << 47) // 128 TiB safety ceiling for corrupt headers.
)

// taskArchiveBeforeOpenHook is an optional test hook invoked with the payload-relative
// name of each regular file immediately before writeTaskArchivePackage opens it,
// allowing deterministic TOCTOU regression tests (always nil in production).
var taskArchiveBeforeOpenHook func(name string)

// taskArchiveBeforeRestoreRollbackHook is an optional test hook invoked with the
// extracted restore directory immediately before restoreTaskArchivePayload rolls
// back installed files (always nil in production).
var taskArchiveBeforeRestoreRollbackHook func(extractedDir string)

// errArchiveRestoreRollbackFailed marks a failed file-install rollback during
// restore so the outer restoreTaskArchive defer preserves the extracted directory
// and restore-journal.json for startup recovery instead of deleting them.
var errArchiveRestoreRollbackFailed = errors.New("task archive restore rollback failed")

type archiveFileMove struct {
	Source   string `json:"source"`
	Relative string `json:"relative"`
}

type archiveStageJournal struct {
	ArchiveID int64             `json:"archive_id"`
	TaskID    string            `json:"task_id"`
	Moves     []archiveFileMove `json:"moves"`
}

type archiveRestoreJournal struct {
	ArchiveID     int64                 `json:"archive_id"`
	TaskID        int64                 `json:"task_id"`
	ExplorationID int64                 `json:"exploration_id,omitempty"`
	Moves         []restoredArchivePath `json:"moves"`
}

type taskArchiveFileStage struct {
	dataDir string
	root    string
	payload string
	journal archiveStageJournal
	done    bool
}

type restoredArchivePath struct {
	Source      string
	Destination string
}

type taskArchiveRestoreFiles struct {
	dataDir       string
	extracted     string
	archiveID     int64
	taskID        int64
	explorationID int64
	moves         []restoredArchivePath
	done          bool
}

func writeArchiveJournal(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func taskArchiveRoot(dataDir string) string {
	return filepath.Join(dataDir, "archives", "tasks")
}

func taskArchivePath(dataDir string, archiveID int64, taskID string) string {
	return filepath.Join(taskArchiveRoot(dataDir), fmt.Sprintf("task-%s-%d.tar.zst", taskID, archiveID))
}

func stageTaskArchiveFiles(dataDir string, archiveID int64, taskID string, explorationID int64) (*taskArchiveFileStage, error) {
	if archiveID <= 0 {
		return nil, fmt.Errorf("invalid archive id %d", archiveID)
	}
	if !isValidArchiveTaskID(taskID) {
		return nil, fmt.Errorf("invalid archive task id %q", taskID)
	}
	root := filepath.Join(taskArchiveRoot(dataDir), ".staging", strconv.FormatInt(archiveID, 10))
	stage := &taskArchiveFileStage{dataDir: dataDir, root: root, payload: filepath.Join(root, "payload")}
	journalPath := filepath.Join(root, "journal.json")
	if raw, err := readRegularArchiveJournal(journalPath); err == nil {
		if err := json.Unmarshal(raw, &stage.journal); err != nil {
			return nil, fmt.Errorf("read task archive staging journal: %w", err)
		}
		if err := validateArchiveStageJournal(dataDir, stage.payload, archiveID, taskID, explorationID, stage.journal); err != nil {
			return nil, fmt.Errorf("invalid task archive staging journal: %w", err)
		}
		// The journal is written before the first rename, so its presence does not mean
		// the payload is complete: a previous round may have failed mid-loop with a
		// rollback that itself errored, which leaves the root in place. Replay the moves
		// rather than packaging a payload that is missing transcripts or workspace files.
		if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
			return nil, err
		}
		if err := stage.applyMoves(); err != nil {
			_ = stage.rollback()
			return nil, err
		}
		return stage, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(stage.payload, "files"), archiveDirMode); err != nil {
		return nil, err
	}
	stage.journal = archiveStageJournal{ArchiveID: archiveID, TaskID: taskID}
	targets := []archiveFileMove{}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if info, err := os.Lstat(taskDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to archive symlink task directory %q", taskDir)
		}
		targets = append(targets, archiveFileMove{Source: taskDir, Relative: filepath.Join("files", "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	if err := rejectSymlinkAlongPath(dataDir, transcriptDir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(transcriptDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, archiveFileMove{
			Source: filepath.Join(transcriptDir, name), Relative: filepath.Join("files", "transcripts", name),
		})
	}
	// Persist the complete plan before the first rename. Recovery can therefore
	// roll back any prefix of the moves after an abrupt process termination.
	stage.journal.Moves = targets
	if err := validateArchiveStageJournal(dataDir, stage.payload, archiveID, taskID, explorationID, stage.journal); err != nil {
		return nil, fmt.Errorf("invalid task archive staging journal: %w", err)
	}
	if err := writeArchiveJournal(journalPath, stage.journal); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	if err := stage.applyMoves(); err != nil {
		_ = stage.rollback()
		return nil, err
	}
	return stage, nil
}

// applyMoves performs the renames recorded in the journal. Entries already sitting
// in the payload are skipped, so an interrupted staging round can be resumed in
// place without moving anything twice.
func (s *taskArchiveFileStage) applyMoves() error {
	if err := validateArchiveStageJournal(s.resolvedDataDir(), s.payload, 0, "", 0, s.journal); err != nil {
		return fmt.Errorf("invalid task archive staging journal: %w", err)
	}
	for _, move := range s.journal.Moves {
		destination := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(destination); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			return err
		}
		if _, err := os.Lstat(move.Source); err != nil {
			if os.IsNotExist(err) {
				// Neither side exists: the path was removed outside the archive flow
				// after the journal was written. Nothing can be staged for it.
				continue
			}
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destination), archiveDirMode); err != nil {
			return err
		}
		if err := os.Rename(move.Source, destination); err != nil {
			return fmt.Errorf("stage task archive path %s: %w", move.Source, err)
		}
	}
	return nil
}

func (s *taskArchiveFileStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	if err := validateArchiveStageJournal(s.resolvedDataDir(), s.payload, 0, "", 0, s.journal); err != nil {
		return fmt.Errorf("invalid task archive staging journal: %w", err)
	}
	var errs []error
	for i := len(s.journal.Moves) - 1; i >= 0; i-- {
		move := s.journal.Moves[i]
		staged := filepath.Join(s.payload, move.Relative)
		if _, err := os.Lstat(staged); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("archive rollback destination exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.RemoveAll(s.root); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveFileStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.root)
}

func installTaskArchiveFiles(dataDir, extractedDir, taskID string, archiveID, explorationID int64) (*taskArchiveRestoreFiles, error) {
	if archiveID <= 0 {
		return nil, fmt.Errorf("invalid restore archive id %d", archiveID)
	}
	if !isValidArchiveTaskID(taskID) {
		return nil, fmt.Errorf("invalid restore task id %q", taskID)
	}
	numericTaskID, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || numericTaskID <= 0 {
		return nil, fmt.Errorf("invalid restore task id %q", taskID)
	}
	stage := &taskArchiveRestoreFiles{
		dataDir:       dataDir,
		extracted:     extractedDir,
		archiveID:     archiveID,
		taskID:        numericTaskID,
		explorationID: explorationID,
	}
	sources := []restoredArchivePath{}
	workspace := filepath.Join(extractedDir, "files", "tasks", taskID)
	if info, err := os.Lstat(workspace); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to restore symlink workspace %q", workspace)
		}
		sources = append(sources, restoredArchivePath{Source: workspace, Destination: filepath.Join(dataDir, "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	transcripts := filepath.Join(extractedDir, "files", "transcripts")
	if err := rejectSymlinkAlongPath(extractedDir, transcripts); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(transcripts)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to restore symlink transcript %q", entry.Name())
		}
		sources = append(sources, restoredArchivePath{
			Source: filepath.Join(transcripts, entry.Name()), Destination: filepath.Join(dataDir, "transcripts", entry.Name()),
		})
	}
	journal := archiveRestoreJournal{
		ArchiveID:     archiveID,
		TaskID:        numericTaskID,
		ExplorationID: explorationID,
		Moves:         sources,
	}
	if err := validateArchiveRestoreJournal(dataDir, extractedDir, numericTaskID, explorationID, journal); err != nil {
		return nil, fmt.Errorf("invalid task archive restore journal: %w", err)
	}
	for _, move := range sources {
		if _, err := os.Lstat(move.Destination); err == nil {
			return nil, fmt.Errorf("restore destination already exists: %s", move.Destination)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	stage.moves = sources
	if err := writeArchiveJournal(filepath.Join(extractedDir, "restore-journal.json"), journal); err != nil {
		return nil, err
	}
	for _, move := range sources {
		if err := os.MkdirAll(filepath.Dir(move.Destination), 0o755); err != nil {
			if rbErr := stage.rollback(); rbErr != nil {
				return nil, errors.Join(err, fmt.Errorf("%w: %w", errArchiveRestoreRollbackFailed, rbErr))
			}
			return nil, err
		}
		if err := os.Rename(move.Source, move.Destination); err != nil {
			if rbErr := stage.rollback(); rbErr != nil {
				return nil, errors.Join(err, fmt.Errorf("%w: %w", errArchiveRestoreRollbackFailed, rbErr))
			}
			return nil, err
		}
	}
	return stage, nil
}

func (s *taskArchiveRestoreFiles) rollback() error {
	if s == nil || s.done {
		return nil
	}
	if s.dataDir != "" && s.archiveID > 0 && s.taskID > 0 {
		journal := archiveRestoreJournal{
			ArchiveID:     s.archiveID,
			TaskID:        s.taskID,
			ExplorationID: s.explorationID,
			Moves:         s.moves,
		}
		if err := validateArchiveRestoreJournal(s.dataDir, s.extracted, s.taskID, s.explorationID, journal); err != nil {
			return fmt.Errorf("invalid task archive restore journal: %w", err)
		}
	} else {
		for _, move := range s.moves {
			if hasTraversalSegment(move.Source) || hasTraversalSegment(move.Destination) {
				return fmt.Errorf("invalid restore rollback move %+v", move)
			}
			if s.extracted != "" {
				if err := rejectSymlinkAlongPath(s.extracted, move.Source); err != nil {
					return err
				}
			}
			if info, err := os.Lstat(move.Destination); err == nil && info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to roll back symlink destination %q", move.Destination)
			}
		}
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.Destination); os.IsNotExist(err) {
			continue
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := os.Lstat(move.Source); err == nil {
			errs = append(errs, fmt.Errorf("restore rollback source exists: %s", move.Source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), archiveDirMode); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(move.Destination, move.Source); err != nil {
			errs = append(errs, err)
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func (s *taskArchiveRestoreFiles) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.extracted)
}

// recoverTaskArchiveRestoreStages resolves file installs left by an interrupted
// restore. If PostgreSQL committed, installed files are authoritative and only
// the extraction directory is stale. Otherwise all completed renames are moved
// back so the persistent restore job can retry from a clean destination.
func recoverTaskArchiveRestoreStages(dataDir string, pg *pgdb.DB) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".restore")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("unexpected symlink in archive restore staging: %q", entry.Name()))
			continue
		}
		if !entry.IsDir() {
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := readRegularArchiveJournal(filepath.Join(root, "restore-journal.json"))
		if os.IsNotExist(err) {
			// Extraction was interrupted before any destination rename.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal archiveRestoreJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := validateArchiveRestoreJournal(dataDir, root, 0, 0, journal); err != nil {
			errs = append(errs, fmt.Errorf("invalid task archive restore journal in %s: %w", entry.Name(), err))
			continue
		}
		if !strings.HasPrefix(entry.Name(), fmt.Sprintf("%d-", journal.ArchiveID)) {
			errs = append(errs, fmt.Errorf("restore directory %q does not match journal archive_id %d", entry.Name(), journal.ArchiveID))
			continue
		}
		if pg == nil {
			errs = append(errs, fmt.Errorf("restore recovery for %s requires database connection", entry.Name()))
			continue
		}
		dbTaskID, dbExpID, restored, err := pg.GetTaskArchiveIdentity(journal.ArchiveID)
		if errors.Is(err, pgdb.ErrTaskArchiveNotFound) {
			task, taskErr := pg.GetTask(journal.TaskID)
			if taskErr != nil {
				errs = append(errs, taskErr)
				continue
			}
			if task == nil {
				errs = append(errs, fmt.Errorf("restore journal in %s references unknown archive %d / task %d", entry.Name(), journal.ArchiveID, journal.TaskID))
				continue
			}
			if err := validateArchiveRestoreJournal(dataDir, root, task.ID, task.ExplorationID, journal); err != nil {
				errs = append(errs, fmt.Errorf("restore journal identity mismatch in %s: %w", entry.Name(), err))
				continue
			}
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := validateArchiveRestoreJournal(dataDir, root, dbTaskID, dbExpID, journal); err != nil {
			errs = append(errs, fmt.Errorf("restore journal identity mismatch in %s: %w", entry.Name(), err))
			continue
		}
		if restored {
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		stage := &taskArchiveRestoreFiles{
			dataDir:       dataDir,
			extracted:     root,
			archiveID:     journal.ArchiveID,
			taskID:        dbTaskID,
			explorationID: dbExpID,
			moves:         journal.Moves,
		}
		if err := stage.rollback(); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.RemoveAll(root); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// recoverTaskArchiveStages resolves file renames left by an interrupted archive.
// A committed cold task already has a verified package, so stale staging can be
// discarded; otherwise files are moved back before the persistent job retries.
func recoverTaskArchiveStages(dataDir string, getArchive func(int64) (*pgdb.TaskArchive, error)) error {
	parent := filepath.Join(taskArchiveRoot(dataDir), ".staging")
	entries, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Errorf("unexpected symlink in archive staging: %q", entry.Name()))
			continue
		}
		if !entry.IsDir() {
			continue
		}
		dirArchiveID, idErr := strconv.ParseInt(entry.Name(), 10, 64)
		if idErr != nil || dirArchiveID <= 0 || strconv.FormatInt(dirArchiveID, 10) != entry.Name() {
			errs = append(errs, fmt.Errorf("invalid archive staging directory name %q", entry.Name()))
			continue
		}
		root := filepath.Join(parent, entry.Name())
		raw, err := readRegularArchiveJournal(filepath.Join(root, "journal.json"))
		if os.IsNotExist(err) {
			// Either staging died between creating the directory tree and writing the
			// journal — no rename had run, so payload holds nothing — or commit/rollback
			// failed part-way through removing the root, in which case payload only holds
			// copies already inside the package. Without a journal there is nothing to
			// roll back, and reporting an error here keeps the archive worker from ever
			// starting, so discard the directory instead.
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		var journal archiveStageJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, err)
			continue
		}
		payloadDir := filepath.Join(root, "payload")
		if err := validateArchiveStageJournal(dataDir, payloadDir, dirArchiveID, "", 0, journal); err != nil {
			errs = append(errs, fmt.Errorf("invalid task archive staging journal in %s: %w", entry.Name(), err))
			continue
		}
		archive, getErr := getArchive(journal.ArchiveID)
		if getErr != nil {
			errs = append(errs, getErr)
			continue
		}
		if archive != nil && archive.TaskID > 0 {
			if expectedTID := strconv.FormatInt(archive.TaskID, 10); expectedTID != journal.TaskID {
				errs = append(errs, fmt.Errorf("staging journal task_id %q does not match archive task_id %q", journal.TaskID, expectedTID))
				continue
			}
		}
		// The commit marker survives subsequent restore and delete state
		// transitions. A completed restore or deletion removes the row.
		if archive == nil || archive.ArchivedAt != nil {
			if err := os.RemoveAll(root); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		stage := &taskArchiveFileStage{dataDir: dataDir, root: root, payload: payloadDir, journal: journal}
		if err := stage.rollback(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func recoverTaskArchiveDeletePackages(dataDir string, pg *pgdb.DB) error {
	root := taskArchiveRoot(dataDir)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		marker := strings.LastIndex(name, ".deleting-")
		if marker < 0 {
			continue
		}
		archiveID, err := strconv.ParseInt(name[marker+len(".deleting-"):], 10, 64)
		if err != nil || archiveID <= 0 {
			continue
		}
		staged := filepath.Join(root, name)
		original := filepath.Join(root, name[:marker])
		archive, err := pg.GetTaskArchive(archiveID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if archive == nil {
			if err := os.Remove(staged); err != nil && !os.IsNotExist(err) {
				errs = append(errs, err)
			}
			continue
		}
		if archive.State == pgdb.DeleteQueued || archive.State == pgdb.Deleting || archive.State == pgdb.DeleteFailed {
			// The idempotent delete worker consumes the staged path directly.
			continue
		}
		if _, err := os.Lstat(original); err == nil {
			errs = append(errs, fmt.Errorf("archive delete recovery destination exists: %s", original))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(staged, original); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stageTaskArchivePackageDelete(archivePath string, archiveID int64) (string, bool, error) {
	staged := archivePath + fmt.Sprintf(".deleting-%d", archiveID)
	if _, err := os.Lstat(staged); err == nil {
		if _, originalErr := os.Lstat(archivePath); originalErr == nil {
			return staged, false, errors.New("归档包原文件和删除暂存文件同时存在")
		} else if !os.IsNotExist(originalErr) {
			return staged, false, originalErr
		}
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	if err := os.Rename(archivePath, staged); err == nil {
		return staged, true, nil
	} else if !os.IsNotExist(err) {
		return staged, false, err
	}
	return staged, false, nil
}

func writeTaskArchivePackage(path, payloadDir string, snapshot *pgdb.TaskArchiveSnapshot) (originalSize, compressedSize int64, checksum string, err error) {
	if snapshot == nil {
		return 0, 0, "", errors.New("nil task archive snapshot")
	}
	if err = os.MkdirAll(filepath.Dir(path), archiveDirMode); err != nil {
		return 0, 0, "", err
	}
	// Walk and open through an os.Root anchored at payloadDir to block symlink-swap
	// TOCTOU escapes during packing. Close root explicitly before returning so Windows
	// allows immediate rename/remove on the staging tree.
	root, err := os.OpenRoot(payloadDir)
	if err != nil {
		return 0, 0, "", err
	}
	rootClosed := false
	closeRoot := func() error {
		if rootClosed {
			return nil
		}
		rootClosed = true
		return root.Close()
	}
	defer func() {
		_ = closeRoot()
	}()
	if info, lerr := root.Lstat("manifest.json"); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return 0, 0, "", errors.New("refusing to overwrite non-regular manifest.json")
		}
	} else if !os.IsNotExist(lerr) {
		return 0, 0, "", lerr
	}
	manifestFile, err := root.OpenFile("manifest.json", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return 0, 0, "", err
	}
	encodeErr := json.NewEncoder(manifestFile).Encode(snapshot)
	var syncErr error
	if encodeErr == nil {
		syncErr = manifestFile.Sync()
	}
	if err := errors.Join(encodeErr, syncErr, manifestFile.Close()); err != nil {
		return 0, 0, "", err
	}
	temporary := path + ".partial"
	_ = os.Remove(temporary)
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, archiveFileMode)
	if err != nil {
		return 0, 0, "", err
	}
	var (
		encoder       *zstd.Encoder
		tarWriter     *tar.Writer
		tarClosed     bool
		encoderClosed bool
		fileClosed    bool
		committed     bool
	)
	defer func() {
		if tarWriter != nil && !tarClosed {
			_ = tarWriter.Close()
			tarClosed = true
		}
		if encoder != nil && !encoderClosed {
			_ = encoder.Close()
			encoderClosed = true
		}
		if !fileClosed {
			_ = file.Close()
			fileClosed = true
		}
		_ = closeRoot()
		if !committed {
			_ = os.Remove(temporary)
		}
	}()
	hasher := sha256.New()
	multi := io.MultiWriter(file, hasher)
	encoder, err = zstd.NewWriter(multi,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		return 0, 0, "", err
	}
	tarWriter = tar.NewWriter(encoder)
	walkErr := walkTaskArchiveRoot(root, ".", func(relative string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if relative == "." {
			return nil
		}
		current := filepath.Join(payloadDir, filepath.FromSlash(relative))
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if reason, ok := isPackableArchiveMode(info.Mode()); !ok {
			// 归档格式端到端只支持普通文件与目录（解包端对其它类型直接报错），
			// 跳过符号链接及 FIFO/socket/设备等非普通文件，避免阻塞或越出目录树。
			log.Printf("[task-archive] 跳过%s（归档不支持，不影响其它文件）：%s", reason, current)
			return nil
		}
		if entry.IsDir() {
			header, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			header.Name = relative
			return tarWriter.WriteHeader(header)
		}
		if taskArchiveBeforeOpenHook != nil {
			taskArchiveBeforeOpenHook(relative)
		}
		input, err := root.Open(filepath.FromSlash(relative))
		if err != nil {
			return err
		}
		opened, err := input.Stat()
		if err == nil && (!opened.Mode().IsRegular() || !os.SameFile(info, opened)) {
			err = fmt.Errorf("task archive entry %s changed while it was packed", relative)
		}
		if err != nil {
			_ = input.Close()
			return err
		}
		header, err := tar.FileInfoHeader(opened, "")
		if err != nil {
			_ = input.Close()
			return err
		}
		header.Name = relative
		if err := tarWriter.WriteHeader(header); err != nil {
			_ = input.Close()
			return err
		}
		originalSize += opened.Size()
		_, copyErr := io.Copy(tarWriter, input)
		closeErr := input.Close()
		return errors.Join(copyErr, closeErr)
	})
	rootCloseErr := closeRoot()
	if err := errors.Join(walkErr, rootCloseErr); err != nil {
		return 0, 0, "", err
	}
	tarClosed = true
	if err := tarWriter.Close(); err != nil {
		return 0, 0, "", err
	}
	encoderClosed = true
	if err := encoder.Close(); err != nil {
		return 0, 0, "", err
	}
	if err := file.Sync(); err != nil {
		return 0, 0, "", err
	}
	fileClosed = true
	if err := file.Close(); err != nil {
		return 0, 0, "", err
	}
	stat, err := os.Stat(temporary)
	if err != nil {
		return 0, 0, "", err
	}
	compressedSize = stat.Size()
	checksum = hex.EncodeToString(hasher.Sum(nil))
	if err := os.Rename(temporary, path); err != nil {
		return 0, 0, "", err
	}
	if err := os.Chmod(path, archiveFileMode); err != nil {
		return 0, 0, "", err
	}
	committed = true
	return originalSize, compressedSize, checksum, nil
}

func extractTaskArchivePackage(path, expectedSHA, destination string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if expectedSHA != "" {
		hasher := sha256.New()
		if _, err := io.Copy(hasher, file); err != nil {
			return err
		}
		if hex.EncodeToString(hasher.Sum(nil)) != strings.ToLower(expectedSHA) {
			return errors.New("task archive checksum mismatch")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return err
		}
	}
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return err
	}
	defer decoder.Close()
	tarReader := tar.NewReader(decoder)
	if err := os.MkdirAll(destination, archiveDirMode); err != nil {
		return err
	}
	var entries int
	var total int64
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++
		if entries > maxArchiveFiles || header.Size < 0 || total+header.Size > maxArchiveBytes {
			return errors.New("task archive exceeds extraction safety limits")
		}
		total += header.Size
		if strings.ContainsRune(header.Name, 0) || strings.Contains(header.Name, "\\") || hasTraversalSegment(header.Name) {
			return fmt.Errorf("unsafe task archive path %q", header.Name)
		}
		clean := filepath.Clean(filepath.FromSlash(header.Name))
		if clean == "." || filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" || !filepath.IsLocal(clean) {
			return fmt.Errorf("unsafe task archive path %q", header.Name)
		}
		target := filepath.Join(destination, clean)
		if relative, err := filepath.Rel(destination, target); err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe task archive target %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, archiveDirMode); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), archiveDirMode); err != nil {
				return err
			}
			output, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fs.FileMode(header.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.CopyN(output, tarReader, header.Size)
			closeErr := output.Close()
			if err := errors.Join(copyErr, closeErr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported task archive entry type %d", header.Typeflag)
		}
	}
	return nil
}

func isPackableArchiveMode(mode fs.FileMode) (string, bool) {
	if mode&os.ModeSymlink != 0 {
		return "符号链接", false
	}
	if mode.IsDir() || mode.IsRegular() {
		return "", true
	}
	return "非普通文件", false
}

// walkTaskArchiveRoot walks dir inside root in lexical order with slash-separated
// relative names. Each directory handle is closed immediately after ReadDir so no
// open directory handles linger during recursion (required on Windows).
func walkTaskArchiveRoot(root *os.Root, dir string, fn fs.WalkDirFunc) error {
	handle, err := root.Open(filepath.FromSlash(dir))
	if err != nil {
		return fn(dir, nil, err)
	}
	entries, err := handle.ReadDir(-1)
	_ = handle.Close()
	if err != nil {
		return fn(dir, nil, err)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, entry := range entries {
		name := entry.Name()
		if dir != "." {
			name = dir + "/" + name
		}
		if err := fn(name, entry, nil); err != nil {
			return err
		}
		if entry.IsDir() {
			if err := walkTaskArchiveRoot(root, name, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func readRegularArchiveJournal(path string) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("archive journal %q is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, statErr
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("archive journal %q changed while reading", path)
	}
	raw, readErr := io.ReadAll(f)
	closeErr := f.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, err
	}
	return raw, nil
}

func hasTraversalSegment(raw string) bool {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return true
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func hasWindowsTrailingDotOrSpace(rel string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	norm := strings.ReplaceAll(rel, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.TrimRight(seg, ". ") != seg {
			return true
		}
	}
	return false
}

func archivePathEqual(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isValidArchiveTaskID(taskID string) bool {
	if taskID == "" {
		return false
	}
	n, err := strconv.ParseInt(taskID, 10, 64)
	return err == nil && n > 0 && strconv.FormatInt(n, 10) == taskID
}

func isValidArchiveTranscriptName(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) || strings.ContainsAny(name, "/\\") {
		return false
	}
	if hasWindowsTrailingDotOrSpace(name) {
		return false
	}
	return strings.HasPrefix(name, "exp")
}

// rejectSymlinkAlongPath verifies that target is contained within baseDir and no
// existing path component beneath baseDir is a symbolic link.
func rejectSymlinkAlongPath(baseDir, target string) error {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("archive path %q escapes root %q", target, baseDir)
	}
	if rel == "." {
		return nil
	}
	if hasWindowsTrailingDotOrSpace(rel) {
		return fmt.Errorf("archive path %q has unsafe trailing dot or space", target)
	}
	cur := cleanBase
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if os.IsNotExist(lerr) {
			return nil
		}
		if lerr != nil {
			return lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("archive path %q traverses symlink %q", target, cur)
		}
	}
	return nil
}

// validateArchiveStageJournal validates a staging journal before any move or
// rollback runs: ArchiveID and TaskID must match, every Relative must be a clean
// relative path under files/ (no absolutes, no ".."), every Source must match one
// of the exact server-derived paths under dataDir, and no path may traverse symlinks.
func validateArchiveStageJournal(dataDir, payloadDir string, expectedArchiveID int64, expectedTaskID string, expectedExplorationID int64, j archiveStageJournal) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("missing data directory")
	}
	if j.ArchiveID <= 0 {
		return fmt.Errorf("invalid archive_id %d", j.ArchiveID)
	}
	if expectedArchiveID > 0 && j.ArchiveID != expectedArchiveID {
		return fmt.Errorf("archive_id mismatch: got %d, want %d", j.ArchiveID, expectedArchiveID)
	}
	if !isValidArchiveTaskID(j.TaskID) {
		return fmt.Errorf("invalid task_id %q", j.TaskID)
	}
	if expectedTaskID != "" && j.TaskID != expectedTaskID {
		return fmt.Errorf("task_id mismatch: got %q, want %q", j.TaskID, expectedTaskID)
	}

	cleanDataDir := filepath.Clean(dataDir)
	allowedTaskSrc := filepath.Join(cleanDataDir, "tasks", j.TaskID)
	allowedTaskRel := "files/tasks/" + j.TaskID
	transcriptsDir := filepath.Join(cleanDataDir, "transcripts")

	for _, move := range j.Moves {
		if move.Relative == "" || filepath.IsAbs(move.Relative) || filepath.VolumeName(move.Relative) != "" ||
			strings.HasPrefix(move.Relative, "/") || strings.HasPrefix(move.Relative, "\\") ||
			hasTraversalSegment(move.Relative) || hasWindowsTrailingDotOrSpace(move.Relative) {
			return fmt.Errorf("invalid journal relative path %q", move.Relative)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(move.Relative, "\\", "/")))
		relSlash := filepath.ToSlash(cleanRel)
		if filepath.IsAbs(cleanRel) || !filepath.IsLocal(cleanRel) || cleanRel == "." || !strings.HasPrefix(relSlash, "files/") {
			return fmt.Errorf("journal relative path %q escapes payload/files", move.Relative)
		}
		if move.Source == "" || hasTraversalSegment(move.Source) {
			return fmt.Errorf("invalid journal source path %q", move.Source)
		}
		cleanSrc := filepath.Clean(move.Source)
		switch {
		case archivePathEqual(cleanSrc, allowedTaskSrc) && relSlash == allowedTaskRel:
		case archivePathEqual(filepath.Dir(cleanSrc), transcriptsDir) && filepath.ToSlash(filepath.Dir(cleanRel)) == "files/transcripts":
			name := filepath.Base(cleanSrc)
			if name != filepath.Base(cleanRel) || !isValidArchiveTranscriptName(name) {
				return fmt.Errorf("invalid journal transcript name %q", name)
			}
			if expectedExplorationID > 0 && !strings.HasPrefix(name, fmt.Sprintf("exp%d-", expectedExplorationID)) {
				return fmt.Errorf("journal transcript %q does not belong to exploration %d", name, expectedExplorationID)
			}
		default:
			return fmt.Errorf("journal move source %q (relative %q) is not a server-derived task archive path", move.Source, move.Relative)
		}
		if err := rejectSymlinkAlongPath(cleanDataDir, cleanSrc); err != nil {
			return err
		}
		if strings.TrimSpace(payloadDir) != "" {
			if err := rejectSymlinkAlongPath(payloadDir, filepath.Join(payloadDir, cleanRel)); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateArchiveRestoreJournal enforces the same server-derived path, DB
// identity (task_id / exploration_id), and symlink bounds on restore-journal.json
// before installing or rolling back moves.
func validateArchiveRestoreJournal(dataDir, extractedRoot string, expectedTaskID, expectedExplorationID int64, j archiveRestoreJournal) error {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(extractedRoot) == "" {
		return errors.New("missing restore directory")
	}
	if j.ArchiveID <= 0 || j.TaskID <= 0 {
		return fmt.Errorf("invalid restore journal ids archive=%d task=%d", j.ArchiveID, j.TaskID)
	}
	if expectedTaskID > 0 && j.TaskID != expectedTaskID {
		return fmt.Errorf("restore journal task_id mismatch: got %d, want %d", j.TaskID, expectedTaskID)
	}
	if j.ExplorationID < 0 {
		return fmt.Errorf("invalid restore journal exploration_id %d", j.ExplorationID)
	}
	if expectedExplorationID > 0 && j.ExplorationID > 0 && j.ExplorationID != expectedExplorationID {
		return fmt.Errorf("restore journal exploration_id mismatch: got %d, want %d", j.ExplorationID, expectedExplorationID)
	}
	taskID := strconv.FormatInt(j.TaskID, 10)
	cleanDataDir := filepath.Clean(dataDir)
	cleanExtracted := filepath.Clean(extractedRoot)
	allowedTaskSrc := filepath.Join(cleanExtracted, "files", "tasks", taskID)
	allowedTaskDst := filepath.Join(cleanDataDir, "tasks", taskID)
	transcriptsSrcDir := filepath.Join(cleanExtracted, "files", "transcripts")
	transcriptsDstDir := filepath.Join(cleanDataDir, "transcripts")

	for _, move := range j.Moves {
		if move.Source == "" || move.Destination == "" || hasTraversalSegment(move.Source) || hasTraversalSegment(move.Destination) {
			return fmt.Errorf("invalid restore journal move %+v", move)
		}
		cleanSrc := filepath.Clean(move.Source)
		cleanDst := filepath.Clean(move.Destination)
		switch {
		case archivePathEqual(cleanSrc, allowedTaskSrc) && archivePathEqual(cleanDst, allowedTaskDst):
		case archivePathEqual(filepath.Dir(cleanSrc), transcriptsSrcDir) && archivePathEqual(filepath.Dir(cleanDst), transcriptsDstDir):
			name := filepath.Base(cleanSrc)
			if name != filepath.Base(cleanDst) || !isValidArchiveTranscriptName(name) {
				return fmt.Errorf("invalid restore transcript name %q", name)
			}
			if expectedExplorationID > 0 && !strings.HasPrefix(name, fmt.Sprintf("exp%d-", expectedExplorationID)) {
				return fmt.Errorf("restore transcript %q does not belong to exploration %d", name, expectedExplorationID)
			}
		default:
			return fmt.Errorf("restore journal move %q -> %q is not a server-derived path", move.Source, move.Destination)
		}
		if err := rejectSymlinkAlongPath(cleanExtracted, cleanSrc); err != nil {
			return err
		}
		if err := rejectSymlinkAlongPath(cleanDataDir, cleanDst); err != nil {
			return err
		}
	}
	return nil
}

func (s *taskArchiveFileStage) resolvedDataDir() string {
	if strings.TrimSpace(s.dataDir) != "" {
		return s.dataDir
	}
	if strings.TrimSpace(s.root) == "" {
		return ""
	}
	// s.root is <dataDir>/archives/tasks/.staging/<archiveID>
	stagingDir := filepath.Dir(filepath.Clean(s.root))
	tasksDir := filepath.Dir(stagingDir)
	archivesDir := filepath.Dir(tasksDir)
	if filepath.Base(stagingDir) == ".staging" && filepath.Base(tasksDir) == "tasks" && filepath.Base(archivesDir) == "archives" {
		return filepath.Dir(archivesDir)
	}
	return ""
}
