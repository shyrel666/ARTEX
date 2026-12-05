package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	draftGCInitialDelay = 1 * time.Minute
	draftGCInterval     = 6 * time.Hour
	draftGCTTL          = 72 * time.Hour
)

var errDraftContainsSymlink = errors.New("draft directory contains symlink or irregular entry")

// runDraftGC periodically cleans stale staging upload directories under
// <dataDir>/drafts/ once their newest modification time is at least draftGCTTL
// old and no live task, active task archive, or conversation activity
// references them. Exits cleanly when ctx is canceled.
func (s *Server) runDraftGC(ctx context.Context) {
	s.runDraftGCLoop(ctx, draftGCInitialDelay, draftGCInterval, draftGCTTL)
}

func (s *Server) runDraftGCLoop(ctx context.Context, initialDelay, interval, ttl time.Duration) {
	if s == nil || s.m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if initialDelay > 0 {
		initial := time.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			initial.Stop()
			return
		case <-initial.C:
		}
	}

	runOnce := func(now time.Time) {
		removed, err := sweepStaleDrafts(ctx, s.m.dir, s.m.pg, now, ttl)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				log.Printf("[draftgc] sweep failed: %v", err)
			}
			return
		}
		if removed > 0 {
			log.Printf("[draftgc] removed %d stale draft dir(s)", removed)
		}
	}

	runOnce(time.Now())

	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			runOnce(now)
		}
	}
}

type draftCandidate struct {
	id     string
	path   string
	newest time.Time
}

// draftGCBeforeDeleteHook is nil in production; tests may set it to simulate
// concurrent writes occurring between DB reference checks and os.RemoveAll.
var draftGCBeforeDeleteHook func(draftID, path string)

// sweepStaleDrafts scans direct subdirectories of <dataDir>/drafts/ matching
// safeChatID (skipping symlinks, reparse/irregular entries, non-directories,
// and escaping paths), checks recursive tree newest ModTime >= ttl against now,
// verifies zero references in tasks, task_archives, and conversation_activities
// for both POSIX and Windows paths, and deletes only confirmed unreferenced
// stale directories.
//
// Fail-safe: when pg is nil or any DB query fails, the sweep aborts immediately
// without deleting any directory.
func sweepStaleDrafts(ctx context.Context, dataDir string, pg *db.DB, now time.Time, ttl time.Duration) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if pg == nil {
		return 0, errors.New("draft gc requires database connection")
	}
	if strings.TrimSpace(dataDir) == "" {
		return 0, errors.New("draft gc requires non-empty dataDir")
	}
	if ttl <= 0 {
		return 0, errors.New("draft gc requires positive ttl")
	}

	draftsRoot := filepath.Join(dataDir, "drafts")
	absRoot, err := filepath.Abs(draftsRoot)
	if err != nil {
		return 0, fmt.Errorf("resolve drafts root: %w", err)
	}
	rootInfo, err := os.Lstat(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat drafts root: %w", err)
	}
	if rootInfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !rootInfo.IsDir() {
		return 0, nil
	}
	evalRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return 0, fmt.Errorf("eval drafts root: %w", err)
	}

	entries, err := os.ReadDir(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read drafts dir: %w", err)
	}

	var stale []draftCandidate
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		name := entry.Name()
		candidatePath, linfo, ok := containedDirectDraftDir(absRoot, evalRoot, name)
		if !ok {
			continue
		}
		newest, err := draftTreeLatestModTime(ctx, candidatePath, linfo.ModTime())
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			// Fail-safe for this candidate: skip if tree cannot be verified safely.
			continue
		}
		if now.Sub(newest) < ttl {
			continue
		}
		stale = append(stale, draftCandidate{id: name, path: candidatePath, newest: newest})
	}

	if len(stale) == 0 {
		return 0, nil
	}

	// Verify DB references for every stale candidate before deleting anything;
	// any DB failure aborts the whole sweep round with zero deletions.
	var toDelete []draftCandidate
	for _, cand := range stale {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		referenced, err := isDraftReferenced(ctx, pg, cand.id)
		if err != nil {
			return 0, fmt.Errorf("check draft %q references: %w", cand.id, err)
		}
		if !referenced {
			toDelete = append(toDelete, cand)
		}
	}

	removed := 0
	var removeErrs []error
	for _, cand := range toDelete {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		if hook := draftGCBeforeDeleteHook; hook != nil {
			hook(cand.id, cand.path)
		}
		candidatePath, linfo, ok := containedDirectDraftDir(absRoot, evalRoot, cand.id)
		if !ok {
			continue
		}
		// Re-check latest ModTime right before deletion so a concurrent upload
		// writing into this draft during DB reference queries is never removed.
		latest, err := draftTreeLatestModTime(ctx, candidatePath, linfo.ModTime())
		if err != nil {
			if ctx.Err() != nil {
				return removed, ctx.Err()
			}
			continue
		}
		if latest.After(cand.newest) || now.Sub(latest) < ttl {
			continue
		}
		if err := os.RemoveAll(candidatePath); err != nil {
			removeErrs = append(removeErrs, fmt.Errorf("remove draft %q: %w", cand.id, err))
			continue
		}
		removed++
	}
	return removed, errors.Join(removeErrs...)
}

func containedDirectDraftDir(absRoot, evalRoot, name string) (string, os.FileInfo, bool) {
	if !safeChatID.MatchString(name) {
		return "", nil, false
	}
	candidate := filepath.Join(absRoot, name)
	rel, err := filepath.Rel(absRoot, filepath.Clean(candidate))
	if err != nil || rel != name {
		return "", nil, false
	}
	linfo, err := os.Lstat(candidate)
	if err != nil {
		return "", nil, false
	}
	if linfo.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !linfo.IsDir() {
		return "", nil, false
	}
	evalCand, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", nil, false
	}
	evalRel, err := filepath.Rel(evalRoot, evalCand)
	if err != nil || evalRel == "." || evalRel == ".." ||
		strings.HasPrefix(evalRel, ".."+string(filepath.Separator)) ||
		strings.ContainsAny(evalRel, `/\`) ||
		!strings.EqualFold(evalRel, name) {
		return "", nil, false
	}
	return candidate, linfo, true
}

func draftTreeLatestModTime(ctx context.Context, root string, initial time.Time) (time.Time, error) {
	newest := initial
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		if path != root && d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return errDraftContainsSymlink
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
		return nil
	})
	return newest, err
}

// isDraftReferenced checks whether draftID is referenced in live tasks,
// non-delete-queued task archives, or conversation activities using strict
// literal case-insensitive strpos(LOWER(...), LOWER(...)) matching (never SQL
// LIKE, so backslashes and underscores in safeChatID are matched literally).
// Covers POSIX paths (drafts/<id>/), raw Windows paths (drafts\<id>\), and
// JSON-escaped Windows paths (drafts\\<id>\\) such as attachment payloads
// persisted in conversation_activities.detail.
func isDraftReferenced(ctx context.Context, pg *db.DB, draftID string) (bool, error) {
	posixPattern := "drafts/" + draftID + "/"
	winPattern := `drafts\` + draftID + `\`
	winJSONPattern := `drafts\\` + draftID + `\\`

	var referenced bool
	err := pg.QueryRowContext(ctx, `
SELECT
	EXISTS (
		SELECT 1 FROM tasks
		WHERE deleted_at IS NULL
		  AND (
			  strpos(LOWER(COALESCE(description, '')), LOWER($1)) > 0
			  OR strpos(LOWER(COALESCE(description, '')), LOWER($2)) > 0
			  OR strpos(LOWER(COALESCE(description, '')), LOWER($3)) > 0
		  )
	)
	OR EXISTS (
		SELECT 1 FROM task_archives
		WHERE state <> 'delete_queued'
		  AND (
			  strpos(LOWER(COALESCE(task_description, '')), LOWER($1)) > 0
			  OR strpos(LOWER(COALESCE(task_description, '')), LOWER($2)) > 0
			  OR strpos(LOWER(COALESCE(task_description, '')), LOWER($3)) > 0
		  )
	)
	OR EXISTS (
		SELECT 1 FROM conversation_activities
		WHERE strpos(LOWER(COALESCE(summary, '')), LOWER($1)) > 0
		   OR strpos(LOWER(COALESCE(summary, '')), LOWER($2)) > 0
		   OR strpos(LOWER(COALESCE(summary, '')), LOWER($3)) > 0
		   OR strpos(LOWER(COALESCE(detail, '')), LOWER($1)) > 0
		   OR strpos(LOWER(COALESCE(detail, '')), LOWER($2)) > 0
		   OR strpos(LOWER(COALESCE(detail, '')), LOWER($3)) > 0
	)`, posixPattern, winPattern, winJSONPattern).Scan(&referenced)
	if err != nil {
		return false, err
	}
	return referenced, nil
}
