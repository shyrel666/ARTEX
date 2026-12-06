package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestDraftGCConstants(t *testing.T) {
	if draftGCInitialDelay != 1*time.Minute {
		t.Fatalf("draftGCInitialDelay = %v, want 1m", draftGCInitialDelay)
	}
	if draftGCInterval != 6*time.Hour {
		t.Fatalf("draftGCInterval = %v, want 6h", draftGCInterval)
	}
	if draftGCTTL != 72*time.Hour {
		t.Fatalf("draftGCTTL = %v, want 72h", draftGCTTL)
	}
}

func TestDraftGCExpiryFreshnessAndNestedFiles(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	staleOld := createDraftFixture(t, m.dir, "stale_old_1", map[string]string{
		"uploads/app.apk": "old-payload",
	}, now.Add(-73*time.Hour))

	staleExact := createDraftFixture(t, m.dir, "stale_exact_72h", map[string]string{
		"uploads/exact.apk": "exact-boundary",
	}, now.Add(-draftGCTTL))

	staleEmpty := filepath.Join(m.dir, "drafts", "stale_empty_1")
	if err := os.MkdirAll(staleEmpty, 0o755); err != nil {
		t.Fatal(err)
	}
	setTreeModTime(t, staleEmpty, now.Add(-80*time.Hour))

	freshWithinTTL := createDraftFixture(t, m.dir, "fresh_recent_1", map[string]string{
		"uploads/recent.apk": "fresh-payload",
	}, now.Add(-71*time.Hour-59*time.Minute))

	nestedNewer := createDraftFixture(t, m.dir, "nested_newer_1", map[string]string{
		"uploads/old.bin":          "old-content",
		"uploads/nested/fresh.bin": "recent-content",
	}, now.Add(-80*time.Hour))
	// Bump only the deeply nested file; parent dirs remain older than 72h.
	nestedFreshFile := filepath.Join(nestedNewer, "uploads", "nested", "fresh.bin")
	freshTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(nestedFreshFile, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	if removed != 3 {
		t.Fatalf("removed = %d, want 3", removed)
	}

	assertPathMissing(t, staleOld)
	assertPathMissing(t, staleExact)
	assertPathMissing(t, staleEmpty)
	assertPathExists(t, freshWithinTTL)
	assertPathExists(t, nestedNewer)
	assertPathExists(t, nestedFreshFile)
}

func TestDraftGCSkipsInvalidNamesFilesAndSymlinks(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-100 * time.Hour)

	staleValid := createDraftFixture(t, m.dir, "valid_stale_1", map[string]string{
		"uploads/sample.bin": "stale",
	}, oldTime)

	invalidDot := createDraftFixture(t, m.dir, "bad.name", map[string]string{
		"uploads/a.bin": "keep",
	}, oldTime)
	invalidSpace := createDraftFixture(t, m.dir, "bad name", map[string]string{
		"uploads/a.bin": "keep",
	}, oldTime)
	invalidHidden := createDraftFixture(t, m.dir, ".hidden_draft", map[string]string{
		"uploads/a.bin": "keep",
	}, oldTime)

	strayFile := filepath.Join(m.dir, "drafts", "plain_file_1")
	if err := os.WriteFile(strayFile, []byte("not-a-dir"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(strayFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	outsideTarget := t.TempDir()
	outsideMarker := filepath.Join(outsideTarget, "preserve.txt")
	if err := os.WriteFile(outsideMarker, []byte("outside-data"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTreeModTime(t, outsideTarget, oldTime)

	linkPath := filepath.Join(m.dir, "drafts", "linked_draft_1")
	linkCreated := tryCreateDirLink(t, outsideTarget, linkPath)
	if linkCreated {
		t.Cleanup(func() { _ = os.Remove(linkPath) })
	}

	// Also place a nested link inside an otherwise stale draft directory to verify
	// nested symlinks/junctions are skipped safely without touching external files.
	nestedOutside := t.TempDir()
	nestedOutsideMarker := filepath.Join(nestedOutside, "nested_preserve.txt")
	if err := os.WriteFile(nestedOutsideMarker, []byte("nested-outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTreeModTime(t, nestedOutside, oldTime)
	nestedLinkDraft := createDraftFixture(t, m.dir, "nested_link_draft_1", map[string]string{
		"uploads/a.bin": "old",
	}, oldTime)
	nestedLinkPath := filepath.Join(nestedLinkDraft, "uploads", "escape_link")
	nestedLinkCreated := tryCreateDirLink(t, nestedOutside, nestedLinkPath)
	if nestedLinkCreated {
		t.Cleanup(func() { _ = os.Remove(nestedLinkPath) })
		setTreeModTime(t, filepath.Join(nestedLinkDraft, "uploads"), oldTime)
		if err := os.Chtimes(nestedLinkDraft, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	} else {
		// Remove fixture so expected removal count stays exact if OS blocks links.
		if err := os.RemoveAll(nestedLinkDraft); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}

	assertPathMissing(t, staleValid)
	assertPathExists(t, invalidDot)
	assertPathExists(t, invalidSpace)
	assertPathExists(t, invalidHidden)
	assertPathExists(t, strayFile)
	if linkCreated {
		assertPathExists(t, linkPath)
		assertPathExists(t, outsideMarker)
	}
	if nestedLinkCreated {
		assertPathExists(t, nestedLinkDraft)
		assertPathExists(t, nestedOutsideMarker)
	}
}

func TestDraftGCThreeTableReferenceProtectionAndLiteralMatching(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-96 * time.Hour)

	// 1. Live tasks (deleted_at IS NULL): POSIX + Windows paths with underscores.
	taskPosixDir := createDraftFixture(t, m.dir, "task_posix_1", map[string]string{"uploads/app.apk": "1"}, oldTime)
	taskWinDir := createDraftFixture(t, m.dir, "task_win_2", map[string]string{"uploads/app.apk": "2"}, oldTime)
	if _, err := m.pg.CreateTask("Analyze /var/lib/artex/data/drafts/task_posix_1/uploads/app.apk", "audit", nil, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.CreateTask(`Analyze X:\artex-data\drafts\task_win_2\uploads\app.apk`, "audit", nil, 0, 0); err != nil {
		t.Fatal(err)
	}

	// 2. Underscore literal-match regression check (must NOT behave like SQL LIKE wildcard):
	// DB references likeXprobe / winXprobe / prefix_10, while disk also has stale
	// like_probe / win_probe / prefix_1. Only the exact referenced IDs may be kept.
	likeRefDir := createDraftFixture(t, m.dir, "likeXprobe", map[string]string{"uploads/a.apk": "ref"}, oldTime)
	likeUnrefDir := createDraftFixture(t, m.dir, "like_probe", map[string]string{"uploads/a.apk": "stale"}, oldTime)
	winRefDir := createDraftFixture(t, m.dir, "winXprobe", map[string]string{"uploads/a.apk": "ref"}, oldTime)
	winUnrefDir := createDraftFixture(t, m.dir, "win_probe", map[string]string{"uploads/a.apk": "stale"}, oldTime)
	prefixRefDir := createDraftFixture(t, m.dir, "prefix_10", map[string]string{"uploads/a.apk": "ref"}, oldTime)
	prefixUnrefDir := createDraftFixture(t, m.dir, "prefix_1", map[string]string{"uploads/a.apk": "stale"}, oldTime)
	if _, err := m.pg.CreateTask(
		"Refs: /var/lib/artex/data/drafts/likeXprobe/uploads/a.apk "+
			`X:\artex-data\drafts\winXprobe\uploads\a.apk `+
			"/var/lib/artex/data/drafts/prefix_10/uploads/a.apk",
		"literal check", nil, 0, 0,
	); err != nil {
		t.Fatal(err)
	}

	// 3. Soft-deleted tasks (deleted_at IS NOT NULL) must NOT retain stale drafts.
	softDelPosixDir := createDraftFixture(t, m.dir, "soft_del_posix_1", map[string]string{"uploads/old.apk": "del"}, oldTime)
	softDelWinDir := createDraftFixture(t, m.dir, "soft_del_win_2", map[string]string{"uploads/old.apk": "del"}, oldTime)
	softTask1, err := m.pg.CreateTask("Analyze /var/lib/artex/data/drafts/soft_del_posix_1/uploads/old.apk", "soft1", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	softTask2, err := m.pg.CreateTask(`Analyze X:\artex-data\drafts\soft_del_win_2\uploads\old.apk`, "soft2", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET deleted_at = now() WHERE id IN ($1, $2)`, softTask1.ID, softTask2.ID); err != nil {
		t.Fatal(err)
	}

	// 4. task_archives (state <> 'delete_queued'): isolate from tasks.description by
	// storing draft paths ONLY in task_archives.task_description.
	archPosixDir := createDraftFixture(t, m.dir, "arch_posix_1", map[string]string{"uploads/arch.apk": "a1"}, oldTime)
	archWinDir := createDraftFixture(t, m.dir, "arch_win_2", map[string]string{"uploads/arch.apk": "a2"}, oldTime)
	archDelQPosixDir := createDraftFixture(t, m.dir, "arch_delq_posix_3", map[string]string{"uploads/arch.apk": "a3"}, oldTime)
	archDelQWinDir := createDraftFixture(t, m.dir, "arch_delq_win_4", map[string]string{"uploads/arch.apk": "a4"}, oldTime)

	insertArchiveFixture(t, m.pg, "ready", "Archived /var/lib/artex/data/drafts/arch_posix_1/uploads/arch.apk")
	insertArchiveFixture(t, m.pg, "archiving", `Archived X:\artex-data\drafts\arch_win_2\uploads\arch.apk`)
	insertArchiveFixture(t, m.pg, db.DeleteQueued, "Deleting /var/lib/artex/data/drafts/arch_delq_posix_3/uploads/arch.apk")
	insertArchiveFixture(t, m.pg, db.DeleteQueued, `Deleting X:\artex-data\drafts\arch_delq_win_4\uploads\arch.apk`)

	// 5. conversation_activities (summary and detail, POSIX + raw Windows + JSON-escaped Windows).
	convSumPosixDir := createDraftFixture(t, m.dir, "conv_sum_posix_1", map[string]string{"uploads/c1.apk": "c1"}, oldTime)
	convSumWinDir := createDraftFixture(t, m.dir, "conv_sum_win_2", map[string]string{"uploads/c2.apk": "c2"}, oldTime)
	convDetPosixDir := createDraftFixture(t, m.dir, "conv_det_posix_3", map[string]string{"uploads/c3.apk": "c3"}, oldTime)
	convDetWinDir := createDraftFixture(t, m.dir, "conv_det_win_4", map[string]string{"uploads/c4.apk": "c4"}, oldTime)
	convDetJSONDir := createDraftFixture(t, m.dir, "conv_det_json_5", map[string]string{"uploads/c5.apk": "c5"}, oldTime)

	conv, err := m.pg.CreateConversation("pentest", "draft gc refs", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, act := range []db.Activity{
		{Worker: "user", Kind: "user", Summary: "Check /var/lib/artex/data/drafts/conv_sum_posix_1/uploads/c1.apk"},
		{Worker: "user", Kind: "user", Summary: `Check X:\artex-data\drafts\conv_sum_win_2\uploads\c2.apk`},
		{Worker: "user", Kind: "user", Summary: "plain summary 1", Detail: "See /var/lib/artex/data/drafts/conv_det_posix_3/uploads/c3.apk"},
		{Worker: "user", Kind: "user", Summary: "plain summary 2", Detail: `See X:\artex-data\drafts\conv_det_win_4\uploads\c4.apk`},
		userActivityWithAttachments("user", "plain summary 3", []chatAttachment{
			{Name: "c5.apk", Path: "uploads/c5.apk", Size: 2, Abs: `X:\artex-data\drafts\conv_det_json_5\uploads\c5.apk`},
		}),
	} {
		if _, err := m.pg.AppendConvActivity(conv.ID, act); err != nil {
			t.Fatal(err)
		}
	}

	// 6. Plain unreferenced stale draft.
	orphanDir := createDraftFixture(t, m.dir, "orphan_stale_9", map[string]string{"uploads/orphan.apk": "o"}, oldTime)

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	// Expected removals: like_probe, win_probe, prefix_1, soft_del_posix_1,
	// soft_del_win_2, arch_delq_posix_3, arch_delq_win_4, orphan_stale_9 = 8.
	if removed != 8 {
		t.Fatalf("removed = %d, want 8", removed)
	}

	for _, kept := range []string{
		taskPosixDir,
		taskWinDir,
		likeRefDir,
		winRefDir,
		prefixRefDir,
		archPosixDir,
		archWinDir,
		convSumPosixDir,
		convSumWinDir,
		convDetPosixDir,
		convDetWinDir,
		convDetJSONDir,
	} {
		assertPathExists(t, kept)
	}

	for _, gone := range []string{
		likeUnrefDir,
		winUnrefDir,
		prefixUnrefDir,
		softDelPosixDir,
		softDelWinDir,
		archDelQPosixDir,
		archDelQWinDir,
		orphanDir,
	} {
		assertPathMissing(t, gone)
	}
}

func TestDraftGCFailSafeOnDBErrors(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-120 * time.Hour)

	t.Run("nil pg aborts without deleting", func(t *testing.T) {
		dataDir := t.TempDir()
		stale := createDraftFixture(t, dataDir, "nil_pg_stale_1", map[string]string{"uploads/a.bin": "x"}, oldTime)

		removed, err := sweepStaleDrafts(t.Context(), dataDir, nil, now, draftGCTTL)
		if err == nil {
			t.Fatal("expected error when pg is nil")
		}
		if removed != 0 {
			t.Fatalf("removed = %d, want 0", removed)
		}
		assertPathExists(t, stale)
	})

	t.Run("closed db aborts without deleting", func(t *testing.T) {
		t.Setenv(isolatedServerSchemaEnv, "")
		m := openRouteTestManager(t)
		stale := createDraftFixture(t, m.dir, "closed_db_stale_1", map[string]string{"uploads/a.bin": "x"}, oldTime)

		dsn, _, err := db.DSN()
		if err != nil {
			t.Fatal(err)
		}
		closedPG, err := db.Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if err := closedPG.Close(); err != nil {
			t.Fatal(err)
		}

		removed, err := sweepStaleDrafts(t.Context(), m.dir, closedPG, now, draftGCTTL)
		if err == nil {
			t.Fatal("expected error when db pool is closed")
		}
		if removed != 0 {
			t.Fatalf("removed = %d, want 0", removed)
		}
		assertPathExists(t, stale)
	})

	t.Run("query failure on third table aborts whole round", func(t *testing.T) {
		t.Setenv(isolatedServerSchemaEnv, "")
		m := openRouteTestManager(t)
		stale1 := createDraftFixture(t, m.dir, "err_table_stale_1", map[string]string{"uploads/a.bin": "x"}, oldTime)
		stale2 := createDraftFixture(t, m.dir, "err_table_stale_2", map[string]string{"uploads/b.bin": "y"}, oldTime)

		if _, err := m.pg.Exec(`DROP TABLE conversation_activities`); err != nil {
			t.Fatal(err)
		}

		removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
		if err == nil {
			t.Fatal("expected error when conversation_activities table is unavailable")
		}
		if removed != 0 {
			t.Fatalf("removed = %d, want 0", removed)
		}
		assertPathExists(t, stale1)
		assertPathExists(t, stale2)
	})

	t.Run("canceled context aborts without deleting", func(t *testing.T) {
		t.Setenv(isolatedServerSchemaEnv, "")
		m := openRouteTestManager(t)
		stale := createDraftFixture(t, m.dir, "canceled_ctx_stale_1", map[string]string{"uploads/a.bin": "x"}, oldTime)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		removed, err := sweepStaleDrafts(ctx, m.dir, m.pg, now, draftGCTTL)
		if err == nil {
			t.Fatal("expected context error")
		}
		if removed != 0 {
			t.Fatalf("removed = %d, want 0", removed)
		}
		assertPathExists(t, stale)
	})
}

func TestDraftGCLoopGracefulExitAndSweep(t *testing.T) {
	t.Run("runDraftGC exits immediately on cancel during initial delay", func(t *testing.T) {
		s := &Server{m: &Manager{dir: t.TempDir()}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			s.runDraftGC(ctx)
			close(done)
		}()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runDraftGC did not exit promptly after context cancellation")
		}
	})

	t.Run("loop sweeps stale draft and exits cleanly on cancel", func(t *testing.T) {
		t.Setenv(isolatedServerSchemaEnv, "")
		m := openRouteTestManager(t)
		stale := createDraftFixture(t, m.dir, "loop_stale_1", map[string]string{"uploads/a.bin": "x"}, time.Now().Add(-96*time.Hour))

		s := &Server{m: m}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			s.runDraftGCLoop(ctx, 5*time.Millisecond, 25*time.Millisecond, draftGCTTL)
			close(done)
		}()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Lstat(stale); os.IsNotExist(err) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		assertPathMissing(t, stale)

		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("runDraftGCLoop did not exit after cancel")
		}
	})
}

func createDraftFixture(t *testing.T, dataDir, draftID string, files map[string]string, modTime time.Time) string {
	t.Helper()
	draftDir := filepath.Join(dataDir, "drafts", draftID)
	if err := os.MkdirAll(draftDir, 0o755); err != nil {
		t.Fatalf("mkdir draft %s: %v", draftID, err)
	}
	for rel, content := range files {
		full := filepath.Join(draftDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir parent for %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write fixture %s: %v", full, err)
		}
	}
	setTreeModTime(t, draftDir, modTime)
	return draftDir
}

func setTreeModTime(t *testing.T, root string, ts time.Time) {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		paths = append(paths, path)
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	for i := len(paths) - 1; i >= 0; i-- {
		if err := os.Chtimes(paths[i], ts, ts); err != nil {
			t.Fatalf("chtimes %s: %v", paths[i], err)
		}
	}
}

func insertArchiveFixture(t *testing.T, pg *db.DB, state, taskDescription string) {
	t.Helper()
	// Keep tasks.description free of any draft path so protection is proven to come
	// strictly from task_archives.task_description.
	task, err := pg.CreateTask("unrelated live description", "archive goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task for archive fixture: %v", err)
	}
	if _, err := pg.Exec(`
INSERT INTO task_archives(task_id, state, task_name, task_description, task_goal)
VALUES ($1, $2, 'archived', $3, 'archive goal')`, task.ID, state, taskDescription); err != nil {
		t.Fatalf("insert task_archives fixture (%s): %v", state, err)
	}
}

func tryCreateDirLink(t *testing.T, target, link string) bool {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return true
	} else if runtime.GOOS != "windows" {
		t.Fatalf("symlink %s -> %s failed: %v", link, target, err)
	}
	cmd := exec.Command("cmd", "/c", "mklink", "/J", link, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Logf("skipping link assertion on windows (symlink and junction unavailable: %v: %s)", err, strings.TrimSpace(string(out)))
		return false
	}
	return true
}

func TestDraftGCCaseInsensitiveReferenceMatching(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-96 * time.Hour)

	taskDir := createDraftFixture(t, m.dir, "case_task_1", map[string]string{"uploads/a.apk": "1"}, oldTime)
	archDir := createDraftFixture(t, m.dir, "case_arch_2", map[string]string{"uploads/b.apk": "2"}, oldTime)
	convDir := createDraftFixture(t, m.dir, "case_conv_3", map[string]string{"uploads/c.apk": "3"}, oldTime)
	orphanDir := createDraftFixture(t, m.dir, "case_orphan_4", map[string]string{"uploads/d.apk": "4"}, oldTime)

	if _, err := m.pg.CreateTask(`Analyze X:\artex-data\DRAFTS\CASE_TASK_1\uploads\a.apk`, "case check", nil, 0, 0); err != nil {
		t.Fatal(err)
	}
	insertArchiveFixture(t, m.pg, "ready", "Archived /var/lib/artex/DRAFTS/Case_Arch_2/uploads/b.apk")

	conv, err := m.pg.CreateConversation("pentest", "case gc refs", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AppendConvActivity(conv.ID, userActivityWithAttachments("user", "attach", []chatAttachment{
		{Name: "c.apk", Path: "uploads/c.apk", Size: 1, Abs: `X:\artex-data\DRAFTS\Case_Conv_3\uploads\c.apk`},
	})); err != nil {
		t.Fatal(err)
	}

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	assertPathExists(t, taskDir)
	assertPathExists(t, archDir)
	assertPathExists(t, convDir)
	assertPathMissing(t, orphanDir)
}

func TestDraftGCRechecksModTimeBeforeDelete(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-96 * time.Hour)

	touchedDir := createDraftFixture(t, m.dir, "concurrent_touch_1", map[string]string{"uploads/a.apk": "old"}, oldTime)
	staleDir := createDraftFixture(t, m.dir, "concurrent_stale_2", map[string]string{"uploads/b.apk": "old"}, oldTime)

	prevHook := draftGCBeforeDeleteHook
	draftGCBeforeDeleteHook = func(draftID, path string) {
		if draftID != "concurrent_touch_1" {
			return
		}
		// Simulate an upload writing into the draft right before os.RemoveAll.
		freshFile := filepath.Join(path, "uploads", "new.apk")
		_ = os.WriteFile(freshFile, []byte("fresh"), 0o644)
		freshTS := now.Add(-1 * time.Minute)
		_ = os.Chtimes(freshFile, freshTS, freshTS)
	}
	t.Cleanup(func() { draftGCBeforeDeleteHook = prevHook })

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	assertPathExists(t, touchedDir)
	assertPathExists(t, filepath.Join(touchedDir, "uploads", "new.apk"))
	assertPathMissing(t, staleDir)
}

func TestDraftGCProtectsTemplatesGoalsAndMixedSeparators(t *testing.T) {
	m := openRouteTestManager(t)
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-96 * time.Hour)

	taskGoalDir := createDraftFixture(t, m.dir, "task_goal_1", map[string]string{"uploads/a.apk": "1"}, oldTime)
	archGoalDir := createDraftFixture(t, m.dir, "arch_goal_2", map[string]string{"uploads/b.apk": "2"}, oldTime)
	tmplDescDir := createDraftFixture(t, m.dir, "tmpl_desc_3", map[string]string{"uploads/c.apk": "3"}, oldTime)
	tmplGoalDir := createDraftFixture(t, m.dir, "tmpl_goal_4", map[string]string{"uploads/d.apk": "4"}, oldTime)
	mixedWinSlashDir := createDraftFixture(t, m.dir, "mixed_win_slash_5", map[string]string{"uploads/e.apk": "5"}, oldTime)
	mixedSlashWinDir := createDraftFixture(t, m.dir, "mixed_slash_win_6", map[string]string{"uploads/f.apk": "6"}, oldTime)
	mixedJSONSlashDir := createDraftFixture(t, m.dir, "mixed_json_slash_7", map[string]string{"uploads/g.apk": "7"}, oldTime)
	orphanDir := createDraftFixture(t, m.dir, "orphan_goal_8", map[string]string{"uploads/h.apk": "8"}, oldTime)

	// Task goal references draft (description does not).
	if _, err := m.pg.CreateTask("plain task description", "verify /var/lib/artex/drafts/task_goal_1/uploads/a.apk", nil, 0, 0); err != nil {
		t.Fatal(err)
	}
	// Task description with mixed Windows/POSIX separators.
	if _, err := m.pg.CreateTask(
		`Inspect D:\artex\drafts\mixed_win_slash_5/uploads/e.apk and D:/artex/drafts/mixed_slash_win_6\uploads\f.apk`,
		"mixed sep check", nil, 0, 0,
	); err != nil {
		t.Fatal(err)
	}
	// Archived task goal references draft (task_description does not).
	archTask, err := m.pg.CreateTask("plain desc", "plain goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`
INSERT INTO task_archives(task_id, state, task_name, task_description, task_goal)
VALUES ($1, 'ready', 'arch-goal', 'plain archived desc', $2)`,
		archTask.ID, `Goal refs X:\data\drafts\arch_goal_2\uploads\b.apk`); err != nil {
		t.Fatal(err)
	}
	// Task template description and goal reference drafts.
	if _, err := m.pg.CreateTaskTemplate(db.TaskTemplateInput{
		Name:        "draft-protected-template",
		Description: "Template desc /data/drafts/tmpl_desc_3/uploads/c.apk",
		Goal:        `Template goal D:\data\drafts\tmpl_goal_4\uploads\d.apk`,
	}); err != nil {
		t.Fatal(err)
	}
	// Conversation detail with JSON-escaped backslash + forward slash mix.
	conv, err := m.pg.CreateConversation("pentest", "mixed json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AppendConvActivity(conv.ID, db.Activity{
		Worker:  "user",
		Kind:    "user",
		Summary: "mixed json ref",
		Detail:  `{"path":"D:\\artex\\drafts\\mixed_json_slash_7/uploads/g.apk"}`,
	}); err != nil {
		t.Fatal(err)
	}

	removed, err := sweepStaleDrafts(t.Context(), m.dir, m.pg, now, draftGCTTL)
	if err != nil {
		t.Fatalf("sweepStaleDrafts failed: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	for _, kept := range []string{
		taskGoalDir,
		archGoalDir,
		tmplDescDir,
		tmplGoalDir,
		mixedWinSlashDir,
		mixedSlashWinDir,
		mixedJSONSlashDir,
	} {
		assertPathExists(t, kept)
	}
	assertPathMissing(t, orphanDir)
}

type draftGCFakeDriver struct{}
type draftGCFakeConn struct{}
type draftGCFakeRows struct {
	rows []string
	idx  int
}

var (
	registerDraftGCFakeDriverOnce sync.Once
	draftGCFakeMu                 sync.Mutex
	draftGCFakeLastQuery          string
	draftGCFakeReturnRows         []string
)

func (draftGCFakeDriver) Open(string) (driver.Conn, error)  { return draftGCFakeConn{}, nil }
func (draftGCFakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (draftGCFakeConn) Close() error                        { return nil }
func (draftGCFakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (draftGCFakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	draftGCFakeMu.Lock()
	draftGCFakeLastQuery = query
	cp := append([]string(nil), draftGCFakeReturnRows...)
	draftGCFakeMu.Unlock()
	return &draftGCFakeRows{rows: cp}, nil
}

func (r *draftGCFakeRows) Columns() []string { return []string{"txt"} }
func (r *draftGCFakeRows) Close() error      { return nil }
func (r *draftGCFakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	dest[0] = r.rows[r.idx]
	r.idx++
	return nil
}

func TestDraftGCOfflineMixedSeparatorsAndQueryCoverage(t *testing.T) {
	// 1. Direct collectDraftRefs mixed-separator verification.
	want := map[string]struct{}{
		"posix_1":      {},
		"win_2":        {},
		"json_3":       {},
		"win_slash_4":  {},
		"slash_win_5":  {},
		"json_slash_6": {},
		"slash_json_7": {},
		"prefix_1":     {},
		"unmatched_9":  {},
	}
	found := map[string]struct{}{}
	sample := strings.Join([]string{
		"/var/data/drafts/posix_1/uploads/a.apk",
		`D:\data\drafts\win_2\uploads\b.apk`,
		`{"abs":"D:\\data\\drafts\\json_3\\uploads\\c.apk"}`,
		`D:\data\drafts\win_slash_4/uploads/d.apk`,
		`D:/data/drafts/slash_win_5\uploads\e.apk`,
		`{"abs":"D:\\data\\drafts\\json_slash_6/uploads/f.apk"}`,
		`{"abs":"D:/data/drafts/slash_json_7\\uploads\\g.apk"}`,
		"/var/data/drafts/prefix_10/uploads/h.apk",
	}, "\n")
	collectDraftRefs(sample, want, found)

	for _, id := range []string{"posix_1", "win_2", "json_3", "win_slash_4", "slash_win_5", "json_slash_6", "slash_json_7"} {
		if _, ok := found[id]; !ok {
			t.Fatalf("collectDraftRefs missed %q (found=%v)", id, found)
		}
	}
	for _, id := range []string{"prefix_1", "unmatched_9"} {
		if _, ok := found[id]; ok {
			t.Fatalf("collectDraftRefs falsely matched %q", id)
		}
	}

	// 2. Verify findReferencedDraftIDs SQL scans tasks.goal, task_archives.task_goal, and task_templates.
	registerDraftGCFakeDriverOnce.Do(func() {
		sql.Register("artex_test_draftgc_fake", draftGCFakeDriver{})
	})
	rawDB, err := sql.Open("artex_test_draftgc_fake", "")
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()

	draftGCFakeMu.Lock()
	draftGCFakeLastQuery = ""
	draftGCFakeReturnRows = []string{
		`template goal D:\data\drafts\tmpl_ref_1/uploads/x.apk`,
	}
	draftGCFakeMu.Unlock()

	pg := &db.DB{DB: rawDB}
	refs, err := findReferencedDraftIDs(t.Context(), pg, []draftCandidate{
		{id: "tmpl_ref_1"},
		{id: "orphan_2"},
	})
	if err != nil {
		t.Fatalf("findReferencedDraftIDs: %v", err)
	}
	if _, ok := refs["tmpl_ref_1"]; !ok {
		t.Fatalf("expected tmpl_ref_1 to be referenced, got %v", refs)
	}
	if _, ok := refs["orphan_2"]; ok {
		t.Fatalf("orphan_2 should not be referenced, got %v", refs)
	}

	draftGCFakeMu.Lock()
	q := strings.ToLower(draftGCFakeLastQuery)
	draftGCFakeMu.Unlock()
	for _, fragment := range []string{"from tasks", "goal", "from task_archives", "task_goal", "from task_templates", "from conversation_activities"} {
		if !strings.Contains(q, fragment) {
			t.Fatalf("findReferencedDraftIDs SQL missing %q:\n%s", fragment, q)
		}
	}
}
