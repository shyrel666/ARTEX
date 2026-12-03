package db

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// mustIntent / mustNode / mustLink are terse builders for the delete-cascade tests.
func mustIntent(t *testing.T, es *ExplorationStore, summary string) int64 {
	t.Helper()
	id, err := es.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustNode(t *testing.T, es *ExplorationStore, kind, summary string) int64 {
	t.Helper()
	id, err := es.AddNode(kind, map[string]any{"summary": summary}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustLink(t *testing.T, es *ExplorationStore, from int64, rel string, to int64) {
	t.Helper()
	if err := es.Link(from, rel, to); err != nil {
		t.Fatal(err)
	}
}

func gone(t *testing.T, es *ExplorationStore, id int64) bool {
	t.Helper()
	n, err := es.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	return n == nil
}

// TestSoftDeleteIntent 假删除置 deleted + delete_reason,保留节点。
func TestSoftDeleteIntent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("soft delete", "假删除")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intent := mustIntent(t, es, "待删意图")
	if claimed, err := es.ClaimIntent(intent, "worker"); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	if _, err := es.SoftDeleteIntent(intent, "正在执行"); !errors.Is(err, ErrIntentStateConflict) {
		t.Fatalf("soft delete running intent: %v", err)
	}
	if err := es.SetIntentState(intent, "paused"); err != nil {
		t.Fatal(err)
	}
	summary, err := es.SoftDeleteIntent(intent, "方向判断错误")
	if err != nil {
		t.Fatal(err)
	}
	if summary != "待删意图" {
		t.Fatalf("summary=%q, want 待删意图", summary)
	}
	n, err := es.GetNode(intent)
	if err != nil || n == nil {
		t.Fatalf("intent removed by soft delete: n=%+v err=%v", n, err)
	}
	if n.State != StateIntentDeleted || n.DeleteReason != "方向判断错误" {
		t.Fatalf("state=%q delete_reason=%q, want deleted/方向判断错误", n.State, n.DeleteReason)
	}
	// 待领(open)意图也允许假删除。
	openIntent := mustIntent(t, es, "待领意图")
	if _, err := es.SoftDeleteIntent(openIntent, "方向不需要了"); err != nil {
		t.Fatalf("soft delete open intent: %v", err)
	}
	if n, err := es.GetNode(openIntent); err != nil || n == nil || n.State != StateIntentDeleted {
		t.Fatalf("open intent not soft-deleted: n=%+v err=%v", n, err)
	}

	// 已删除(deleted)等其它状态不能再假删除。
	if _, err := es.SoftDeleteIntent(intent, "再删"); err == nil {
		t.Fatal("soft-deleting an already-deleted intent unexpectedly succeeded")
	}
}

// TestHardDeleteCascadesExclusiveDescendants 真删除沿链路级联删除独占子孙到叶子。
func TestHardDeleteCascadesExclusiveDescendants(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard cascade", "级联删除")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// intent1 --yields--> fact1 --derived_from--> intent2 --yields--> fact2(叶子)
	intent1 := mustIntent(t, es, "根意图")
	fact1 := mustNode(t, es, KindFact, "事实1")
	mustLink(t, es, intent1, RelYields, fact1)
	intent2 := mustIntent(t, es, "衍生意图")
	mustLink(t, es, fact1, RelDerivedFrom, intent2)
	fact2 := mustNode(t, es, KindFact, "事实2")
	mustLink(t, es, intent2, RelYields, fact2)

	if claimed, err := es.ClaimIntent(intent2, "worker"); err != nil || !claimed {
		t.Fatalf("claim descendant: claimed=%v err=%v", claimed, err)
	}
	var running *RunningIntentConflict
	if _, err := es.CancelIntent(intent1); !errors.As(err, &running) || !slices.Equal(running.IntentIDs, []int64{intent2}) {
		t.Fatalf("hard delete should report running descendant %d: %v", intent2, err)
	}
	if gone(t, es, intent1) || gone(t, es, fact2) {
		t.Fatal("deletion partially committed before descendant stopped")
	}
	if err := es.SetIntentState(intent2, "paused"); err != nil {
		t.Fatal(err)
	}

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}
	if cleanup.Intents != 2 || cleanup.Facts != 2 {
		t.Fatalf("cleanup=%+v, want 2 intents / 2 facts", cleanup)
	}
	for _, id := range []int64{intent1, fact1, intent2, fact2} {
		if !gone(t, es, id) {
			t.Fatalf("node %d survived cascade", id)
		}
	}
}

// TestHardDeletePreservesSharedAndGoal 真删除保留共享子孙(还有其它父)与目标。
func TestHardDeletePreservesSharedAndGoal(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("hard preserve", "保留共享/目标")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	goal, err := es.AddGoal(map[string]any{"text": "拿下后台"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	// intent1 独占 finding(proves goal),intent1 与 intentX 共享 fact1(fact1 衍生出 intent2)。
	intent1 := mustIntent(t, es, "待删意图")
	intentX := mustIntent(t, es, "旁路意图")
	finding := mustNode(t, es, KindFinding, "漏洞")
	mustLink(t, es, intent1, RelYields, finding)
	mustLink(t, es, finding, RelProves, goal)
	shared := mustNode(t, es, KindFact, "共享事实")
	mustLink(t, es, intent1, RelYields, shared)
	mustLink(t, es, intentX, RelYields, shared)
	intent2 := mustIntent(t, es, "由共享事实衍生")
	mustLink(t, es, shared, RelDerivedFrom, intent2)

	cleanup, err := es.CancelIntent(intent1)
	if err != nil {
		t.Fatal(err)
	}
	// 只删 intent1 与其独占的 finding;shared(有 intentX 父)及其下游 intent2、goal 全保留。
	if cleanup.Intents != 1 || cleanup.Findings != 1 || cleanup.Facts != 0 {
		t.Fatalf("cleanup=%+v, want 1 intent / 1 finding / 0 fact", cleanup)
	}
	if !gone(t, es, intent1) || !gone(t, es, finding) {
		t.Fatal("intent1/finding should be removed")
	}
	for _, id := range []int64{goal, intentX, shared, intent2} {
		if gone(t, es, id) {
			t.Fatalf("node %d was wrongly cascaded", id)
		}
	}
}

func TestHardDeleteWaitsForConcurrentIncomingEdge(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("concurrent cascade", "preserve a newly shared node")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	root := mustIntent(t, es, "root")
	other := mustIntent(t, es, "shared parent")
	fact := mustNode(t, es, KindFact, "shared fact")
	mustLink(t, es, root, RelYields, fact)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var writerPID int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,$3,$4)`,
		expID, other, RelYields, fact); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() {
		_, err := es.CancelIntentContext(ctx, root)
		deleted <- err
	}()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := d.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
			AND $1=ANY(pg_blocking_pids(pid)))`, writerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-deleted:
			t.Fatalf("deletion completed before link transaction committed: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-deleted:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !gone(t, es, root) || gone(t, es, fact) {
		t.Fatal("deletion should remove the root and preserve the newly shared fact")
	}
}

func TestHardDeleteRejectsTerminalRoot(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("terminal intent", "preserve completed work")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	root := mustIntent(t, es, "completed intent")
	if err := es.SetIntentState(root, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := es.CancelIntent(root); !errors.Is(err, ErrIntentStateConflict) {
		t.Fatalf("deletion of completed intent: %v", err)
	}
	if gone(t, es, root) {
		t.Fatal("completed intent was deleted")
	}
}

func TestIntentCleanupLocksTaskBeforeIntent(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("cleanup lock order", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	for _, mode := range []string{"soft", "discard"} {
		t.Run(mode, func(t *testing.T) {
			worker, pid := openSingleConnectionTestDB(t, dsn)
			store := worker.Exploration(task.ExplorationID)
			intent := mustIntent(t, store, mode)
			holder, err := d.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer holder.Rollback()
			var id int64
			if err := holder.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task.ID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if mode == "soft" {
					_, err := store.SoftDeleteIntentContext(t.Context(), intent, "fixture")
					done <- err
				} else {
					done <- store.DiscardOpenIntent(intent)
				}
			}()
			if err := waitForBackendBlock(d, pid, done); err != nil {
				t.Fatal(err)
			}
			if err := holder.QueryRow(`SELECT id FROM exploration_nodes WHERE id=$1 FOR UPDATE NOWAIT`, intent).Scan(&id); err != nil {
				t.Fatalf("intent locked while waiting for its task: %v", err)
			}
			if err := holder.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := waitForMutationResult(done); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDiscardOpenIntentLockOrderAndAlreadyDeleted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("discard lock order", "avoid deadlock with hard delete")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	root := mustIntent(t, es, "root")
	fact := mustNode(t, es, KindFact, "fact")
	child := mustIntent(t, es, "follow-up")
	mustLink(t, es, root, RelYields, fact)
	mustLink(t, es, fact, RelDerivedFrom, child)
	if _, err := es.AppendActivity(Activity{NodeID: &child, Worker: "system", Kind: "text", Summary: "audit"}); err != nil {
		t.Fatal(err)
	}

	// Simulate CancelIntent holding FOR UPDATE on exploration_nodes(child)
	// before deleting activity(node_id=child). DiscardOpenIntent must block on
	// exploration_nodes first instead of locking activity in reverse order.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var holderPID int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 FOR UPDATE`, child, expID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}

	discardErr := make(chan error, 1)
	go func() {
		discardErr <- es.DiscardOpenIntent(child)
	}()

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := d.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
			AND $1=ANY(pg_blocking_pids(pid)))`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-discardErr:
			t.Fatalf("DiscardOpenIntent finished while exploration_nodes lock was held: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}

	// Now delete activity and the node in CancelIntent's order — must not deadlock.
	if _, err := tx.ExecContext(ctx, `DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2`, expID, child); err != nil {
		t.Fatalf("activity delete deadlocked or failed: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, child, expID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-discardErr:
		if err != nil {
			t.Fatalf("DiscardOpenIntent after concurrent hard delete returned error: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// A claimed (non-open) intent must still be rejected without deleting its activity.
	runningIntent := mustIntent(t, es, "running")
	if _, err := es.AppendActivity(Activity{NodeID: &runningIntent, Worker: "system", Kind: "text", Summary: "keep"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ClaimIntent(runningIntent, "worker"); err != nil || !ok {
		t.Fatalf("claim runningIntent: %v %v", ok, err)
	}
	if err := es.DiscardOpenIntent(runningIntent); err == nil {
		t.Fatal("DiscardOpenIntent unexpectedly succeeded for running intent")
	}
	var actCount int
	if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND node_id=$2`, expID, runningIntent).Scan(&actCount); err != nil || actCount != 1 {
		t.Fatalf("running intent activity count=%d err=%v, want 1", actCount, err)
	}
}
