package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/artex/db"
)

type lifecycleLogDB struct {
	write func(context.Context, string) (int64, error)
}

func (l lifecycleLogDB) RecentLogsContext(context.Context, int) ([]*db.DBLog, error) {
	return nil, nil
}

func (l lifecycleLogDB) InsertLogContext(ctx context.Context, _, _, text string) (int64, error) {
	return l.write(ctx, text)
}

func TestLogSinkRebindWaitsForOldInsert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sink := &logSinkT{cap: 4}
		entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		old := sink.bindWriter(t.Context(), lifecycleLogDB{func(ctx context.Context, _ string) (int64, error) {
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			return 0, ctx.Err()
		}})
		sink.add(LogLine{Text: "old"})
		<-entered

		bound := make(chan func(), 1)
		var writes []string
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			bound <- sink.bindWriter(ctx, lifecycleLogDB{func(_ context.Context, text string) (int64, error) {
				writes = append(writes, text)
				return 42, nil
			}})
		}()
		<-canceled
		synctest.Wait()
		select {
		case <-bound:
			t.Fatal("replacement returned before the previous insert finished")
		default:
		}
		close(release)
		stop := <-bound
		old() // A late Close on the old server must leave the replacement bound.
		sink.add(LogLine{Text: "new"})
		synctest.Wait()
		lines, _ := sink.recent(0, 0)
		if len(writes) != 1 || writes[0] != "new" || len(lines) != 2 || lines[1].DBID != 42 {
			t.Fatalf("replacement writes = %v, ring = %+v", writes, lines)
		}
		cancel()
		synctest.Wait()
		if sink.writer != nil {
			t.Fatal("parent cancellation left the log writer attached")
		}
		stop()
		stop()
		sink.add(LogLine{Text: "after stop"})
		if len(writes) != 1 {
			t.Fatalf("writes after stop = %v", writes)
		}
	})
}

func TestLLMHealthWritesUseServerWorkAdmission(t *testing.T) {
	// A closed pool makes the initial best-effort restore local and immediate.
	pool, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	submitted := 0
	reg := newLLMHealthRegistry(t.Context(), &db.DB{DB: pool}, func(func()) bool {
		submitted++
		return false // Server.Close has stopped admitting new writes.
	})
	reg.Trip(1, "test", true)
	reg.Reset(1)
	if submitted != 2 {
		t.Fatalf("server saw %d writes, want a save and a clear", submitted)
	}
}

type blockedHealthConnector struct {
	calls atomic.Int32
}

func (c *blockedHealthConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.calls.Add(1) == 1 {
		return nil, errors.New("no history to restore")
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (c *blockedHealthConnector) Driver() driver.Driver { return nil }

func TestServerCloseCancelsPendingLLMHealthWrites(t *testing.T) {
	for _, op := range []string{"save", "clear"} {
		t.Run(op, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				connector := new(blockedHealthConnector)
				pool := sql.OpenDB(connector)
				defer func() {
					if err := pool.Close(); err != nil {
						t.Error(err)
					}
				}()
				ctx, cancel := context.WithCancelCause(t.Context())
				s := &Server{ctx: ctx, cancel: cancel}
				reg := newLLMHealthRegistry(ctx, &db.DB{DB: pool}, s.startBackground)
				if op == "save" {
					reg.Trip(1, "test", true)
				} else {
					reg.Reset(1)
				}
				synctest.Wait()
				if got := connector.calls.Load(); got != 2 {
					t.Fatalf("connector got %d requests, want restore and blocked %s", got, op)
				}
				s.Close() // The SQL call must observe cancellation before Close returns.
			})
		})
	}
}
