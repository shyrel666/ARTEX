package enrich

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/pgtest"
)

type shutdownTransport func(*http.Request) (*http.Response, error)

func (f shutdownTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCloseCancelsAndJoinsWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		e := &Engine{ctx: ctx, cancel: cancel, jobs: make(chan job, 1),
			client: &http.Client{Transport: shutdownTransport(func(r *http.Request) (*http.Response, error) {
				close(started)
				<-r.Context().Done()
				close(cancelled)
				<-release
				return nil, r.Context().Err()
			})}}
		e.workers.Go(e.worker)
		e.ProbeSite(1, "http://127.0.0.1/")
		<-started
		done := make(chan struct{})
		go func() { e.Close(); close(done) }()
		<-cancelled
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("Close returned before worker exited")
		default:
		}
		close(release)
		<-done
		e.Close()
	})
}

func TestCloseUnblocksCompanyScopeAdvisoryLockWait(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no PostgreSQL fixture configuration")
	}
	dsn, _ = pgtest.IsolatedSchema(t, dsn)

	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	// Hold the company-scope advisory lock on a separate transaction for the
	// entire duration of e.Close().
	lockTx, err := pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	if err := db.LockCompanyScopeMutationForTest(t.Context(), lockTx); err != nil {
		t.Fatal(err)
	}

	httpReturned := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	e := &Engine{
		as:     pg.Assets(),
		ctx:    ctx,
		cancel: cancel,
		jobs:   make(chan job, 4),
		client: &http.Client{Transport: shutdownTransport(func(r *http.Request) (*http.Response, error) {
			defer close(httpReturned)
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("<title>locked</title>")),
			}, nil
		})},
	}
	e.workers.Go(e.worker)
	e.ProbeSite(1, "http://sub.example.test/")

	select {
	case <-httpReturned:
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not finish HTTP fetch")
	}
	// Wait until the enrich worker is actively waiting on the PostgreSQL advisory lock.
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		var waiting int
		_ = pg.QueryRowContext(t.Context(),
			`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted`).Scan(&waiting)
		if waiting > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Close MUST finish without releasing lockTx first.
	done := make(chan struct{})
	go func() {
		e.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = lockTx.Rollback()
		<-done
		t.Fatal("enrich.Close hung on pg_advisory_xact_lock without honoring cancellation")
	}
}
