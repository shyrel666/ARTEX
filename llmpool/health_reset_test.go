package llmpool

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

func TestDifferentProfileResetDoesNotWaitForHealthWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.Trip(1, "first profile", true)
		reg.Trip(2, "second profile", true)
		started, release := make(chan struct{}), make(chan struct{})
		go reg.PersistIfCurrent(t.Context(), 1, reg.Get(1), func() {
			close(started)
			<-release
		})
		<-started
		done := make(chan error, 1)
		go func() {
			done <- reg.ResetPersisted(t.Context(), 2, func() error { return nil })
		}()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil || reg.IsOpen(2) || !reg.IsOpen(1) {
				t.Errorf("independent reset: err=%v A open=%t B open=%t", err, reg.IsOpen(1), reg.IsOpen(2))
			}
		default:
			t.Error("profile B recovery waited for the blocked profile A write")
		}
		close(release)
	})
}

func TestResetWaitsForHealthWriteAndDropsStaleSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.Trip(1, "failure", true)
		old := reg.Get(1)
		release := make(chan struct{})
		started := make(chan struct{})
		var persisted State
		go reg.PersistIfCurrent(t.Context(), 1, old, func() {
			close(started)
			<-release
			persisted = old
		})
		<-started
		// A canceled request can leave even while a previous write is blocked.
		ctx, cancel := context.WithCancel(t.Context())
		skipped := make(chan struct{})
		go func() {
			reg.PersistIfCurrent(ctx, 1, old, func() { t.Error("canceled background save ran") })
			close(skipped)
		}()
		synctest.Wait()
		cancel()
		<-skipped
		if err := reg.ResetPersisted(ctx, 1, func() error { t.Fatal("canceled delete ran"); return nil }); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled reset = %v", err)
		}
		done := make(chan error, 1)
		go func() {
			done <- reg.ResetPersisted(t.Context(), 1, func() error { persisted = State{}; return nil })
		}()
		synctest.Wait()
		if !reg.IsOpen(1) || len(done) != 0 {
			t.Fatal("reset returned or cleared memory before the database write drained")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		// A background save that was scheduled but had not yet started must
		// never recreate the recovered row after the endpoint returns.
		reg.PersistIfCurrent(t.Context(), 1, old, func() { persisted = old })
		if persisted != (State{}) || reg.IsOpen(1) {
			t.Fatal("a pre-reset write resurrected the breaker")
		}
		reg.Trip(1, "later failure", true)
		current := reg.Get(1)
		reg.PersistIfCurrent(t.Context(), 1, current, func() { persisted = current })
		if persisted != current {
			t.Fatal("discarded a post-reset failure")
		}
		if len(reg.mirrorProfiles) != 0 {
			t.Fatal("finished or canceled writes retained a profile lock")
		}
	})
}

func TestResetAllExcludesLaterProfileWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		reg.Trip(1, "first", true)
		reg.Trip(2, "second", true)
		active, release := make(chan struct{}), make(chan struct{})
		go reg.PersistIfCurrent(t.Context(), 1, reg.Get(1), func() { close(active); <-release })
		<-active
		deleting, finish := make(chan struct{}), make(chan struct{})
		all := make(chan error, 1)
		go func() {
			all <- reg.ResetPersisted(t.Context(), 0, func() error { close(deleting); <-finish; return nil })
		}()
		synctest.Wait() // Reset-all is waiting for the earlier write.
		later := make(chan error, 1)
		go func() { later <- reg.ResetPersisted(t.Context(), 2, func() error { return nil }) }()
		synctest.Wait()
		if len(later) != 0 || !reg.IsOpen(2) {
			t.Error("a later profile operation passed the queued reset-all")
		}
		close(release)
		<-deleting
		synctest.Wait()
		if len(later) != 0 || !reg.IsOpen(1) {
			t.Error("profile recovery ran or memory cleared during reset-all deletion")
		}
		close(finish)
		if err := <-all; err != nil {
			t.Fatal(err)
		}
		if err := <-later; err != nil {
			t.Fatal(err)
		}
		if len(reg.Snapshot()) != 0 || len(reg.mirrorProfiles) != 0 {
			t.Fatal("completed reset-all left health state or idle profile locks")
		}
	})
}

func TestCancelWaitingResetAllUnblocksOtherProfiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := NewRegistry(nil, nil)
		active, release := make(chan struct{}), make(chan struct{})
		go reg.PersistIfCurrent(t.Context(), 1, State{}, func() { close(active); <-release })
		<-active
		ctx, cancel := context.WithCancel(t.Context())
		all := make(chan error, 1)
		go func() {
			all <- reg.ResetPersisted(ctx, 0, func() error { t.Error("canceled reset-all entered SQL"); return nil })
		}()
		synctest.Wait()
		other := make(chan error, 1)
		go func() { other <- reg.ResetPersisted(t.Context(), 2, func() error { return nil }) }()
		synctest.Wait()
		cancel()
		if err := <-all; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled reset-all = %v", err)
		}
		synctest.Wait()
		select {
		case err := <-other:
			if err != nil {
				t.Error(err)
			}
		default:
			t.Error("canceled reset-all left other profiles blocked")
		}
		close(release)
	})
}
