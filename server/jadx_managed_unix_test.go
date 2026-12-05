//go:build !windows

package server

import (
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestManagedJadxUnixTerminateSignalsOnceUnderConcurrency(t *testing.T) {
	waitCh := make(chan struct{})
	var sigtermCount atomic.Int32
	var sigkillCount atomic.Int32
	inSignal := make(chan struct{})
	releaseSignal := make(chan struct{})

	p := &managedProcess{
		pgid:        424242,
		gracePeriod: 20 * time.Millisecond,
		killGroupFn: func(_ int, sig syscall.Signal) error {
			switch sig {
			case syscall.SIGTERM:
				if sigtermCount.Add(1) == 1 {
					close(inSignal)
					<-releaseSignal
					close(waitCh)
				}
			case syscall.SIGKILL:
				sigkillCount.Add(1)
			}
			return nil
		},
	}

	const callers = 6
	var wg sync.WaitGroup
	wg.Add(callers)
	go func() {
		defer wg.Done()
		_ = p.Terminate(waitCh)
	}()
	<-inSignal
	for range callers - 1 {
		go func() {
			defer wg.Done()
			_ = p.Terminate(waitCh)
		}()
	}
	time.Sleep(10 * time.Millisecond)
	close(releaseSignal)
	wg.Wait()

	if got := sigtermCount.Load(); got != 1 {
		t.Fatalf("SIGTERM count = %d, want 1", got)
	}
	if got := sigkillCount.Load(); got != 0 {
		t.Fatalf("SIGKILL count = %d, want 0 (process exited after SIGTERM)", got)
	}
}
