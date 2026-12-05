//go:build !windows

package server

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

type managedProcess struct {
	mu       sync.Mutex
	termOnce sync.Once
	pgid     int
	proc     *os.Process
	closed   bool

	// Optional test hooks; nil uses syscall.Kill(-pgid, sig) and a 2s grace period.
	killGroupFn func(pgid int, sig syscall.Signal) error
	gracePeriod time.Duration
}

func (p *managedProcess) signalGroup(pgid int, sig syscall.Signal) error {
	if p.killGroupFn != nil {
		return p.killGroupFn(pgid, sig)
	}
	return syscall.Kill(-pgid, sig)
}

func hideConsoleWindow(_ *exec.Cmd) {}

func startManagedProcess(cmd *exec.Cmd) (*managedProcess, error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = jadxMCPWaitDelay
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &managedProcess{
		pgid: cmd.Process.Pid,
		proc: cmd.Process,
	}, nil
}

func (p *managedProcess) Terminate(waitCh <-chan struct{}) error {
	if p == nil {
		return nil
	}
	p.termOnce.Do(func() {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		pgid := p.pgid
		proc := p.proc
		grace := p.gracePeriod
		p.mu.Unlock()

		if pgid <= 0 && proc == nil {
			return
		}
		if waitCh != nil {
			select {
			case <-waitCh:
				return
			default:
			}
		}
		if pgid > 0 {
			_ = p.signalGroup(pgid, syscall.SIGTERM)
		} else if proc != nil {
			_ = proc.Signal(syscall.SIGTERM)
		}
		if waitCh != nil {
			if grace <= 0 {
				grace = 2 * time.Second
			}
			timer := time.NewTimer(grace)
			select {
			case <-waitCh:
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return
		}
		if waitCh != nil {
			select {
			case <-waitCh:
				return
			default:
			}
		}
		if pgid > 0 {
			_ = p.signalGroup(pgid, syscall.SIGKILL)
		} else if proc != nil {
			_ = proc.Kill()
		}
	})
	return nil
}

func (p *managedProcess) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.closed = true
	p.pgid = 0
	p.proc = nil
	p.mu.Unlock()
	return nil
}
