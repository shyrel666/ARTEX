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
	mu   sync.Mutex
	pgid int
	proc *os.Process
}

func startManagedProcess(cmd *exec.Cmd) (*managedProcess, error) {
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
	p.mu.Lock()
	pgid := p.pgid
	proc := p.proc
	p.mu.Unlock()

	if pgid <= 0 && proc == nil {
		return nil
	}
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
	} else if proc != nil {
		_ = proc.Signal(syscall.SIGTERM)
	}
	if waitCh != nil {
		select {
		case <-waitCh:
			return nil
		case <-time.After(2 * time.Second):
		}
	}
	if pgid > 0 {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	} else if proc != nil {
		_ = proc.Kill()
	}
	return nil
}

func (p *managedProcess) Close() error {
	return nil
}
