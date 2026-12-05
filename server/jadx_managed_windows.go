//go:build windows

package server

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type managedProcess struct {
	mu   sync.Mutex
	job  windows.Handle
	proc *os.Process
}

func hideConsoleWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_NO_WINDOW
}

// startManagedProcess starts cmd without a console window and binds the child
// process to a Windows Job Object configured with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so normal shutdown or abrupt parent crash
// terminates the child JVM and any descendants without leaving orphaned ports.
func startManagedProcess(cmd *exec.Cmd) (*managedProcess, error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = jadxMCPWaitDelay
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("configure job object: %w", err)
	}

	hideConsoleWindow(cmd)

	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}

	procHandle, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false,
		uint32(cmd.Process.Pid),
	)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("open child process %d for job assignment: %w", cmd.Process.Pid, err)
	}

	assignErr := windows.AssignProcessToJobObject(job, procHandle)
	_ = windows.CloseHandle(procHandle)
	if assignErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("assign child process %d to job object: %w", cmd.Process.Pid, assignErr)
	}

	return &managedProcess{
		job:  job,
		proc: cmd.Process,
	}, nil
}

// Terminate forcefully terminates the entire Job Object and closes the handle.
// Safe to invoke concurrently from an independent ctx.Done() watcher and defer cleanup.
func (p *managedProcess) Terminate(waitCh <-chan struct{}) error {
	p.mu.Lock()
	job := p.job
	p.job = 0
	proc := p.proc
	p.proc = nil
	p.mu.Unlock()

	if job != 0 {
		_ = windows.TerminateJobObject(job, 1)
		return windows.CloseHandle(job)
	}
	if waitCh != nil {
		select {
		case <-waitCh:
			return nil
		default:
		}
	}
	if proc != nil {
		return proc.Kill()
	}
	return nil
}

// Close closes the Job Object handle. Because JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
// is enabled, closing the final handle terminates any processes still in the job.
func (p *managedProcess) Close() error {
	p.mu.Lock()
	job := p.job
	p.job = 0
	p.proc = nil
	p.mu.Unlock()

	if job != 0 {
		return windows.CloseHandle(job)
	}
	return nil
}
