//go:build windows

package server

import (
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procIsProcessInJob = windows.NewLazySystemDLL("kernel32.dll").NewProc("IsProcessInJob")

// TestManagedJadxWindowsJobObjectKillOnClose verifies that closing the Job
// Object handle alone (simulating abrupt parent process termination without
// calling TerminateJobObject or Process.Kill) kills the bound child process
// via JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and immediately releases its port.
func TestManagedJadxWindowsJobObjectKillOnClose(t *testing.T) {
	port := reserveLoopbackPort(t)
	cmd := buildManagedJadxHelperCmd(t, port, "mcp", 0)

	proc, err := startManagedProcess(cmd)
	if err != nil {
		t.Fatalf("startManagedProcess: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	t.Cleanup(func() {
		_ = proc.Terminate(nil)
		select {
		case <-waitCh:
		case <-time.After(3 * time.Second):
		}
	})

	endpoint := jadxMCPEndpointURL(port)
	readyDeadline := time.Now().Add(10 * time.Second)
	for !probeJadxMCPEndpoint(t.Context(), endpoint) {
		select {
		case err := <-waitCh:
			t.Fatalf("helper exited before ready: %v", err)
		default:
		}
		if time.Now().After(readyDeadline) {
			t.Fatal("timed out waiting for helper endpoint")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify the child process is actually assigned to the created Job Object.
	procHandle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("OpenProcess(%d): %v", cmd.Process.Pid, err)
	}
	var inJob int32
	r1, _, callErr := procIsProcessInJob.Call(uintptr(procHandle), uintptr(proc.job), uintptr(unsafe.Pointer(&inJob)))
	_ = windows.CloseHandle(procHandle)
	if r1 == 0 {
		t.Fatalf("IsProcessInJob failed: %v", callErr)
	}
	if inJob == 0 {
		t.Fatal("child process is not assigned to the managed Windows Job Object")
	}

	// Close ONLY the Job Object handle (no explicit TerminateJobObject / Kill).
	// The OS kernel must terminate the child automatically via KILL_ON_JOB_CLOSE.
	if err := proc.Close(); err != nil {
		t.Fatalf("proc.Close (job handle close): %v", err)
	}

	select {
	case <-waitCh:
	case <-time.After(5 * time.Second):
		t.Fatal("child process did not exit after Job Object handle was closed")
	}

	if probeJadxMCPEndpoint(t.Context(), endpoint) {
		t.Fatal("helper endpoint still reachable after Job Object close")
	}
	assertPortAvailable(t, port)
}
