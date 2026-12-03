package mcphttp

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

const pipeHolderEnv = "ARTEX_MCP_TEST_KEEP_STDIO_OPEN"

func TestWindowsStdioPipeHolder(t *testing.T) {
	if os.Getenv(pipeHolderEnv) != "1" {
		return
	}
	var ready [1]byte
	if _, err := io.ReadFull(os.Stdin, ready[:]); err != nil {
		os.Exit(2)
	}
	if _, err := os.Stdout.Write(ready[:]); err != nil {
		os.Exit(3)
	}
	for {
		time.Sleep(time.Hour)
	}
}

func TestWindowsStdioCloseWithInheritedHandles(t *testing.T) {
	childIn, stdin, err := stdioPipe(false)
	if err != nil {
		t.Fatal(err)
	}
	defer childIn.Close()
	defer stdin.Close()
	stdout, childOut, err := stdioPipe(true)
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	defer childOut.Close()

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	holder := exec.Command(executable, "-test.run=^TestWindowsStdioPipeHolder$")
	holder.Stdin, holder.Stdout = childIn, childOut
	holder.Env = append(os.Environ(), pipeHolderEnv+"=1")
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = holder.Process.Kill()
		_ = holder.Wait()
	}()
	_ = childIn.Close()
	_ = childOut.Close()

	// Both parent handles must participate in runtime cancellation. The child
	// first echoes a byte using its inherited synchronous handles, then keeps
	// them open without doing any more I/O.
	if err := stdin.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := stdout.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := stdin.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var ready [1]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || ready[0] != 'x' {
		t.Fatalf("child pipe handshake byte = %q, err = %v", ready[0], err)
	}
	if err := stdin.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := stdout.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	ioDone := make(chan error, 2)
	go func() {
		_, err := stdin.Write(make([]byte, 2<<20))
		ioDone <- err
	}()
	go func() {
		var next [1]byte
		_, err := stdout.Read(next[:])
		ioDone <- err
	}()
	select {
	case err := <-ioDone:
		t.Fatalf("pipe I/O returned while the peer still holds both handles: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- errors.Join(stdin.Close(), stdout.Close()) }()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-deadline.C:
		t.Fatal("Close blocked while the peer still held both handles")
	}
	for range 2 {
		select {
		case err := <-ioDone:
			if !errors.Is(err, os.ErrClosed) {
				t.Fatalf("pipe I/O returned %v after Close", err)
			}
		case <-deadline.C:
			t.Fatal("pipe I/O stayed blocked")
		}
	}
}
