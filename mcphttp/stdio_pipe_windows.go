package mcphttp

import (
	"crypto/rand"
	"os"

	"golang.org/x/sys/windows"
)

// ARTEX uses overlapped I/O so closing a pipe interrupts writes and reads even
// when a descendant still owns the other end. The child's standard handles
// use normal synchronous I/O.
func stdioPipe(parentReads bool) (reader, writer *os.File, err error) {
	name := `\\.\pipe\artex-mcp-` + rand.Text()
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	childAccess, parentAccess := uint32(windows.PIPE_ACCESS_INBOUND), uint32(windows.GENERIC_WRITE)
	if parentReads {
		childAccess, parentAccess = windows.PIPE_ACCESS_OUTBOUND, windows.GENERIC_READ
	}
	const bufferSize = 4096
	childHandle, err := windows.CreateNamedPipe(path,
		childAccess|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, bufferSize, bufferSize, 0, nil)
	if err != nil {
		return nil, nil, err
	}
	// Connect the only peer before passing the server handle to the child.
	// Use a client handle for the parent so os.NewFile can query the
	// completion mode even on the write-only end.
	parentHandle, err := windows.CreateFile(path, parentAccess|windows.FILE_READ_ATTRIBUTES, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		_ = windows.CloseHandle(childHandle)
		return nil, nil, err
	}
	parent := os.NewFile(uintptr(parentHandle), name)
	child := os.NewFile(uintptr(childHandle), name)
	if parentReads {
		return parent, child, nil
	}
	return child, parent, nil
}
