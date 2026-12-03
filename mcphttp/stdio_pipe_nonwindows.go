//go:build !windows

package mcphttp

import "os"

func stdioPipe(_ bool) (reader, writer *os.File, err error) {
	return os.Pipe()
}
