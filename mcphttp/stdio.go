package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"
)

const maxStdioFrame = 8 << 20

var errStdioClosed = errors.New("mcp stdio: connection closed")

type stdioTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	stdin   *os.File
	stdout  *os.File
	closed  chan struct{}
	timeout time.Duration

	writeSlot chan struct{}
	mu        sync.Mutex
	pending   map[int]chan *rpcResponse
}

// NewStdio starts an MCP subprocess and initializes a session owned by ctx.
// Environment entries override those inherited from the application.
func NewStdio(ctx context.Context, server, command string, env map[string]string, args ...string) (*Client, error) {
	return NewStdioWithTimeout(ctx, server, command, env, 0, args...)
}

// NewStdioWithTimeout starts an MCP subprocess and initializes a session owned
// by ctx. When timeout <= 0, the handshake uses the default 120s timeout and
// subsequent roundTrip calls pass the caller's ctx through unchanged. When
// timeout > 0, timeout applies uniformly to the handshake and each roundTrip.
func NewStdioWithTimeout(ctx context.Context, server, command string, env map[string]string, timeout time.Duration, args ...string) (*Client, error) {
	if timeout < 0 {
		timeout = 0
	}
	handshakeTimeout := requestTimeout
	if timeout > 0 {
		handshakeTimeout = timeout
	}
	handshakeCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	if err := handshakeCtx.Err(); err != nil {
		return nil, err
	}
	cmd := exec.Command(command, args...)
	if len(env) > 0 {
		cmd.Env = os.Environ()
		for key, value := range env {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	transport, err := startStdio(ctx, cmd, timeout)
	if err != nil {
		return nil, err
	}
	c := &Client{server: server, protocol: legacyProtocolVersion, stdio: transport, timeout: timeout}
	if err := c.initialize(handshakeCtx); err != nil {
		transport.close()
		return nil, err
	}
	return c, nil
}

func startStdio(ctx context.Context, cmd *exec.Cmd, timeout time.Duration) (*stdioTransport, error) {
	childIn, stdin, err := stdioPipe(false)
	if err != nil {
		return nil, err
	}
	defer childIn.Close()
	stdout, childOut, err := stdioPipe(true)
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	defer childOut.Close()
	cmd.Stdin, cmd.Stdout = childIn, childOut
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(ctx)
	s := &stdioTransport{
		ctx: ctx, cancel: cancel, stdin: stdin, stdout: stdout,
		closed: make(chan struct{}), timeout: timeout, writeSlot: make(chan struct{}, 1),
		pending: make(map[int]chan *rpcResponse),
	}
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		s.readResponses()
		s.cancel()
	}()
	go func() {
		defer close(s.closed)
		<-s.ctx.Done()
		_ = cmd.Process.Kill()
		// Close both parent handles even if a descendant still owns the other ends.
		_ = s.stdin.Close()
		_ = s.stdout.Close()
		_ = cmd.Wait()
		<-readerDone
	}()
	return s, nil
}

func (s *stdioTransport) close() {
	s.cancel()
	<-s.closed
}

func (s *stdioTransport) readResponses() {
	scanner := bufio.NewScanner(s.stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), maxStdioFrame)
	for scanner.Scan() {
		var response rpcResponse
		if json.Unmarshal(scanner.Bytes(), &response) != nil || response.ID == 0 {
			continue
		}
		s.mu.Lock()
		ch := s.pending[response.ID]
		delete(s.pending, response.ID)
		s.mu.Unlock()
		if ch != nil {
			ch <- &response
		}
	}
}

func (s *stdioTransport) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	if s.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.timeout)
		defer cancel()
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	if expectResp {
		responseCh = make(chan *rpcResponse, 1)
		s.mu.Lock()
		s.pending[body.ID] = responseCh
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.pending, body.ID)
			s.mu.Unlock()
		}()
	}
	if err := s.write(ctx, append(data, '\n')); err != nil {
		return nil, err
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case response := <-responseCh:
			return response, nil
		default:
			return nil, errStdioClosed
		}
	}
}

func (s *stdioTransport) write(ctx context.Context, data []byte) error {
	select {
	case s.writeSlot <- struct{}{}:
		defer func() { <-s.writeSlot }()
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		if err := ctx.Err(); err != nil {
			return err
		}
		return errStdioClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ctx.Err() != nil {
		return errStdioClosed
	}
	// A canceled write may leave half of a JSON frame in the pipe. Stop the
	// transport to unblock the writer and keep subsequent calls off that pipe.
	stop := context.AfterFunc(ctx, s.cancel)
	defer stop()
	_, err := s.stdin.Write(data)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		s.cancel()
		return fmt.Errorf("mcp stdio write: %w", err)
	}
	return nil
}
