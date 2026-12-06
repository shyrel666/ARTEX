package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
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
	return NewStdioWithForcedEnv(ctx, server, command, env, nil, timeout, args...)
}

// NewStdioWithForcedEnv starts an MCP subprocess combining os.Environ(), user
// env (m.Env), and forceEnv (such as strict task proxy variables). On Windows,
// keys are deduplicated case-insensitively; on all platforms, forceEnv always
// overrides any case-variant key supplied by os.Environ() or env.
func NewStdioWithForcedEnv(ctx context.Context, server, command string, env map[string]string, forceEnv []string, timeout time.Duration, args ...string) (*Client, error) {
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
	if len(env) > 0 || len(forceEnv) > 0 {
		cmd.Env = MergeEnv(os.Environ(), env, forceEnv)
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

// MergeEnv combines base ("KEY=VALUE"), user-configured env map, and forceEnv
// overrides ("KEY=VALUE") so forceEnv always wins over base and userEnv.
// On Windows keys are deduplicated case-insensitively; on Unix exact keys are
// preserved except that any case-variant of a key in forceEnv is stripped from
// base and userEnv before appending forceEnv.
func MergeEnv(base []string, userEnv map[string]string, forceEnv []string) []string {
	userSlice := sortedEnvSlice(userEnv)
	if runtime.GOOS == "windows" {
		return MergeEnvFold(base, userSlice, forceEnv)
	}
	forcedUpper := make(map[string]bool, len(forceEnv))
	for _, e := range forceEnv {
		if k, _, ok := strings.Cut(e, "="); ok && k != "" {
			forcedUpper[strings.ToUpper(k)] = true
		}
	}
	out := make([]string, 0, len(base)+len(userSlice)+len(forceEnv))
	idx := make(map[string]int, len(base)+len(userSlice)+len(forceEnv))
	put := func(entry string, skipForced bool) {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			return
		}
		if skipForced && forcedUpper[strings.ToUpper(k)] {
			return
		}
		if pos, exists := idx[k]; exists {
			out[pos] = entry
			return
		}
		idx[k] = len(out)
		out = append(out, entry)
	}
	for _, e := range base {
		put(e, true)
	}
	for _, e := range userSlice {
		put(e, true)
	}
	for _, e := range forceEnv {
		put(e, false)
	}
	return out
}

// MergeEnvFold merges base with override layers using case-insensitive key
// deduplication (Windows CreateProcess semantics). Later entries overwrite
// earlier ones; if a duplicate key carries the identical value, an existing
// all-uppercase name (e.g. HTTP_PROXY) is preserved for ergonomics.
func MergeEnvFold(base []string, layers ...[]string) []string {
	out := make([]string, 0, len(base))
	idx := make(map[string]int, len(base))
	apply := func(entry string) {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			return
		}
		uk := strings.ToUpper(k)
		if pos, exists := idx[uk]; exists {
			prevK, prevV, _ := strings.Cut(out[pos], "=")
			if prevV == v && prevK == uk && k != uk {
				return
			}
			out[pos] = entry
			return
		}
		idx[uk] = len(out)
		out = append(out, entry)
	}
	for _, e := range base {
		apply(e)
	}
	for _, layer := range layers {
		for _, e := range layer {
			apply(e)
		}
	}
	return out
}

func sortedEnvSlice(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out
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
