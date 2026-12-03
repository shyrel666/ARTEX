package server

import (
	"context"
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

// beginWork and Close serialize admission so no Add can race a Wait on an
// empty group. A successful caller owns one Done through its final DB write.
func (s *Server) beginWork() bool {
	s.workMu.Lock()
	defer s.workMu.Unlock()
	if s.closing || (s.ctx != nil && s.ctx.Err() != nil) {
		return false
	}
	s.workWG.Add(1)
	return true
}

func (s *Server) startBackground(fn func()) bool {
	if !s.beginWork() {
		return false
	}
	go func() {
		defer s.workWG.Done()
		fn()
	}()
	return true
}

func (s *Server) withLifetime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.beginWork() {
			writeErr(w, http.StatusServiceUnavailable, "服务正在停止")
			return
		}
		defer s.workWG.Done()
		reqCtx := r.Context()
		if s.agentHooks != nil {
			reqCtx = agent.WithHooks(reqCtx, s.agentHooks)
		}
		if s.ctx != nil {
			ctx, cancel := context.WithCancelCause(reqCtx)
			stop := context.AfterFunc(s.ctx, func() { cancel(context.Cause(s.ctx)) })
			defer func() { stop(); cancel(nil) }()
			r = r.WithContext(ctx)
		} else if s.agentHooks != nil {
			r = r.WithContext(reqCtx)
		}
		next.ServeHTTP(w, r)
	})
}

// Close stops admission, cancels the server and waits for its last use of the
// database and task directories. The caller retains ownership of the Manager.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.workMu.Lock()
		s.closing = true
		s.workMu.Unlock()
		if s.cancel != nil {
			s.cancel(agent.AbortShutdown)
		}
		if s.engine != nil {
			s.engine.Close()
		}
		s.workWG.Wait()
		s.archiveWG.Wait()
		if s.side != nil && s.side.done != nil {
			<-s.side.done
			// The periodic writer may have exited before the last publisher.
			s.flushSideSnapshots()
		}
		if s.detachReviewer != nil {
			s.detachReviewer()
		}
		if s.detachAgentHooks != nil {
			s.detachAgentHooks()
		}
		if s.detachLog != nil {
			s.detachLog()
		}
		if s.m != nil {
			s.m.serversMu.Lock()
			delete(s.m.servers, s)
			s.m.serversMu.Unlock()
		}
	})
}
