package server

import (
	"errors"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

const storedLLMKeyWithheldMsg = "未提供 API Key：已保存的 API Key 仅允许发送到原配置的端点和代理，修改 provider、base_url 或 proxy 时请重新输入 API Key"

var errStoredLLMKeyWithheld = errors.New(storedLLMKeyWithheldMsg)

// sameLLMEndpoint reports whether two provider/base URL pairs resolve to the
// same API endpoint after agent.ConfigFrom normalization.
func sameLLMEndpoint(provA, baseA, provB, baseB string) bool {
	a := agent.ConfigFrom(provA, "", baseA, "", "")
	b := agent.ConfigFrom(provB, "", baseB, "", "")
	return a.Format == b.Format && a.BaseURL == b.BaseURL
}

// sameLLMRoute binds stored LLM credentials to both the normalized endpoint and
// the configured egress proxy so an attacker cannot redirect a saved key to an
// arbitrary base URL or through an untrusted proxy.
func sameLLMRoute(provA, baseA, proxyA, provB, baseB, proxyB string) bool {
	return sameLLMEndpoint(provA, baseA, provB, baseB) &&
		strings.TrimSpace(proxyA) == strings.TrimSpace(proxyB)
}

// redactProxyURL masks embedded user:pass credentials in a proxy URL before
// returning it over HTTP APIs (e.g. GET /api/traffic when capture is off).
// Non-credentialed proxy addresses are returned unchanged.
func redactProxyURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		if strings.Contains(trimmed, "@") {
			return "***"
		}
		return trimmed
	}
	if u.User == nil {
		return trimmed
	}
	mask := "***@"
	if _, hasPass := u.User.Password(); hasPass {
		mask = "***:***@"
	}
	clean := *u
	clean.User = nil
	out := clean.String()
	if idx := strings.Index(out, "://"); idx >= 0 {
		return out[:idx+3] + mask + out[idx+3:]
	}
	if strings.HasPrefix(out, "//") {
		return "//" + mask + out[2:]
	}
	return mask + out
}

func (s *Server) lookupProfile(id int64) (*pgdb.LLMProfile, error) {
	if s.profileLookup != nil {
		return s.profileLookup(id)
	}
	if s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	return s.m.pg.ProfileByID(id)
}
