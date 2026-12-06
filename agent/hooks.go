package agent

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/scope"
	actool "github.com/Autumn-27/norma/tool"
)

// Hooks bundles the server-owned database and runtime callbacks consulted by
// agents during prompt rendering, tool assembly, and settlement. Binding an
// explicit *Hooks to a Server's agents and context keeps concurrent Server
// instances isolated from one another and prevents a closed Server's pool from
// leaking through package globals.
type Hooks struct {
	ToolAugment                    func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())
	ToolResolve                    func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool
	FindingTrafficBindingEnabled   func() bool
	PromptOverride                 func(agentKey string) (string, bool)
	WrapupOverride                 func(agentKey string) (string, bool)
	WrapupMaxTurnsOverride         func(agentKey string) (int, bool)
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
	ScopePolicyForTask             func(taskID int64) *scope.Policy
}

type hooksCtxKey struct{}

// WithHooks attaches instance-owned Agent callbacks to ctx.
func WithHooks(ctx context.Context, h *Hooks) context.Context {
	if h == nil {
		return ctx
	}
	return context.WithValue(ctx, hooksCtxKey{}, h)
}

func hooksFrom(ctx context.Context) *Hooks {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(hooksCtxKey{}).(*Hooks)
	return h
}

func effectiveHooks(ctx context.Context) Hooks {
	if h := hooksFrom(ctx); h != nil {
		return *h
	}
	globalHooksMu.RLock()
	defer globalHooksMu.RUnlock()
	return currentPackageHooksLocked()
}

type hookOwner struct {
	hooks Hooks
}

var (
	globalHooksMu    sync.RWMutex
	globalHookOwners []*hookOwner
	baselineHooks    Hooks
)

func currentPackageHooksLocked() Hooks {
	return Hooks{
		ToolAugment:                    ToolAugment,
		ToolResolve:                    ToolResolve,
		FindingTrafficBindingEnabled:   FindingTrafficBindingEnabled,
		PromptOverride:                 PromptOverride,
		WrapupOverride:                 WrapupOverride,
		WrapupMaxTurnsOverride:         WrapupMaxTurnsOverride,
		WrapupTaskTimeoutOverride:      WrapupTaskTimeoutOverride,
		WrapupTaskTimeoutTurnsOverride: WrapupTaskTimeoutTurnsOverride,
	}
}

func applyPackageHooksLocked(h Hooks) {
	ToolAugment = h.ToolAugment
	ToolResolve = h.ToolResolve
	FindingTrafficBindingEnabled = h.FindingTrafficBindingEnabled
	PromptOverride = h.PromptOverride
	WrapupOverride = h.WrapupOverride
	WrapupMaxTurnsOverride = h.WrapupMaxTurnsOverride
	WrapupTaskTimeoutOverride = h.WrapupTaskTimeoutOverride
	WrapupTaskTimeoutTurnsOverride = h.WrapupTaskTimeoutTurnsOverride
}

// BindGlobalHooks registers h as the active fallback hooks for callers without
// an instance context, returning an idempotent detach function that safely
// unbinds this owner (restoring any still-live owner or the pre-server baseline).
func BindGlobalHooks(h *Hooks) func() {
	if h == nil {
		return func() {}
	}
	owner := &hookOwner{hooks: *h}
	globalHooksMu.Lock()
	if len(globalHookOwners) == 0 {
		baselineHooks = currentPackageHooksLocked()
	}
	globalHookOwners = append(globalHookOwners, owner)
	applyPackageHooksLocked(owner.hooks)
	globalHooksMu.Unlock()

	return sync.OnceFunc(func() {
		globalHooksMu.Lock()
		defer globalHooksMu.Unlock()
		idx := -1
		for i, item := range globalHookOwners {
			if item == owner {
				idx = i
				break
			}
		}
		if idx < 0 {
			return
		}
		globalHookOwners = append(globalHookOwners[:idx], globalHookOwners[idx+1:]...)
		if len(globalHookOwners) > 0 {
			applyPackageHooksLocked(globalHookOwners[len(globalHookOwners)-1].hooks)
		} else {
			applyPackageHooksLocked(baselineHooks)
			baselineHooks = Hooks{}
		}
	})
}
