package agent

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func TestClampToolLimit(t *testing.T) {
	if got := clampToolLimit(0, 10); got != 10 {
		t.Fatalf("default = %d, want 10", got)
	}
	if got := clampToolLimit(-4, 50); got != 50 {
		t.Fatalf("negative = %d, want 50", got)
	}
	if got := clampToolLimit(20, 10); got != 20 {
		t.Fatalf("in range = %d, want 20", got)
	}
	if got := clampToolLimit(1<<30, 10); got != toolPageMax {
		t.Fatalf("huge = %d, want %d", got, toolPageMax)
	}
	if got := clampToolOffset(-1); got != 0 {
		t.Fatalf("negative offset = %d, want 0", got)
	}
	if got := clampToolOffset(toolOffsetMax + 1); got != toolOffsetMax {
		t.Fatalf("huge offset = %d, want %d", got, toolOffsetMax)
	}
	if got := clampToolPage(0); got != 1 {
		t.Fatalf("page = %d, want 1", got)
	}
	if got := clampToolPage(toolPageIndexMax + 5); got != toolPageIndexMax {
		t.Fatalf("huge page = %d, want %d", got, toolPageIndexMax)
	}
}

type boundaryCaptureProvider struct {
	seen     bool
	boundary int
}

func (p *boundaryCaptureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.seen = true
	p.boundary = req.DynamicBoundary
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "done"}},
	}, "end_turn", llm.Usage{}, nil
}

func (p *boundaryCaptureProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.seen = true
		p.boundary = req.DynamicBoundary
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestDecomposeGoalsSetsDynamicBoundary(t *testing.T) {
	prov := &boundaryCaptureProvider{}
	DecomposeGoalsWithProvider(context.Background(), prov, t.TempDir(), "audit example.com", "", nil, nil, 0, true, 0, nil)
	if !prov.seen {
		t.Fatal("provider was not called")
	}
	if prov.boundary != 1 {
		t.Fatalf("DynamicBoundary = %d, want 1", prov.boundary)
	}
}
