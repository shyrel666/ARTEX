package sidequestion

import (
	"context"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/internal/llmusage"
	"github.com/Autumn-27/norma/llm"
)

// SideQuestionService has no harness, tool executor, transcript writer or model
// failover chain. Answer is one completion; Respond adds bounded preparation
// and at most one context-overflow recovery around that completion.
type SideQuestionService struct{ Provider llm.Provider }

type Answer struct {
	Text    string
	Usage   llm.Usage
	ToolUse bool
}

// streamCompleted accepts providers that announce completion in a delta.
func streamCompleted(ev llm.StreamEvent) bool {
	return ev.Type == llm.SEMessageStop || (ev.Type == llm.SEMessageDelta && ev.StopReason != "")
}

func (s SideQuestionService) Answer(ctx context.Context, req llm.CompletionRequest, streaming bool, update func(Answer)) (out Answer, err error) {
	if streaming {
		streamCtx, meter := llmusage.WithStream(ctx)
		var usage llm.Usage
		complete := false
		for ev, streamErr := range s.Provider.Stream(streamCtx, req) {
			if streamErr != nil {
				err = streamErr
				break
			}
			switch ev.Type {
			case llm.SETextDelta:
				out.Text += ev.Text
			case llm.SEToolUseStart:
				out.ToolUse = true
			case llm.SEMessageStart:
				meter.Add(&usage, ev.Usage)
				out.Usage = usage
			case llm.SEMessageDelta:
				meter.Add(&usage, ev.Usage)
				out.Usage = meter.Total(usage)
			}
			complete = complete || streamCompleted(ev)
			if update != nil {
				update(out)
			}
			if ctx.Err() != nil {
				err = ctx.Err()
				break
			}
		}
		out.Usage = meter.Total(usage)
		if err == nil && !complete {
			err = errors.New("模型响应中断，请重新提问")
		}
	} else {
		var msg llm.Message
		msg, _, out.Usage, err = s.Provider.Complete(ctx, req)
		out.Text, out.ToolUse = msg.Text(), len(msg.ToolUses()) > 0
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil && strings.TrimSpace(out.Text) == "" {
		if out.ToolUse {
			out.Text = "当前旁路提问不能执行工具操作，请在主会话中发出操作请求。"
		} else {
			err = errors.New("模型没有返回回答")
		}
	}
	return out, err
}
