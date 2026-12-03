package intercept

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/norma/tool"
)

type schemasKey struct{}
type toolSchemas map[string]map[string]any
type defaultsKey struct{}

// InputWithDefaults invokes only the configuration's pure argument transformation.
// Middleware uses it to forward the same transformation that Call performs.
func InputWithDefaults(t tool.CoreTool, raw json.RawMessage) json.RawMessage {
	if p, ok := t.(interface {
		InputWithDefaults(json.RawMessage) json.RawMessage
	}); ok {
		return p.InputWithDefaults(raw)
	}
	return raw
}

func ConfiguredInput(ctx context.Context, name string, raw json.RawMessage) json.RawMessage {
	tools, _ := ctx.Value(defaultsKey{}).(map[string]tool.CoreTool)
	return InputWithDefaults(tools[name], raw)
}

func schemasFor(tools []tool.CoreTool) toolSchemas {
	schemas := make(toolSchemas, len(tools))
	for _, t := range tools {
		schemas[t.Name()] = t.InputSchema()
	}
	return schemas
}

// WithToolSchemas binds the actual host and deferred tool schemas for this run.
func WithToolSchemas(ctx context.Context, tools []tool.CoreTool) context.Context {
	byName := make(map[string]tool.CoreTool, len(tools))
	for _, t := range tools {
		byName[t.Name()] = t
	}
	ctx = context.WithValue(ctx, defaultsKey{}, byName)
	return context.WithValue(ctx, schemasKey{}, schemasFor(tools))
}

var sdkSchemas = func() toolSchemas {
	tools := append(tool.DefaultTools(), tool.NewMonitor(), tool.NewShellOpen(), tool.NewShellSend(),
		tool.NewShellRead(), tool.NewShellClose(), tool.NewShellList(), tool.NewWebFetch(tool.WebFetchConfig{}),
		tool.NewTaskList(), tool.NewTaskStop(), tool.NewTaskOutput())
	if search, err := tool.NewWebSearch(tool.WebSearchConfig{}); err == nil {
		tools = append(tools, search)
	}
	return schemasFor(tools)
}()

// Only declared properties can contribute to an input-based authorization.
// For raw JSON grants the complete object must be covered by the schema.
func declaredInput(schema map[string]any, input any, fold bool) (any, bool) {
	if schema == nil {
		return nil, false
	}
	switch v := input.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		complete := true
		props, _ := schema["properties"].(map[string]any)
		for k, val := range v {
			child, _ := props[k].(map[string]any)
			if child == nil && fold {
				for name, prop := range props {
					if strings.EqualFold(k, name) {
						child, _ = prop.(map[string]any)
						break
					}
				}
			}
			if child == nil {
				complete = false
				continue
			}
			projected, ok := declaredInput(child, val, fold)
			out[k] = projected
			complete = complete && ok
		}
		return out, complete
	case []any:
		item, _ := schema["items"].(map[string]any)
		out := make([]any, len(v))
		complete := true
		for n, val := range v {
			projected, ok := declaredInput(item, val, fold)
			out[n] = projected
			complete = complete && ok
		}
		return out, complete
	default:
		return v, true
	}
}

func prepareGrantInputs(ctx context.Context, calls []ToolCall, inputs []parsedToolInput) {
	host, _ := ctx.Value(schemasKey{}).(toolSchemas)
	input := &inputs[0]
	sdk := sdkSchemas[calls[0].Name]
	schema := host[calls[0].Name]
	if schema == nil {
		schema = sdk
	}
	input.grantValue, input.grantComplete = declaredInput(schema, input.value, sdk != nil)
	if sdk != nil && host[calls[0].Name] != nil {
		var complete bool
		input.grantValue, complete = declaredInput(sdk, input.grantValue, true)
		input.grantComplete = input.grantComplete && complete
	}
	if len(inputs) == 2 {
		wrapper := &inputs[1]
		fields, _ := wrapper.value.(map[string]any)
		outer := make(map[string]any, 2)
		wrapper.grantComplete = input.grantComplete
		for k, v := range fields {
			switch {
			case strings.EqualFold(k, "tool_name"):
				outer[k] = v
			case strings.EqualFold(k, "params"):
				outer[k] = input.grantValue
			default:
				wrapper.grantComplete = false
			}
		}
		wrapper.grantValue = outer
	}
}
