package intercept

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

type shellSendDecoded struct {
	hex         string
	transmitted []string
}

// decodeShellSend mirrors Norma v0.4.3's shell_send byte order. Match both
// the transmitted data and the content with bracketed-paste framing removed.
// The receiver's existing state and interpretation of terminal keys are outside
// the scope of a single tool input.
func decodeShellSend(input json.RawMessage) (*shellSendDecoded, error) {
	var args struct {
		Text   string   `json:"text"`
		Submit bool     `json:"submit"`
		Keys   []string `json:"keys"`
		Hex    []string `json:"hex"`
		Paste  string   `json:"paste"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return nil, errors.New("无法解析交互式终端输入")
	}

	var transmitted strings.Builder
	transmitted.WriteString(args.Text)
	if args.Submit {
		transmitted.WriteByte('\r')
	}
	for _, key := range args.Keys {
		encoded, ok := shellSendKeyBytes(key)
		if !ok {
			return nil, errors.New("交互式终端输入包含未知按键")
		}
		transmitted.WriteString(encoded)
	}

	var decoded strings.Builder
	for _, item := range args.Hex {
		item = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(item)), "0x")
		// Norma emits no byte for an invalid hex token.
		if b, err := strconv.ParseUint(item, 16, 8); err == nil {
			decoded.WriteByte(byte(b))
		}
	}
	out := &shellSendDecoded{}
	if decoded.Len() > 0 {
		out.hex = decoded.String()
		transmitted.WriteString(out.hex)
	}
	if args.Paste != "" {
		out.transmitted = append(out.transmitted, transmitted.String()+args.Paste)
		transmitted.WriteString(pasteStart)
		transmitted.WriteString(args.Paste)
		transmitted.WriteString(pasteEnd)
	}
	if transmitted.Len() == 0 {
		return nil, errors.New("交互式终端输入为空")
	}
	out.transmitted = append(out.transmitted, transmitted.String())
	return out, nil
}

// Keep this mapping aligned with Norma v0.4.3's unexported keyToBytes.
var shellSendNamedKeys = map[string]string{
	"enter": "\r", "return": "\r", "tab": "\t", "esc": "\x1b", "escape": "\x1b",
	"backspace": "\x7f", "space": " ", "up": "\x1b[A", "down": "\x1b[B",
	"right": "\x1b[C", "left": "\x1b[D", "home": "\x1b[H", "end": "\x1b[F",
	"pageup": "\x1b[5~", "pagedown": "\x1b[6~", "delete": "\x1b[3~", "insert": "\x1b[2~",
}

func shellSendKeyBytes(key string) (string, bool) {
	key = strings.ToLower(strings.TrimSpace(key))
	if encoded, ok := shellSendNamedKeys[key]; ok {
		return encoded, true
	}
	if strings.HasPrefix(key, "ctrl+") && len(key) == len("ctrl+a") {
		switch suffix := key[len("ctrl+")]; {
		case suffix >= 'a' && suffix <= 'z':
			return string(suffix & 0x1f), true
		case suffix == '[':
			return "\x1b", true
		case suffix == '\\':
			return "\x1c", true
		}
	}
	return "", false
}
