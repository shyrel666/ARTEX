package localbash

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func requireLocalBash(t *testing.T) {
	t.Helper()
	if os.Getenv("ARTEX_BASH") == "" {
		t.Skip("run through local-bash/build.ps1 to verify the local SDK patch")
	}
	// Isolate the SDK task manager's temp-directory garbage collection from live sessions.
	temp := t.TempDir()
	t.Setenv("TMP", temp)
	t.Setenv("TEMP", temp)
	t.Setenv("AGENT_CORE_DISABLE_BACKGROUND_TASKS", "0")
}

func callBash(t *testing.T, tc *actool.ToolContext, command string) actool.Result {
	t.Helper()
	in, err := json.Marshal(map[string]any{"command": command, "timeout_ms": 10000})
	if err != nil {
		t.Fatal(err)
	}
	res, err := actool.NewBash().Call(context.Background(), in, tc)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestBashExecution(t *testing.T) {
	requireLocalBash(t)
	for _, managed := range []bool{false, true} {
		name := "synchronous"
		if managed {
			name = "managed-foreground"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "shell workspace 中文")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "input file.txt"), []byte("file=中文\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			tc := &actool.ToolContext{WorkingDir: dir, Env: []string{"ARTEX_SHELL_TEST=env preserved"}}
			if managed {
				manager, err := actool.NewManager("artex-local-bash-test")
				if err != nil {
					t.Fatal(err)
				}
				defer manager.Cleanup()
				tc.Tasks = manager
			}
			res := callBash(t, tc, `test -n "$BASH_VERSION" || exit 91
[[ "$PWD" == *"/shell workspace 中文" ]] || exit 92
printf 'BASH_VERSION=%s\n' "$BASH_VERSION"
printf 'env=%s\n' "$ARTEX_SHELL_TEST"
printf '%s\n' "double quote: \"; dollar: \$; single: '"
cat 'input file.txt'
cat <<'EOF'
heredoc=$literal "quotes" 'single'
EOF
`)
			if res.IsError {
				t.Fatalf("Bash failed: %s", res.Flatten())
			}
			for _, want := range []string{"BASH_VERSION=", "env=env preserved", `double quote: "; dollar: $; single: '`, "file=中文", `heredoc=$literal "quotes" 'single'`} {
				if !strings.Contains(res.Flatten(), want) {
					t.Fatalf("missing %q in output: %s", want, res.Flatten())
				}
			}
			t.Log(strings.TrimSpace(res.Flatten()))
			failed := callBash(t, tc, "printf 'expected error\\n' >&2; exit 23")
			if !failed.IsError || !strings.Contains(failed.Flatten(), "23") || !strings.Contains(failed.Flatten(), "expected error") {
				t.Fatalf("exit code or stderr was lost: %+v", failed)
			}
		})
	}
}

func TestBashBackground(t *testing.T) {
	requireLocalBash(t)
	manager, err := actool.NewManager("artex-local-bash-background-test")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Cleanup()
	task, err := manager.Spawn(actool.SpawnSpec{
		Command:    `test -n "$BASH_VERSION" && printf 'background=%s\n' "$ARTEX_SHELL_TEST"`,
		WorkingDir: t.TempDir(),
		Env:        []string{"ARTEX_SHELL_TEST=bash"},
	})
	if err != nil {
		t.Fatal(err)
	}
	info, done := manager.Wait(context.Background(), task.ID, 10*time.Second)
	if !done || info.Status != actool.TaskCompleted {
		t.Fatalf("background execution failed: %+v, done=%t", info, done)
	}
	out, err := manager.Output(task.ID, 0)
	if err != nil || !strings.Contains(out, "background=bash") {
		t.Fatalf("background output: %q, error: %v", out, err)
	}
}

func TestBashToolGuidance(t *testing.T) {
	requireLocalBash(t)
	tool := actool.NewBash()
	for _, text := range []string{tool.Description(), tool.Prompt()} {
		if !strings.Contains(text, "Git Bash on Windows") || !strings.Contains(text, "Bash syntax") {
			t.Fatalf("tool guidance does not identify the actual shell: %s", text)
		}
	}
}
