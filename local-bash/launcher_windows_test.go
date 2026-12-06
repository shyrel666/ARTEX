package localbash

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Use the test executable with an empty test selection as a harmless stand-in.
// Neither case may start the installed service or touch its database.
func TestWindowsLauncher(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ARTEX 测试")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	copyFile := func(src, name string) {
		t.Helper()
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0755); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copyFile("../start.bat", "start.bat")
	copyFile(exe, "artex-bash.exe")

	run := func() ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "cmd.exe", "/d", "/c", "call", filepath.Join(dir, "start.bat"), "-test.run=NoMatchingLauncherTests")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "ARTEX_BIN=artex.exe")
		return cmd.CombinedOutput()
	}
	if out, err := run(); err != nil || !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("launch local executable with stale ARTEX_BIN: %v\n%s", err, out)
	}
	if err := os.Rename(filepath.Join(dir, "artex-bash.exe"), filepath.Join(dir, "artex.exe")); err != nil {
		t.Fatal(err)
	}
	if out, err := run(); err == nil || !bytes.Contains(out, []byte("artex-bash.exe")) {
		t.Fatalf("expected missing local executable, with no fallback: %v\n%s", err, out)
	}
}

func TestWindowsBuildResult(t *testing.T) {
	bat, err := os.ReadFile("../build-local.bat")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, want string
		code               int
	}{
		{"success", "touch artex-bash.exe", "[构建成功]", 0},
		{"failed-build", "exit 17", "[构建失败] 退出码 17", 17},
		{"missing-bash", "", "找不到 Git Bash", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bash := os.Getenv("ARTEX_BASH")
			if tc.script == "" {
				bash = filepath.Join(dir, "missing.exe")
			} else if bash == "" {
				t.Skip("run through local-bash/build.ps1 with ARTEX_BASH")
			}
			write := func(name, content string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0755); err != nil {
					t.Fatal(err)
				}
			}
			// Stub the build so testing the wrapper never recursively builds ARTEX.
			write("build-local.bat", string(bat))
			write("build.sh", "#!/usr/bin/env bash\n"+tc.script+"\n")
			if err := os.MkdirAll(filepath.Join(dir, "data", "local-bash"), 0755); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join("data", "local-bash", "build.log")
			write(log, "stale result")
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "cmd.exe", "/d", "/c", "build-local.bat", "--no-pause")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "ARTEX_BASH="+bash)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code || !bytes.Contains(out, []byte(tc.want)) {
				t.Fatalf("expected exit %d and %q, got %v\n%s", tc.code, tc.want, err, out)
			}
			saved, err := os.ReadFile(filepath.Join(dir, log))
			if err != nil || !bytes.Contains(saved, []byte(tc.want)) || bytes.Contains(saved, []byte("stale result")) {
				t.Fatalf("unexpected build log: %v\n%s", err, saved)
			}
		})
	}
}
