package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSmartCaptureRealBashAndRead60KBWithExactLineAlignmentAndZeroDoubleTruncate(t *testing.T) {
	workDir := t.TempDir()
	outDir := filepath.Join(workDir, "cmd-output")

	// Build a ~60 KB file with 800 lines (~76 bytes/line) where line 400 and line 450
	// carry high-sensitivity markers, plus ANSI escapes to verify disk preserves raw bytes
	// while middle line numbers stay 100% aligned with the raw spilled file.
	var sb strings.Builder
	for line := 1; line <= 800; line++ {
		switch line {
		case 400:
			fmt.Fprintf(&sb, "LINE_%04d: \x1b[31mCRITICAL leak flag{stage2_line_400_exact_match}\x1b[0m padding_end\n", line)
		case 450:
			fmt.Fprintf(&sb, "LINE_%04d: config api_key = \"sk_live_998877665544332211\" padding_tail_end\n", line)
		default:
			fmt.Fprintf(&sb, "LINE_%04d: %s\n", line, strings.Repeat("x", 64))
		}
	}
	rawFileContent := sb.String()
	if len(rawFileContent) < 58000 {
		t.Fatalf("expected ~60KB fixture, got %d bytes", len(rawFileContent))
	}
	srcPath := filepath.Join(workDir, "fixture60k.log")
	if err := os.WriteFile(srcPath, []byte(rawFileContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Real actool.NewRead() wrapped with guardPanic
	guardedRead := guardPanic(actool.NewRead())
	outerTC := &actool.ToolContext{
		WorkingDir: workDir,
		OutputDir:  outDir,
		// Leave MaxOutputChars == 0 (SDK default 30,000) to match harness.execOne!
	}
	readIn, _ := json.Marshal(map[string]any{"file_path": srcPath, "limit": 2000})
	readRes, err := guardedRead.Call(t.Context(), readIn, outerTC)
	if err != nil || readRes.IsError {
		t.Fatalf("guarded Read failed: err=%v res=%s", err, readRes.Flatten())
	}
	if outerTC.MaxOutputChars != 0 {
		t.Fatalf("guardedTool mutated caller ToolContext.MaxOutputChars to %d", outerTC.MaxOutputChars)
	}
	readOut := readRes.Flatten()

	// Verify SDK outer capOutput (tool.CaptureOnce at 30K default) performs ZERO secondary truncation!
	if afterSDKCap := actool.CaptureOnce(outerTC, readOut); afterSDKCap != readOut {
		t.Fatalf("SDK outer CaptureOnce double-truncated smartCapture output!\nbefore len=%d\nafter len=%d", len(readOut), len(afterSDKCap))
	}
	if !strings.Contains(readOut, "LINE_0001:") || !strings.Contains(readOut, "LINE_0800:") {
		t.Fatal("expected both head (LINE_0001) and tail (LINE_0800) to be preserved in 18K head+tail capture")
	}
	if !strings.Contains(readOut, "L400[flag{]") || !strings.Contains(readOut, "L450[api_key]") {
		t.Fatalf("expected exact middle sniff line numbers L400[flag{] and L450[api_key] in:\n%s", readOut)
	}

	spilledReadPath := extractPersistedOutputPath(readOut)
	if spilledReadPath == "" {
		t.Fatalf("missing spilled path in <persisted-output>:\n%s", readOut)
	}
	spilledReadBytes, err := os.ReadFile(spilledReadPath)
	if err != nil {
		t.Fatalf("read spilled file %s: %v", spilledReadPath, err)
	}
	// Disk file MUST retain untouched ANSI escape codes from line 400!
	if !strings.Contains(string(spilledReadBytes), "\x1b[31mCRITICAL leak flag{stage2_line_400_exact_match}\x1b[0m") {
		t.Fatal("disk spilled file lost raw ANSI bytes (violated raw-first persistence rule)")
	}
	spilledReadLines := strings.Split(string(spilledReadBytes), "\n")
	if !strings.Contains(spilledReadLines[400-1], "flag{stage2_line_400_exact_match}") {
		t.Fatalf("disk line 400 mismatch: got %q", spilledReadLines[400-1])
	}
	if !strings.Contains(spilledReadLines[450-1], "sk_live_998877665544332211") {
		t.Fatalf("disk line 450 mismatch: got %q", spilledReadLines[450-1])
	}

	// 2. Real actool.NewBash() wrapped with guardPanic outputting the exact 60KB file
	guardedBash := guardPanic(actool.NewBash())
	bashIn, _ := json.Marshal(map[string]any{"command": "cat fixture60k.log"})
	bashRes, err := guardedBash.Call(t.Context(), bashIn, outerTC)
	if err != nil || bashRes.IsError {
		t.Fatalf("guarded Bash failed: err=%v res=%s", err, bashRes.Flatten())
	}
	bashOut := bashRes.Flatten()
	if actool.CaptureOnce(outerTC, bashOut) != bashOut {
		t.Fatal("SDK outer CaptureOnce double-truncated Bash smartCapture output")
	}
	if !strings.Contains(bashOut, "L400[flag{]") || !strings.Contains(bashOut, "L450[api_key]") {
		t.Fatalf("Bash middle sniff missing exact L400/L450 hits:\n%s", bashOut)
	}
	spilledBashPath := extractPersistedOutputPath(bashOut)
	spilledBashBytes, err := os.ReadFile(spilledBashPath)
	if err != nil {
		t.Fatalf("read Bash spilled file %s: %v", spilledBashPath, err)
	}
	// Normalize potential CRLF on Windows cat stdout if any; raw byte stream from Bash stdout is persisted verbatim.
	normalizedSpill := strings.ReplaceAll(string(spilledBashBytes), "\r\n", "\n")
	if strings.TrimSuffix(normalizedSpill, "\n") != strings.TrimSuffix(rawFileContent, "\n") {
		t.Fatalf("Bash spilled file content len=%d does not match raw 60KB output len=%d", len(normalizedSpill), len(rawFileContent))
	}
}

func TestSmartCapturePreservesGenericBase64AndFoldsOnlyMediaDataURIs(t *testing.T) {
	jwtPayload := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + strings.Repeat("eyJ1c2VyIjoiYWRtaW4ifQ", 20) + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	javaSerial := "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwACSQAEc2l6ZUhwdwQAAAAC" + strings.Repeat("c3IAEWphdmEubGFuZy5JbnRlZ2Vy", 16)
	shiroCookie := "rememberMe=" + strings.Repeat("kPH+bIxk5D2deZiIxcaaaA==", 20)
	viewState := "__VIEWSTATE=" + strings.Repeat("/wEPDwULLTE2MTY2ODcyMjlkZA==", 18)
	basicAuth := "Authorization: Basic " + strings.Repeat("YWRtaW46c3VwZXJzZWNyZXQ=", 16)
	nonMediaDataURI := "data:application/octet-stream;base64," + strings.Repeat("QUFBQUJCQkJDQ0ND", 24)
	htmlDataURI := "data:text/html;base64," + strings.Repeat("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", 12)

	pngMediaURI := "data:image/png;base64," + strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 30)
	fontMediaURI := "data:font/woff2;base64," + strings.Repeat("d09GMgABAAAAAAAwAA0AAAAA", 30)
	audioMediaURI := "data:audio/mpeg;base64," + strings.Repeat("SUQzBAAAAAAAI1RTU0UAAAAP", 30)
	videoMediaURI := "data:video/mp4;base64," + strings.Repeat("AAAAIGZ0eXBpc29tAAACAGlz", 30)

	raw := strings.Join([]string{
		"Line 1 JWT: " + jwtPayload,
		"Line 2 Java: " + javaSerial,
		"Line 3 Shiro: " + shiroCookie,
		"Line 4 ViewState: " + viewState,
		"Line 5 Basic: " + basicAuth,
		"Line 6 AppDataURI: " + nonMediaDataURI,
		"Line 7 HTMLDataURI: " + htmlDataURI,
		"Line 8 Image: <img src=\"" + pngMediaURI + "\">",
		"Line 9 Font: url(" + fontMediaURI + ")",
		"Line 10 Audio: " + audioMediaURI,
		"Line 11 Video: " + videoMediaURI,
		"Line 12 End",
	}, "\n")

	denoised := denoiseLinePreserving(raw)

	// Strictly identical '\n' count so line numbers never drift!
	if gotNL, wantNL := strings.Count(denoised, "\n"), strings.Count(raw, "\n"); gotNL != wantNL {
		t.Fatalf("newline count changed: got %d, want %d", gotNL, wantNL)
	}

	// Red Line #1: EVERY generic Base64 & non-media Data URI MUST remain 100% intact!
	for _, mustKeep := range []struct {
		name, val string
	}{
		{"JWT", jwtPayload},
		{"Java rO0AB", javaSerial},
		{"Shiro rememberMe", shiroCookie},
		{"ViewState", viewState},
		{"Basic Auth", basicAuth},
		{"application/octet-stream Data URI", nonMediaDataURI},
		{"text/html Data URI", htmlDataURI},
	} {
		if !strings.Contains(denoised, mustKeep.val) {
			t.Fatalf("%s was wrongly stripped or altered during denoising!", mustKeep.name)
		}
	}

	// Static media Data URIs (image/font/audio/video) MUST be folded!
	for _, mustFold := range []string{pngMediaURI, fontMediaURI, audioMediaURI, videoMediaURI} {
		if strings.Contains(denoised, mustFold) {
			t.Fatalf("media Data URI should have been folded: %.60s...", mustFold)
		}
	}
	if strings.Count(denoised, "static media base64 omitted]") != 4 {
		t.Fatalf("expected 4 folded static media placeholders, got:\n%s", denoised)
	}
}

func TestSmartCapture50KBCarriageReturnProgressPlus3KBBodyNoTruncation(t *testing.T) {
	outDir := t.TempDir()
	var progress strings.Builder
	for i := 1; i <= 1000; i++ {
		fmt.Fprintf(&progress, "\x1b[2KDownloading wordlist... %3d%% [====================] %05d/1000\r", i*100/1000, i)
	}
	progress.WriteString("Download complete: 1000/1000 entries.\n")

	var body strings.Builder
	for i := 1; i <= 45; i++ {
		fmt.Fprintf(&body, "[+] Found endpoint /api/v1/admin/user_%02d (HTTP 200, len=412)\n", i)
	}
	bodyText := body.String() // ~3 KB
	fullRaw := progress.String() + bodyText
	if len(fullRaw) < 50000 {
		t.Fatalf("precondition: expected >50KB raw output, got %d", len(fullRaw))
	}

	mockTool := guardPanic(actool.Build(actool.Spec{
		Name:   "progress_tool",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return actool.Text(fullRaw), nil
		},
	}))

	tc := &actool.ToolContext{OutputDir: outDir}
	res, err := mockTool.Call(t.Context(), json.RawMessage(`{}`), tc)
	if err != nil {
		t.Fatal(err)
	}
	got := res.Flatten()
	if strings.Contains(got, "<persisted-output>") || strings.Contains(got, "truncated]") {
		t.Fatalf("50KB \\r progress + 3KB body must return in full without truncation after denoising, got len=%d:\n%s", len(got), got)
	}
	if !strings.Contains(got, bodyText) {
		t.Fatal("3KB payload body was not preserved in full")
	}
	if strings.Count(got, "\n") != strings.Count(fullRaw, "\n") {
		t.Fatalf("line count changed: got %d, want %d", strings.Count(got, "\n"), strings.Count(fullRaw, "\n"))
	}
	// Outer 30K capOutput must also pass it through untouched.
	if actool.CaptureOnce(tc, got) != got {
		t.Fatal("outer CaptureOnce altered denoised 3KB output")
	}

	// Verify raw 53KB file was persisted untouched on disk before denoising.
	entries, err := os.ReadDir(outDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 raw spill file in %s, got %d (%v)", outDir, len(entries), err)
	}
	diskBytes, err := os.ReadFile(filepath.Join(outDir, entries[0].Name()))
	if err != nil || string(diskBytes) != fullRaw {
		t.Fatalf("disk spill len=%d must equal 100%% raw 53KB output len=%d", len(diskBytes), len(fullRaw))
	}
}

func TestSmartCapture4MBInnerCeilingUTF8ChineseBoundariesAndWebFetchTakeover(t *testing.T) {
	outDir := t.TempDir()

	// 1. Verify innerTC.MaxOutputChars == 4 MiB ceiling and UTF-8 Chinese rune-boundary safety.
	var seenInnerMax int
	// Build > 25 KB of pure 3-byte Chinese UTF-8 characters so naive byte slicing at
	// 7,200 or len-10,800 would split multi-byte runes if not UTF-8 aligned.
	chineseChunk := strings.Repeat("渗透测试安全边界校验中文多字节字符集不乱码\n", 450)
	utf8Tool := guardPanic(actool.Build(actool.Spec{
		Name:   "utf8_probe",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, innerTC *actool.ToolContext) (actool.Result, error) {
			if innerTC != nil {
				seenInnerMax = innerTC.MaxOutputChars
			}
			return actool.Text(chineseChunk), nil
		},
	}))

	tc := &actool.ToolContext{OutputDir: outDir}
	res, err := utf8Tool.Call(t.Context(), json.RawMessage(`{}`), tc)
	if err != nil {
		t.Fatal(err)
	}
	if seenInnerMax != 4*1024*1024 {
		t.Fatalf("innerTC.MaxOutputChars = %d, want 4 MiB (%d)", seenInnerMax, 4*1024*1024)
	}
	gotUTF8 := res.Flatten()
	if !utf8.ValidString(gotUTF8) || strings.ContainsRune(gotUTF8, utf8.RuneError) {
		t.Fatal("UTF-8 head/tail cut split a multi-byte Chinese rune!")
	}
	if !strings.Contains(gotUTF8, "<persisted-output>") {
		t.Fatal("expected <persisted-output> on >25KB Chinese output")
	}

	// 2. Verify explicit WebFetch takeover via appendGuardedWebFetch + EnableWebFetch=false
	// inside a full agentcore.Session (default MaxToolOutputChars=30000, zero double truncation).
	var page strings.Builder
	page.WriteString("<html><body><pre>\n")
	for i := 1; i <= 700; i++ {
		if i == 350 {
			fmt.Fprintf(&page, "ROW_%04d: leaked Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig\n", i)
		} else {
			fmt.Fprintf(&page, "ROW_%04d: %s\n", i, strings.Repeat("w", 56))
		}
	}
	page.WriteString("</pre></body></html>")

	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page.String()))
	}))
	defer webSrv.Close()

	turn := 0
	var toolResultSeenByModel string
	prov := &funcProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		turn++
		if turn == 1 {
			inJSON, _ := json.Marshal(map[string]any{"url": webSrv.URL + "/dump"})
			return llm.Message{
				Role: llm.RoleAssistant,
				Content: []llm.ContentBlock{{
					Type:  llm.BlockToolUse,
					ID:    "wf_1",
					Name:  "WebFetch",
					Input: inJSON,
				}},
			}, "tool_use", llm.Usage{InputTokens: 50, OutputTokens: 15}, nil
		}
		for _, m := range req.Messages {
			for _, b := range m.Content {
				if b.Type == llm.BlockToolResult && b.ToolUseID == "wf_1" {
					toolResultSeenByModel = blocksText(b.Content)
				}
			}
		}
		return llm.Message{
			Role:    llm.RoleAssistant,
			Content: []llm.ContentBlock{llm.TextBlock("fetched")},
		}, "end_turn", llm.Usage{InputTokens: 500, OutputTokens: 5}, nil
	}}

	tools := appendGuardedWebFetch(nil, "", "")
	sessOpts := agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{"test explicit webfetch"},
		Tools:                  tools,
		EnableWebFetch:         false, // explicitly managed in Tools via guardedTool
		PermissionMode:         permission.ModeBypass,
		ToolOutputDir:          filepath.Join(outDir, "wf-spills"),
		DisableBackgroundTasks: true,
		NonStreaming:           true,
	}
	if sessOpts.MaxToolOutputChars != 0 {
		t.Fatalf("MaxToolOutputChars must remain default 0 (30K), got %d", sessOpts.MaxToolOutputChars)
	}
	sess := agentcore.NewSession(sessOpts)
	defer sess.Close()
	for _, err := range sess.Prompt(t.Context(), "fetch dump") {
		if err != nil {
			t.Fatalf("session prompt: %v", err)
		}
	}
	if !strings.Contains(toolResultSeenByModel, "<persisted-output>") ||
		!strings.Contains(toolResultSeenByModel, "ROW_0001:") ||
		!strings.Contains(toolResultSeenByModel, "ROW_0700:") ||
		!strings.Contains(toolResultSeenByModel, "[eyJ]") {
		t.Fatalf("WebFetch tool_result did not receive 18K head+sniff+tail smartCapture:\n%.600s", toolResultSeenByModel)
	}

	// 3. Extreme > 4 MiB output already spilled by norma's inner tool.Capture ->
	// smartCapture streams from the spilled file without double-spilling.
	extremeDir := filepath.Join(outDir, "extreme-4mb")
	extremeTool := guardPanic(actool.Build(actool.Spec{
		Name:   "extreme_dump",
		Schema: map[string]any{"type": "object"},
		Run: func(_ context.Context, _ json.RawMessage, innerTC *actool.ToolContext) (actool.Result, error) {
			var big strings.Builder
			big.Grow(4*1024*1024 + 131072)
			big.WriteString("EXTREME_HEAD_LINE_1\n")
			lineChunk := strings.Repeat("m", 95) + "\n" // 96 bytes/line
			for i := 2; i <= 45000; i++ {
				if i == 22000 {
					big.WriteString("MID_SECRET_LINE: private_key = \"-----BEGIN RSA PRIVATE KEY-----\"\n")
				} else {
					big.WriteString(lineChunk)
				}
			}
			big.WriteString("EXTREME_TAIL_FINAL_LINE\n")
			// Simulate norma built-in tool calling actool.Capture(innerTC, ...)
			return actool.Text(actool.Capture(innerTC, big.String())), nil
		},
	}))
	exRes, err := extremeTool.Call(t.Context(), json.RawMessage(`{}`), &actool.ToolContext{OutputDir: extremeDir})
	if err != nil {
		t.Fatal(err)
	}
	exText := exRes.Flatten()
	if len(exText) > 22000 {
		t.Fatalf("extreme >4MB output should shrink to ~18K view, got %d bytes", len(exText))
	}
	if !strings.Contains(exText, "EXTREME_HEAD_LINE_1") ||
		!strings.Contains(exText, "EXTREME_TAIL_FINAL_LINE") ||
		!strings.Contains(exText, "L22000[private_key]") {
		t.Fatalf("extreme >4MB streamed smartCapture missing head/tail/L22000 hit:\n%.600s", exText)
	}
	exFiles, _ := os.ReadDir(extremeDir)
	if len(exFiles) != 1 {
		t.Fatalf("expected exactly 1 spilled file for >4MB output (no double-spill), got %d", len(exFiles))
	}
}

func TestSmartCaptureSpillFailurePreserves25KBFullAnd50KBMiddleEvidenceWithoutOuterDoubleTruncate(t *testing.T) {
	tmp := t.TempDir()
	// Point OutputDir at an existing regular file so os.MkdirAll fails deterministically.
	blockerFile := filepath.Join(tmp, "not-a-directory")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	brokenTC := &actool.ToolContext{
		OutputDir: filepath.Join(blockerFile, "spills"),
	}

	// 1. 25 KB output (> 18 KB, <= 30 KB outer ceiling) when spill fails -> 100% lossless!
	raw25K := strings.Repeat("LINE_25K_PAYLOAD_0123456789\n", 900) // ~25.2 KB
	got25K := smartCaptureText(brokenTC, raw25K)
	if got25K != raw25K {
		t.Fatalf("25KB unspillable output was needlessly truncated: got len=%d, want exact %d", len(got25K), len(raw25K))
	}
	if actool.CaptureOnce(brokenTC, got25K) != got25K {
		t.Fatal("outer CaptureOnce truncated 25KB output")
	}

	// 2. 55 KB output (> 30 KB outer ceiling) when spill fails -> preserves head, tail,
	// AND verbatim inline high-sensitivity middle lines within <= 30,000 bytes, with
	// "[... characters truncated]" so outer CaptureOnce performs ZERO secondary cut!
	var sb55 strings.Builder
	for i := 1; i <= 750; i++ {
		switch i {
		case 370:
			fmt.Fprintf(&sb55, "MID_370: leaked flag{unspillable_mid_line_secret_404}\n")
		case 390:
			fmt.Fprintf(&sb55, "MID_390: Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.UNSPILLABLE_PAYLOAD.sig\n")
		default:
			fmt.Fprintf(&sb55, "ROW_%04d: %s\n", i, strings.Repeat("p", 62))
		}
	}
	raw55K := sb55.String()
	if len(raw55K) < 52000 {
		t.Fatalf("expected >52KB fixture, got %d", len(raw55K))
	}
	got55K := smartCaptureText(brokenTC, raw55K)
	if len(got55K) > 30000 {
		t.Fatalf("degraded 55KB capture exceeded 30K outer ceiling: len=%d", len(got55K))
	}
	if !strings.Contains(got55K, "characters truncated]") {
		t.Fatalf("degraded 55KB capture missing norma alreadyCaptured marker:\n%s", got55K)
	}
	if actool.CaptureOnce(brokenTC, got55K) != got55K {
		t.Fatal("outer CaptureOnce double-truncated degraded 55KB capture!")
	}
	for _, must := range []string{
		"ROW_0001:",
		"ROW_0750:",
		"flag{unspillable_mid_line_secret_404}",
		"eyJhbGciOiJIUzI1NiJ9.UNSPILLABLE_PAYLOAD.sig",
	} {
		if !strings.Contains(got55K, must) {
			t.Fatalf("degraded 55KB capture lost %q:\n%s", must, got55K)
		}
	}

	// 3. When OutputDir fails but WorkingDir is writable, rescues full raw spill to <WorkingDir>/cmd-output!
	rescueDir := filepath.Join(tmp, "workdir-rescue")
	rescueTC := &actool.ToolContext{
		OutputDir:  filepath.Join(blockerFile, "spills"),
		WorkingDir: rescueDir,
	}
	rescued := smartCaptureText(rescueTC, raw55K)
	rescuedPath := extractPersistedOutputPath(rescued)
	if rescuedPath == "" {
		t.Fatalf("WorkingDir fallback spill did not persist file:\n%s", rescued)
	}
	diskBytes, err := os.ReadFile(rescuedPath)
	if err != nil || string(diskBytes) != raw55K {
		t.Fatalf("WorkingDir fallback file mismatch: err=%v len=%d want=%d", err, len(diskBytes), len(raw55K))
	}
}

type funcProvider struct {
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p *funcProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}

func (p *funcProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, u, err := p.complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: u}, nil)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Text()}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}
