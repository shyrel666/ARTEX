package agent

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// smartCaptureInnerMaxChars relaxes ToolContext.MaxOutputChars inside
	// guardedTool.Call to a 4 MiB OOM-safe ceiling so <= 4 MiB outputs are not
	// prematurely head-cut by norma's inner tool.Capture / readCapture.
	// Outer agentcore.Options.MaxToolOutputChars MUST stay at default 30,000.
	smartCaptureInnerMaxChars = 4 * 1024 * 1024 // 4 MiB

	// smartCaptureMaxBytes is the context budget per tool output after denoising:
	// 40% head (7,200 bytes) + 60% tail (10,800 bytes) = 18,000 bytes.
	smartCaptureMaxBytes  = 18000
	smartCaptureHeadBytes = 7200
	smartCaptureTailBytes = 10800

	// maxStreamScanBytes caps line-by-line middle sniffing when streaming an
	// extreme (> 4 MiB) file already spilled by norma's inner tool.Capture.
	maxStreamScanBytes   = 32 * 1024 * 1024 // 32 MiB
	maxReportedSniffHits = 25

	// Outer norma agentcore.Options.MaxToolOutputChars default ceiling (30,000 bytes).
	normaDefaultOuterMaxBytes = 30000
	noSpillMaxExcerptBytes    = 7500
	noSpillMaxSingleLineBytes = 400

	smartCaptureMarker = "omitted middle lines L"
)

var smartSpillSeq atomic.Int64

var (
	// ansiEscapeSingleLineRe strips CSI, same-line OSC, and 2-byte ESC sequences.
	// Explicitly excludes '\n' from every character class so line count never changes.
	ansiEscapeSingleLineRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\n\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[@-Z\\-_]`)

	// mediaDataURIRe ONLY matches explicit static media Data URIs carrying
	// data:(image|font|audio|video)/...;base64,<256+ base64 chars>.
	// Generic Base64 (JWT eyJ..., Java serialization rO0AB..., Shiro rememberMe,
	// ViewState, SAML, Basic Auth, keys, data:application/..., data:text/...) is
	// NEVER matched (Red Line #1). Excludes '\n' so line numbers never shift.
	mediaDataURIRe = regexp.MustCompile(`(?i)data:(image|font|audio|video)/([a-zA-Z0-9.+-]+)(?:;[a-zA-Z0-9.+-]+=[^;,\s\r\n]+)*;base64,([A-Za-z0-9+/=]{256,})`)
)

type sensitiveMarker struct {
	label         string
	needle        string
	caseSensitive bool
}

// highSensitivityMarkers lists security-critical indicators sniffed in the
// omitted middle section of oversized outputs (exact 1-based line numbers).
var highSensitivityMarkers = []sensitiveMarker{
	{label: "flag{", needle: "flag{", caseSensitive: false},
	{label: "eyJ", needle: "eyJ", caseSensitive: true},
	{label: "rO0AB", needle: "rO0AB", caseSensitive: true},
	{label: "rememberMe", needle: "rememberme", caseSensitive: false},
	{label: "private_key", needle: "private_key", caseSensitive: false},
	{label: "api_key", needle: "api_key", caseSensitive: false},
	{label: "apikey", needle: "apikey", caseSensitive: false},
	{label: "sql syntax", needle: "sql syntax", caseSensitive: false},
	{label: "traceback", needle: "traceback", caseSensitive: false},
	{label: "exception", needle: "exception", caseSensitive: false},
	{label: "bearer", needle: "bearer", caseSensitive: false},
	{label: "password", needle: "password", caseSensitive: false},
	{label: "secret", needle: "secret", caseSensitive: false},
	{label: "admin", needle: "admin", caseSensitive: false},
}

func prepareSmartCaptureToolContext(tc *actool.ToolContext) *actool.ToolContext {
	if tc == nil || tc.OutputDir == "" {
		return tc
	}
	tcCopy := *tc
	if tcCopy.MaxOutputChars < smartCaptureInnerMaxChars {
		tcCopy.MaxOutputChars = smartCaptureInnerMaxChars
	}
	return &tcCopy
}

func smartCaptureResult(tc *actool.ToolContext, res actool.Result) actool.Result {
	if len(res.Content) == 0 {
		return res
	}
	var updated []llm.ContentBlock
	for i, b := range res.Content {
		if b.Type != llm.BlockText || b.Text == "" {
			continue
		}
		captured := smartCaptureText(tc, b.Text)
		if captured != b.Text {
			if updated == nil {
				updated = append([]llm.ContentBlock(nil), res.Content...)
			}
			updated[i].Text = captured
		}
	}
	if updated != nil {
		res.Content = updated
	}
	return res
}

func smartCaptureText(tc *actool.ToolContext, raw string) string {
	if raw == "" {
		return raw
	}
	// Idempotent guard: output already processed by smartCapture passes straight through.
	if strings.Contains(raw, "<persisted-output>") && strings.Contains(raw, smartCaptureMarker) {
		return raw
	}

	// Extreme > 4 MiB path: SDK's inner tool.Capture already spilled full raw bytes
	// to disk and returned a 4 MiB head + <persisted-output>...Full output saved to <path>.
	// Stream head, middle sensitive line numbers, and tail directly from that file.
	if strings.Contains(raw, "<persisted-output>") {
		if existingPath := extractPersistedOutputPath(raw); existingPath != "" {
			trailing := extractTrailingAfterPersistedTag(raw)
			if streamed, ok := smartCaptureFromSpilledFile(existingPath, trailing); ok {
				return streamed
			}
		}
		return raw
	}

	// Fast path: small output with no ANSI, CR, or media Data URI -> zero alloc, zero I/O.
	if len(raw) <= smartCaptureMaxBytes && !mayNeedDenoising(raw) {
		return raw
	}

	// Iron Rule (Red Line #8): When raw output exceeds threshold and OutputDir is
	// configured, spill 100% untouched original bytes to disk FIRST before any
	// denoising or head/tail slicing. If OutputDir fails, fall back to WorkingDir.
	var (
		spilledPath string
		spillErr    error
	)
	if len(raw) > smartCaptureMaxBytes && tc != nil {
		if tc.OutputDir != "" {
			spilledPath, spillErr = spillRawToolOutput(tc.OutputDir, raw)
		}
		if spilledPath == "" && tc.WorkingDir != "" && filepath.Clean(tc.WorkingDir) != filepath.Clean(tc.OutputDir) {
			spilledPath, spillErr = spillRawToolOutput(filepath.Join(tc.WorkingDir, "cmd-output"), raw)
		}
	}

	// Safe line-preserving denoising on the in-context copy ONLY.
	// Invariant: strings.Count(denoised, "\n") == strings.Count(raw, "\n").
	denoised := denoiseLinePreserving(raw)

	// If denoising brought the output within the 18,000-byte context budget (e.g.
	// 50 KB \r progress bar + 3 KB payload -> 3 KB), return it in full without
	// truncation. Outer norma capOutput remains at 30,000 so it passes untouched.
	if len(denoised) <= smartCaptureMaxBytes {
		return denoised
	}

	if spilledPath != "" {
		headEnd := utf8SafeHeadEnd(denoised, smartCaptureHeadBytes)
		tailStart := utf8SafeTailStart(denoised, smartCaptureTailBytes)
		if tailStart < headEnd {
			tailStart = headEnd
		}
		head := denoised[:headEnd]
		tail := denoised[tailStart:]
		totalLines := strings.Count(raw, "\n") + 1
		midStartLine := strings.Count(denoised[:headEnd], "\n") + 1
		midEndLine := strings.Count(denoised[:tailStart], "\n") + 1
		sniffSummary := sniffMiddleLinesInMemory(denoised, headEnd, tailStart, midStartLine)
		return head + formatPersistedOutputBanner(len(raw), totalLines, midStartLine, midEndLine, sniffSummary, spilledPath) + tail
	}

	// Degraded no-spill path (OutputDir unset or disk write failed):
	// 1. If denoised fits inside outer norma CaptureOnce ceiling (default 30,000 bytes),
	//    return 100% of denoised verbatim rather than cutting prematurely at 18,000.
	outerMax := normaDefaultOuterMaxBytes
	if tc != nil && tc.MaxOutputChars > 0 && tc.MaxOutputChars < outerMax {
		outerMax = tc.MaxOutputChars
	}
	if len(denoised) <= outerMax {
		return denoised
	}

	// 2. Output exceeds outerMax and cannot be persisted to disk: expand head+tail to
	//    utilize the full outerMax budget AND inline verbatim excerpts of high-sensitivity
	//    middle lines so critical evidence (flags/JWTs/keys/errors) is not lost, while
	//    emitting "[N characters truncated]" so outer CaptureOnce stays idempotent.
	return buildNoSpillDegradedCapture(denoised, outerMax, spillErr)
}

func formatPersistedOutputBanner(rawBytes int, totalLines, midStartLine, midEndLine int, sniffSummary, spilledPath string) string {
	return fmt.Sprintf(
		"\n\n... <persisted-output>[Output too large: full %d bytes / %d lines (%s%d..L%d; %s; use Read(file_path, offset, limit) or Bash grep/sed to inspect). Full output saved to %s </persisted-output> ...\n\n",
		rawBytes, totalLines, smartCaptureMarker, midStartLine, midEndLine, sniffSummary, spilledPath,
	)
}

func extractTrailingAfterPersistedTag(s string) string {
	const closeTag = "</persisted-output>"
	idx := strings.LastIndex(s, closeTag)
	if idx < 0 {
		return ""
	}
	return s[idx+len(closeTag):]
}

func spillRawToolOutput(dir, raw string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", err
	}
	name := fmt.Sprintf("output-%d-%d.txt", time.Now().Unix(), smartSpillSeq.Add(1))
	path := filepath.Join(abs, name)
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

func mayNeedDenoising(s string) bool {
	if strings.IndexByte(s, '\x1b') >= 0 || strings.IndexByte(s, '\r') >= 0 {
		return true
	}
	if len(s) >= 270 && (strings.Contains(s, ";base64,") || strings.Contains(s, ";BASE64,")) {
		return true
	}
	return false
}

// denoiseLinePreserving cleans ANSI escapes, same-line \r progress refreshes, and
// static media data:(image|font|audio|video)/...;base64,... URIs strictly line-by-line
// separated on '\n', guaranteeing 0 '\n' insertions or deletions so 1-based line
// numbers match the untouched raw file on disk 100%.
func denoiseLinePreserving(raw string) string {
	if !mayNeedDenoising(raw) {
		return raw
	}
	var out strings.Builder
	out.Grow(min(len(raw), smartCaptureMaxBytes+4096))

	rem := raw
	first := true
	for {
		var line string
		nl := strings.IndexByte(rem, '\n')
		if nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
		}
		if !first {
			out.WriteByte('\n')
		}
		first = false
		out.WriteString(denoiseSingleLine(line))
		if nl < 0 {
			break
		}
	}
	return out.String()
}

// denoiseSingleLine processes a single line containing NO '\n' and returns a
// cleaned string containing NO '\n'.
func denoiseSingleLine(line string) string {
	if line == "" {
		return ""
	}
	if strings.IndexByte(line, '\x1b') >= 0 {
		line = ansiEscapeSingleLineRe.ReplaceAllString(line, "")
	}
	if strings.IndexByte(line, '\r') >= 0 {
		line = collapseCarriageReturnProgress(line)
	}
	if len(line) >= 270 && (strings.Contains(line, ";base64,") || strings.Contains(line, ";BASE64,")) {
		line = foldStaticMediaDataURIs(line)
	}
	return line
}

func collapseCarriageReturnProgress(line string) string {
	core := strings.TrimRight(line, "\r")
	if strings.IndexByte(core, '\r') >= 0 {
		parts := strings.Split(core, "\r")
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				return parts[i]
			}
		}
		return ""
	}
	// Collapse repeated bare '\r\r...' floods while preserving a normal single trailing '\r' (CRLF).
	if len(line)-len(core) > 1 {
		return core
	}
	return line
}

func foldStaticMediaDataURIs(line string) string {
	return mediaDataURIRe.ReplaceAllStringFunc(line, func(match string) string {
		sub := mediaDataURIRe.FindStringSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		return fmt.Sprintf("data:%s/%s;base64,[...%d chars static media base64 omitted]", sub[1], sub[2], len(sub[3]))
	})
}

func utf8SafeHeadEnd(s string, maxBytes int) int {
	if maxBytes <= 0 {
		return 0
	}
	if len(s) <= maxBytes {
		return len(s)
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return end
}

func utf8SafeTailStart(s string, maxBytes int) int {
	if maxBytes <= 0 {
		return len(s)
	}
	if len(s) <= maxBytes {
		return 0
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return start
}

func detectLineSensitivity(line string) string {
	if line == "" {
		return ""
	}
	var lower string
	lowerReady := false
	for _, m := range highSensitivityMarkers {
		if m.caseSensitive {
			if strings.Contains(line, m.needle) {
				return m.label
			}
			continue
		}
		if !lowerReady {
			lower = strings.ToLower(line)
			lowerReady = true
		}
		if strings.Contains(lower, m.needle) {
			return m.label
		}
	}
	return ""
}

// sniffMiddleLinesInMemory inspects the complete lines spanning denoised[headEnd:tailStart]
// (expanding to the enclosing '\n' boundaries so keywords split across headEnd/tailStart
// are never missed) and reports exact 1-based line numbers matching the disk file.
func sniffMiddleLinesInMemory(denoised string, headEnd, tailStart, midStartLine int) string {
	lineStartIdx := 0
	if prevNL := strings.LastIndexByte(denoised[:headEnd], '\n'); prevNL >= 0 {
		lineStartIdx = prevNL + 1
	}
	lineEndIdx := len(denoised)
	if nextNL := strings.IndexByte(denoised[tailStart:], '\n'); nextNL >= 0 {
		lineEndIdx = tailStart + nextNL
	}
	if lineEndIdx < lineStartIdx {
		lineEndIdx = lineStartIdx
	}

	slice := denoised[lineStartIdx:lineEndIdx]
	lineNo := midStartLine
	var hits []string
	totalHits := 0

	rem := slice
	for {
		var line string
		nl := strings.IndexByte(rem, '\n')
		if nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
		}
		if label := detectLineSensitivity(line); label != "" {
			totalHits++
			if len(hits) < maxReportedSniffHits {
				hits = append(hits, fmt.Sprintf("L%d[%s]", lineNo, label))
			}
		}
		if nl < 0 {
			break
		}
		lineNo++
	}
	return formatSniffHitsSummary(hits, totalHits)
}

func formatSniffHitsSummary(hits []string, totalHits int) string {
	if totalHits == 0 {
		return "no high-sensitivity markers in omitted middle"
	}
	summary := "high-sensitivity hits at " + strings.Join(hits, ", ")
	if totalHits > len(hits) {
		summary += fmt.Sprintf(" (+%d more lines)", totalHits-len(hits))
	}
	return summary
}

func buildNoSpillDegradedCapture(denoised string, outerMax int, spillErr error) string {
	// First probe middle hits against standard 18K head/tail boundaries to size inline excerpts.
	baseHeadEnd := utf8SafeHeadEnd(denoised, smartCaptureHeadBytes)
	baseTailStart := utf8SafeTailStart(denoised, smartCaptureTailBytes)
	if baseTailStart < baseHeadEnd {
		baseTailStart = baseHeadEnd
	}
	baseMidStartLine := strings.Count(denoised[:baseHeadEnd], "\n") + 1
	excerpts := collectMiddleSensitiveExcerpts(denoised, baseHeadEnd, baseTailStart, baseMidStartLine, noSpillMaxExcerptBytes)

	const bannerOverhead = 560
	availForHeadTail := outerMax - len(excerpts) - bannerOverhead - 64
	if availForHeadTail < 4096 {
		availForHeadTail = 4096
	}
	headBudget := availForHeadTail * 40 / 100
	tailBudget := availForHeadTail - headBudget

	headEnd := utf8SafeHeadEnd(denoised, headBudget)
	tailStart := utf8SafeTailStart(denoised, tailBudget)
	if tailStart < headEnd {
		tailStart = headEnd
	}
	head := denoised[:headEnd]
	tail := denoised[tailStart:]
	midStartLine := strings.Count(denoised[:headEnd], "\n") + 1
	midEndLine := strings.Count(denoised[:tailStart], "\n") + 1
	sniffSummary := sniffMiddleLinesInMemory(denoised, headEnd, tailStart, midStartLine)
	// Re-collect excerpts strictly for the final [headEnd:tailStart] window so lines already covered by expanded head/tail are not duplicated.
	excerptCap := min(noSpillMaxExcerptBytes, max(outerMax-len(head)-len(tail)-bannerOverhead, 0))
	excerpts = collectMiddleSensitiveExcerpts(denoised, headEnd, tailStart, midStartLine, excerptCap)

	spillNote := "disk spill unavailable"
	if spillErr != nil {
		spillNote = "disk spill failed"
	}
	omittedBytes := len(denoised) - len(head) - len(tail)
	// Include exact "[%d characters truncated]" token recognized by norma tool.CaptureOnce's alreadyCaptured().
	banner := fmt.Sprintf(
		"\n\n... [%d characters truncated] (%s; %s%d..L%d; %s)",
		omittedBytes, spillNote, smartCaptureMarker, midStartLine, midEndLine, sniffSummary,
	)
	if excerpts != "" {
		banner += "\n[Preserved high-sensitivity middle lines]:\n" + excerpts
	}
	banner += " ...\n\n"
	return head + banner + tail
}

func collectMiddleSensitiveExcerpts(denoised string, headEnd, tailStart, midStartLine, maxBytes int) string {
	if maxBytes <= 0 || tailStart <= headEnd {
		return ""
	}
	lineStartIdx := 0
	if prevNL := strings.LastIndexByte(denoised[:headEnd], '\n'); prevNL >= 0 {
		lineStartIdx = prevNL + 1
	}
	lineEndIdx := len(denoised)
	if nextNL := strings.IndexByte(denoised[tailStart:], '\n'); nextNL >= 0 {
		lineEndIdx = tailStart + nextNL
	}
	if lineEndIdx <= lineStartIdx {
		return ""
	}
	rem := denoised[lineStartIdx:lineEndIdx]
	lineNo := midStartLine
	var buf strings.Builder
	for {
		var line string
		nl := strings.IndexByte(rem, '\n')
		if nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
		}
		if label := detectLineSensitivity(line); label != "" {
			trimmed := strings.TrimRight(line, "\r")
			cut := utf8SafeHeadEnd(trimmed, noSpillMaxSingleLineBytes)
			snippet := trimmed[:cut]
			if cut < len(trimmed) {
				snippet += "…"
			}
			entry := fmt.Sprintf("  L%d[%s]: %s", lineNo, label, snippet)
			if buf.Len() > 0 {
				entry = "\n" + entry
			}
			if buf.Len()+len(entry) > maxBytes {
				break
			}
			buf.WriteString(entry)
		}
		if nl < 0 {
			break
		}
		lineNo++
	}
	return buf.String()
}

// smartCaptureFromSpilledFile streams an already-spilled (> 4 MiB) file on disk
// with bounded memory and maxStreamScanBytes scan cap to build the 18K smart view.
func smartCaptureFromSpilledFile(spilledPath, trailing string) (string, bool) {
	f, err := os.Open(spilledPath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() {
		return "", false
	}
	rawBytes := int(info.Size())

	const headCollectTarget = smartCaptureHeadBytes + 4096
	const tailRingTarget = smartCaptureTailBytes + 8192

	type recordedHit struct {
		lineNo int
		label  string
	}
	var (
		headBuf      strings.Builder
		headDone     bool
		headEndLine  = 1
		tailRing     []string
		tailRingSize int
		scannedBytes int64
		lineNo       = 0
		rawHits      []recordedHit
		hitScanCap   bool
	)

	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		rawLine, readErr := reader.ReadString('\n')
		if len(rawLine) > 0 {
			lineNo++
			scannedBytes += int64(len(rawLine))
			hasNL := strings.HasSuffix(rawLine, "\n")
			trimmed := strings.TrimSuffix(rawLine, "\n")
			cleanLine := denoiseSingleLine(trimmed)

			if !headDone {
				if lineNo > 1 {
					headBuf.WriteByte('\n')
				}
				headBuf.WriteString(cleanLine)
				headEndLine = lineNo
				if headBuf.Len() >= headCollectTarget {
					headDone = true
				}
			}
			if label := detectLineSensitivity(cleanLine); label != "" {
				rawHits = append(rawHits, recordedHit{lineNo: lineNo, label: label})
			}

			entry := cleanLine
			if hasNL {
				entry += "\n"
			}
			tailRing = append(tailRing, entry)
			tailRingSize += len(entry)
			for len(tailRing) > 1 && tailRingSize-len(tailRing[0]) >= tailRingTarget {
				tailRingSize -= len(tailRing[0])
				tailRing = tailRing[1:]
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", false
		}
		if scannedBytes >= maxStreamScanBytes {
			hitScanCap = true
			break
		}
	}

	headStr := headBuf.String()
	headEnd := utf8SafeHeadEnd(headStr, smartCaptureHeadBytes)
	head := headStr[:headEnd]
	midStartLine := strings.Count(head, "\n") + 1
	if midStartLine < 1 {
		midStartLine = headEndLine
	}

	var tailSource string
	totalLines := lineNo
	if hitScanCap && info.Size() > scannedBytes {
		// File exceeds 32 MiB scan ceiling: seek straight to the last 64 KiB for tail.
		seekOff := max(info.Size()-64*1024, 0)
		if _, err := f.Seek(seekOff, io.SeekStart); err == nil {
			tailRaw, _ := io.ReadAll(io.LimitReader(f, 64*1024))
			// Drop incomplete first line after arbitrary seek offset.
			if nl := strings.IndexByte(string(tailRaw), '\n'); nl >= 0 && seekOff > 0 {
				tailRaw = tailRaw[nl+1:]
			}
			tailSource = denoiseLinePreserving(string(tailRaw))
		}
	} else {
		tailSource = strings.Join(tailRing, "")
	}

	tailStart := utf8SafeTailStart(tailSource, smartCaptureTailBytes)
	tail := tailSource[tailStart:]
	midEndLine := max(totalLines-strings.Count(tail, "\n"), midStartLine)

	var hits []string
	totalHits := 0
	for _, h := range rawHits {
		if h.lineNo < midStartLine || h.lineNo > midEndLine {
			continue
		}
		totalHits++
		if len(hits) < maxReportedSniffHits {
			hits = append(hits, fmt.Sprintf("L%d[%s]", h.lineNo, h.label))
		}
	}

	sniffSummary := formatSniffHitsSummary(hits, totalHits)
	if hitScanCap {
		sniffSummary += " (stream scan capped at 32 MiB)"
	}
	return head + formatPersistedOutputBanner(rawBytes, totalLines, midStartLine, midEndLine, sniffSummary, spilledPath) + tail + trailing, true
}
