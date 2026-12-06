package agent

import (
	"regexp"
	"strings"
)

var reSummaryURL = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `()\[\]{}，。；！？、]+`)

// extractSummaryURLs extracts explicit http/https URLs from an intent summary
// for lightweight strict-scope pre-checking before scheduling a worker run.
func extractSummaryURLs(summary string) []string {
	matches := reSummaryURL.FindAllString(summary, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		cleaned := strings.TrimRight(m, ".,;:!?")
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}
