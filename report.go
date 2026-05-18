package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

func writeTable(w io.Writer, results []Result, minScore int) error {
	if _, err := fmt.Fprintf(w, "%-48s %5s %5s  %s\n", "URL", "SCORE", "MIN", "ISSUES"); err != nil {
		return err
	}
	for _, res := range results {
		if res.Err != "" {
			if _, err := fmt.Fprintf(w, "%-48s %5s %5d  %s\n", truncate(res.URL, 48), "-", minScore, res.Err); err != nil {
				return err
			}
			continue
		}
		score := fmt.Sprintf("%d/%d", res.Score, res.MaxScore)
		if _, err := fmt.Fprintf(w, "%-48s %5s %5d  %s\n", truncate(res.URL, 48), score, minScore, issueSummary(res.Checks)); err != nil {
			return err
		}
	}
	return nil
}

func issueSummary(checks []HeaderCheck) string {
	var missing []string
	for _, c := range checks {
		if !c.Present {
			missing = append(missing, c.Name)
		}
	}
	if len(missing) == 0 {
		return "ok"
	}
	return strings.Join(missing, ", ")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

func writeJSON(w io.Writer, results []Result, minScore int) error {
	payload := struct {
		MinScore int      `json:"min_score"`
		Results  []Result `json:"results"`
	}{MinScore: minScore, Results: results}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}
