// Package out provides human-readable table output and machine-readable JSON
// output for grpc-hunter commands, plus the shared Finding type.
package out

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Finding is a structured security finding emitted by grpc-hunter.
type Finding struct {
	Severity string   `json:"severity"` // HIGH, MEDIUM, LOW, INFO
	Type     string   `json:"type"`     // MISSING_AUTH, IDOR_SUSPECT, ENUMERATION, ...
	Method   string   `json:"method"`   // full gRPC method name, e.g. /bank.v1.BankService/GetBalance
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

// Cap returns at most n evidence lines, followed by a summary line when the
// list was truncated. It never mutates the input slice.
func Cap(evidence []string, n int) []string {
	if n <= 0 || len(evidence) <= n {
		return evidence
	}
	out := make([]string, 0, n+1)
	out = append(out, evidence[:n]...)
	return append(out, fmt.Sprintf("... and %d more", len(evidence)-n))
}

// FindingsJSON prints findings as a JSON array.
func FindingsJSON(w io.Writer, findings []Finding) error {
	if findings == nil {
		findings = []Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(findings)
}

// PrintFindings prints findings as a human-readable block.
func PrintFindings(w io.Writer, findings []Finding) {
	if len(findings) == 0 {
		Info(w, "no findings")
		return
	}
	for _, f := range findings {
		fmt.Fprintf(w, "\n[!] %-7s %s on %s\n", f.Severity, f.Type, f.Method)
		fmt.Fprintf(w, "    detail: %s\n", f.Detail)
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "      %s\n", e)
		}
	}
}

// Table prints an aligned table with the given headers and rows.
func Table(w io.Writer, headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) && len(cell) > widths[i] {
				widths[i] = len(cell)
			}
		}
	}
	var b strings.Builder
	for i, h := range headers {
		b.WriteString(fmt.Sprintf("%-*s", widths[i]+2, h))
	}
	fmt.Fprintln(w, strings.TrimRight(b.String(), " "))

	sep := make([]string, len(widths))
	for i, wd := range widths {
		sep[i] = strings.Repeat("-", wd)
	}
	var s strings.Builder
	for _, dash := range sep {
		s.WriteString(fmt.Sprintf("%-*s", len(dash)+2, dash))
	}
	fmt.Fprintln(w, strings.TrimRight(s.String(), " "))

	for _, row := range rows {
		var rb strings.Builder
		for i, cell := range row {
			if i < len(widths) {
				rb.WriteString(fmt.Sprintf("%-*s", widths[i]+2, cell))
			}
		}
		fmt.Fprintln(w, strings.TrimRight(rb.String(), " "))
	}
}

// Info prints an informational line prefixed with [*].
func Info(w io.Writer, format string, args ...interface{}) {
	fmt.Fprintf(w, "[*] "+format+"\n", args...)
}

// Warn prints a warning line prefixed with [!].
func Warn(w io.Writer, format string, args ...interface{}) {
	fmt.Fprintf(w, "[!] "+format+"\n", args...)
}

// Error prints an error line prefixed with [-] and returns an error value.
func Error(w io.Writer, format string, args ...interface{}) error {
	err := fmt.Errorf(format, args...)
	fmt.Fprintf(w, "[-] %v\n", err)
	return err
}
