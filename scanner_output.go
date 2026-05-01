// tachyon/scanner_output.go
package main

import (
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Zer0Daemon/tachyon/internal/config"
	"github.com/Zer0Daemon/tachyon/internal/report"
	"github.com/Zer0Daemon/tachyon/types"
)

// saveResultsForConfig dispatches to the correct output mode.
// Dual-output (--output-format / --output-file): text UI to stdout AND
// the requested formatted report silently written to disk.
// Legacy mode (--output / -output): a single destination, to file if
// OutputPath resolves to a real path, otherwise stdout.
func saveResultsForConfig(results types.Results, cfg config.RuntimeConfig) error {
	if strings.TrimSpace(cfg.OutputFormat) != "" || strings.TrimSpace(cfg.OutputFile) != "" {
		return saveDualOutput(results, cfg.OutputFormat, cfg.OutputFile)
	}
	return SaveResults(results, cfg.Output, cfg.OutputPath)
}

// saveDualOutput renders the text UI to stdout and writes the
// formatted report to outputFile. Errors from the file write are
// returned; the stdout render is best-effort.
func saveDualOutput(results types.Results, format, outputFile string) error {
	results = report.BakeResults(results)
	printTextReport(os.Stdout, results)

	if err := os.MkdirAll(dirOf(outputFile), 0o755); err != nil && dirOf(outputFile) != "." {
		return err
	}
	file, err := os.Create(outputFile)
	if err != nil {
		return err
	}
	defer file.Close()
	return writeFormatted(file, results, format)
}

// writeFormatted renders `results` in the chosen format to w.
// Assumes results have already been baked.
func writeFormatted(w io.Writer, results types.Results, format string) error {
	switch format {
	case "json":
		data, err := results.ToJSON()
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err
	case "sarif":
		data, err := report.ToSARIF(results)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err
	case "html":
		data, err := report.ToHTML(results)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err
	case "pentest-html", "report-html":
		data, err := report.ToPentestHTML(results)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err
	case "pentest-md", "pentest-markdown", "report-md":
		data, err := report.ToPentestMarkdown(results)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(data))
		return err
	case "xml":
		data, err := xml.MarshalIndent(results, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s%s\n", xml.Header, string(data))
		return err
	case "csv":
		writer := csv.NewWriter(w)
		writer.Write([]string{"ID", "Severity", "Description"})
		for _, f := range results.Findings {
			writer.Write([]string{f.VulnerabilityID, f.Severity, f.Description})
		}
		writer.Flush()
		return writer.Error()
	default:
		printTextReport(w, results)
		return nil
	}
}

func SaveResults(results types.Results, format string, outputPath string) error {
	results = report.BakeResults(results)
	w := io.Writer(os.Stdout)
	if strings.TrimSpace(outputPath) != "" && outputPath != "." && !isLikelyFormatToken(outputPath) {
		if err := os.MkdirAll(dirOf(outputPath), 0o755); err != nil && dirOf(outputPath) != "." {
			return err
		}
		file, err := os.Create(outputPath)
		if err != nil {
			return err
		}
		defer file.Close()
		w = file
	}
	return writeFormatted(w, results, format)
}

func isLikelyFormatToken(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "text", "txt", "json", "xml", "csv", "sarif", "html", "htm", "sql", "sqld":
		return true
	default:
		return false
	}
}
