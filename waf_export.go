package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// cdnctl waf logs export: the rows behind the WAF page's table, one line per
// request the WAF matched, newest first, where `cdnctl waf logs` prints the
// totals. GET accounts/{uuid}/waf/logs/export?range=&mode=&format=json answers
// up to 10,000 rows of the filter and says when the filter matched more.
//
// The rows are always asked for as JSON; the CSV is written here from the
// answer's columns, so both forms carry the same rows and the same names.
func init() {
	addFlags("waf", "out", "show", "limit")
}

const wafExportUsage = "cdnctl waf logs export [--range 1h|1d|7d|30d] [--show blocked|log-only|all] [--limit <n>] [--format csv|json] [--out <file>] [--account <uuid>]"

func cmdWafLogsExport(args parsedArgs) error {
	if word := wafUnexpected(args, 2, "account", "range", "show", "limit", "format", "out"); word != "" {
		return wafUnexpectedError(word, T("usage:")+" "+wafExportUsage)
	}
	format := strings.ToLower(option(args, "format", "csv"))
	if format != "csv" && format != "json" {
		return errExitMessage(2, T("--format must be csv or json")+"\n"+T("usage:")+" "+wafExportUsage)
	}
	rangeValue := option(args, "range", "1h")
	switch rangeValue {
	case "1h", "1d", "7d", "30d":
	default:
		return errExitMessage(2, T("--range must be 1h, 1d, 7d or 30d"))
	}
	show := strings.ReplaceAll(strings.ToLower(option(args, "show", "blocked")), "-", "_")
	switch show {
	case "blocked", "log_only", "all":
	default:
		return errExitMessage(2, T("--show must be blocked, log-only or all"))
	}
	limit, err := protectInt(args, "limit", 0)
	if err != nil {
		return err
	}
	if _, given := args.Options["limit"]; given && limit < 1 {
		return errExitMessage(2, T("--limit must be 1 or more"))
	}
	out := option(args, "out", "")
	if out == "true" {
		return errExitMessage(2, T("--out needs a file name")+"\n"+T("usage:")+" "+wafExportUsage)
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}

	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/waf/logs/export?range="+rangeValue+"&mode="+show+"&format=json", nil, protectHeaders())
	if err != nil {
		return err
	}
	if protectRouteMissing(resp) {
		return errExitMessage(1, T("This installation cannot export the WAF rows from the terminal yet. Export them in the panel: the WAF page."))
	}
	if refused, reason := protectReason(resp); refused {
		if format == "json" && out == "" {
			_ = printJSON(resp)
			return errExit(1)
		}
		return errExitMessage(1, fmt.Sprintf(T("The WAF rows could not be read: %s"), reason))
	}
	rows, isList := resp["rows"].([]any)
	if !isList {
		return errExitMessage(1, fmt.Sprintf(T("The WAF rows could not be read: %s"), T("unexpected response from the API")))
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
		resp["rows"] = rows
		resp["returned"] = len(rows)
	}

	var data []byte
	if format == "json" {
		delete(resp, "_http_status")
		jsonAnswered = true
		encoded, err := json.MarshalIndent(resp, "", "  ")
		if err != nil {
			return err
		}
		data = append(encoded, '\n')
	} else {
		data, err = wafExportCSV(toStringSlice(resp["columns"]), rows)
		if err != nil {
			return err
		}
	}
	if out == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			return err
		}
	} else {
		// Visitors' addresses are in the file: readable by its owner only.
		if err := os.WriteFile(out, data, 0o600); err != nil {
			return errExitMessage(1, fmt.Sprintf(T("The file could not be written: %s"), err.Error()))
		}
		fmt.Fprintf(os.Stderr, T("%d rows written to %s")+"\n", len(rows), out)
	}
	if capped, _ := resp["capped"].(bool); capped && (limit == 0 || limit > len(rows)) {
		fmt.Fprintf(os.Stderr, T("The filter matched %s requests; the export holds the newest %d. Use a shorter --range to get the rest.")+"\n", wafNumber(resp["total"]), len(rows))
	}
	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, T("No request matched in this range."))
	}
	return nil
}

// wafExportCSV writes the rows under a header of the column names. A cell
// that a spreadsheet would run as a formula (it starts with = + - or @) gets
// a leading apostrophe: the URL column is what a visitor sent.
func wafExportCSV(columns []string, rows []any) ([]byte, error) {
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	if err := writer.Write(columns); err != nil {
		return nil, err
	}
	for _, raw := range rows {
		row, _ := raw.(map[string]any)
		record := make([]string, 0, len(columns))
		for _, column := range columns {
			cell := wafNumber(row[column])
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				cell = "'" + cell
			}
			record = append(record, cell)
		}
		if err := writer.Write(record); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	return buffer.Bytes(), writer.Error()
}
