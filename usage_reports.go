package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cdnctl usage traffic, cache and edge: the reports behind the panel's Data
// consumption, Global cache and Traffic quality pages, read-only.
//
//	GET accounts/{uuid}/analytics/traffic?from=&to=  bytes delivered
//	GET accounts/{uuid}/analytics/cache?from=&to=    hits, misses, other
//	GET accounts/{uuid}/analytics/edge?period=       requests, protocols, errors, cache, origin
//
// traffic and cache take days. The API decides what a missing one means: neither
// is today, one of them is that single day. One day is answered by the hour, a
// range by the day, and a period without traffic has no row.
func init() {
	addFlags("usage", "from", "to", "period", "out")
}

const (
	usageLineTraffic = "cdnctl usage traffic [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--account <uuid>] [--format table|json|csv] [--out <file>]"
	usageLineCache   = "cdnctl usage cache [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--account <uuid>] [--format table|json|csv] [--out <file>]"
	usageLineEdge    = "cdnctl usage edge [--period 24h|7d|30d] [--account <uuid>] [--format table|json]"
)

// usageDays reads --from and --to and returns the query string they make.
func usageDays(args parsedArgs) (string, error) {
	query := url.Values{}
	for _, key := range []string{"from", "to"} {
		value, given := args.Options[key]
		if !given {
			continue
		}
		value = strings.TrimSpace(value)
		if _, err := time.Parse("2006-01-02", value); err != nil {
			return "", errExitMessage(2, fmt.Sprintf(T("--%s must be a day as YYYY-MM-DD"), key))
		}
		query.Set(key, value)
	}
	if from, to := query.Get("from"), query.Get("to"); from != "" && to != "" && to < from {
		return "", errExitMessage(2, T("--to must not be before --from"))
	}
	if len(query) == 0 {
		return "", nil
	}
	return "?" + query.Encode(), nil
}

// usageRange prints the traffic or the cache report of a day or a range of days.
func usageRange(args parsedArgs, report string) error {
	out, toFile := args.Options["out"]
	if toFile && (out == "" || out == "true") {
		return errExitMessage(2, T("--out needs a file name"))
	}
	fallback := "table"
	if toFile {
		fallback = "csv"
	}
	format := strings.ToLower(option(args, "format", fallback))
	if format != "table" && format != "json" && format != "csv" {
		return errExitMessage(2, T("--format must be table, json or csv"))
	}
	if toFile && format == "table" {
		return errExitMessage(2, T("--out writes csv or json: choose one with --format"))
	}
	query, err := usageDays(args)
	if err != nil {
		return err
	}
	resp, err := usageReport(args, report+query, format == "json" && !toFile)
	if err != nil {
		return err
	}
	rows := arrayMap(resp["rows"])
	// The API does not promise an order.
	sort.SliceStable(rows, func(i, j int) bool { return strval(rows[i]["period"]) < strval(rows[j]["period"]) })

	columns := []string{"period", "bytes"}
	if report == "cache" {
		columns = []string{"period", "hit", "miss", "other", "hit_ratio"}
	}
	switch {
	case toFile:
		data, err := usageFileContent(resp, columns, rows, format)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, data, 0o600); err != nil {
			return errExitMessage(1, fmt.Sprintf(T("The file could not be written: %s"), err.Error()))
		}
		fmt.Fprintf(os.Stderr, T("%d rows written to %s")+"\n", len(rows), out)
	case format == "json":
		return printJSON(resp)
	case format == "csv":
		data, err := usageFileContent(resp, columns, rows, format)
		if err != nil {
			return err
		}
		if _, err := os.Stdout.Write(data); err != nil {
			return err
		}
	case report == "cache":
		usageCacheTable(resp, rows)
	default:
		usageTrafficTable(resp, rows)
	}
	if len(rows) == 0 {
		if pending, _ := resp["pending"].(bool); pending {
			fmt.Fprintln(os.Stderr, T("Today's first figures are on their way. Try again in a few minutes."))
		} else {
			fmt.Fprintln(os.Stderr, T("No traffic in this range."))
		}
	}
	return nil
}

// usageReport asks for one analytics report and returns the API's answer when
// it is one. A refusal is the command's exit; printRefusal prints its JSON too.
func usageReport(args parsedArgs, path string, printRefusal bool) (map[string]any, error) {
	if err := needSession(); err != nil {
		return nil, err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return nil, err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/analytics/"+path, nil, protectHeaders())
	if err != nil {
		return nil, err
	}
	if protectRouteMissing(resp) {
		return nil, errExitMessage(1, T("This installation cannot give this report to the terminal yet. The panel shows it."))
	}
	if refused, reason := protectReason(resp); refused {
		if printRefusal {
			if err := printJSON(resp); err != nil {
				return nil, err
			}
			return nil, errExit(1)
		}
		return nil, errExitMessage(1, fmt.Sprintf(T("The report could not be read: %s"), reason))
	}
	if _, isList := resp["rows"].([]any); !isList && childMap(resp, "report") == nil {
		return nil, errExitMessage(1, fmt.Sprintf(T("The report could not be read: %s"), T("unexpected response from the API")))
	}
	return resp, nil
}

// usageFileContent is the report as a file: the API's answer, or its rows under
// a header of the API's own column names, as plain numbers.
func usageFileContent(resp map[string]any, columns []string, rows []map[string]any, format string) ([]byte, error) {
	if format == "json" {
		answer := make(map[string]any, len(resp))
		for key, value := range resp {
			if key != "_http_status" {
				answer[key] = value
			}
		}
		jsonAnswered = true
		data, err := json.MarshalIndent(answer, "", "  ")
		return append(data, '\n'), err
	}
	var buffer bytes.Buffer
	writer := csv.NewWriter(&buffer)
	records := [][]string{columns}
	for _, row := range rows {
		record := make([]string, 0, len(columns))
		for _, column := range columns {
			record = append(record, wafNumber(row[column]))
		}
		records = append(records, record)
	}
	err := writer.WriteAll(records)
	return buffer.Bytes(), err
}

// usageRangeLine is "2026-12-01 - 2026-12-25 (Europe/Istanbul)".
func usageRangeLine(resp map[string]any) string {
	from, to := terminalSafe(strval(resp["from"])), terminalSafe(strval(resp["to"]))
	line := from
	if to != "" && to != from {
		line += " - " + to
	}
	if zone := terminalSafe(strval(resp["timezone"])); zone != "" {
		line += " (" + zone + ")"
	}
	return line
}

// usagePeriodHeader names the first column: the rows are hours or days.
func usagePeriodHeader(resp map[string]any) string {
	if strval(resp["granularity"]) == "hour" {
		return T("HOUR")
	}
	return T("DAY")
}

func usagePeriodCell(row map[string]any) string {
	return terminalSafe(strings.Replace(strval(row["period"]), "T", " ", 1))
}

func usageBytes(value any) string {
	if number, ok := wafInt(value); ok {
		return humanBytes(number)
	}
	return "-"
}

func usageCount(value any) string {
	if number, ok := wafInt(value); ok {
		return strconv.FormatInt(number, 10)
	}
	return "-"
}

func usageTrafficTable(resp map[string]any, rows []map[string]any) {
	protectPairs(os.Stdout, [][2]string{
		{T("Period"), usageRangeLine(resp)},
		{T("Traffic"), usageBytes(resp["total_bytes"])},
	})
	if len(rows) == 0 {
		return
	}
	fmt.Println()
	table := [][]string{{usagePeriodHeader(resp), T("TRAFFIC")}}
	for _, row := range rows {
		table = append(table, []string{usagePeriodCell(row), usageBytes(row["bytes"])})
	}
	protectTable(table)
}

func usageCacheTable(resp map[string]any, rows []map[string]any) {
	percent := func(value any) string {
		if number, ok := protectFloat(value); ok {
			return strconv.FormatFloat(number, 'f', 2, 64) + "%"
		}
		return "-"
	}
	totals := childMap(resp, "totals")
	protectPairs(os.Stdout, [][2]string{
		{T("Period"), usageRangeLine(resp)},
		{T("Requests from cache"), percent(totals["hit_ratio"])},
		{"Hit", usageCount(totals["hit"])},
		{"Miss", usageCount(totals["miss"])},
		{"Other", usageCount(totals["other"])},
	})
	if len(rows) == 0 {
		return
	}
	fmt.Println()
	table := [][]string{{usagePeriodHeader(resp), "HIT", "MISS", "OTHER", T("FROM CACHE")}}
	for _, row := range rows {
		table = append(table, []string{usagePeriodCell(row), usageCount(row["hit"]), usageCount(row["miss"]), usageCount(row["other"]), percent(row["hit_ratio"])})
	}
	protectTable(table)
}

// usageShare writes a fraction (0..1) as a percent, small ones with one more
// digit; "-" when the API had nothing to divide by.
func usageShare(value any) string {
	number, ok := protectFloat(value)
	if !ok {
		return "-"
	}
	number *= 100
	digits := 1
	if number > 0 && number < 1 {
		digits = 2
	}
	return strconv.FormatFloat(number, 'f', digits, 64) + "%"
}

// usageEdge prints the Traffic quality report of the last 24 hours, 7 or 30 days.
func usageEdge(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	period := option(args, "period", "24h")
	switch period {
	case "24h", "7d", "30d":
	default:
		return errExitMessage(2, T("--period must be 24h, 7d or 30d"))
	}
	resp, err := usageReport(args, "edge?period="+period, format == "json")
	if err != nil {
		return err
	}
	if format == "json" {
		return printJSON(resp)
	}
	report := childMap(resp, "report")
	if found, _ := report["found"].(bool); !found {
		fmt.Fprintln(os.Stderr, T("Nothing was measured for this account in this period."))
		return nil
	}

	metrics := childMap(report, "metrics")
	protocol, status := childMap(metrics, "protocol"), childMap(metrics, "status")
	cache, origin := childMap(metrics, "cache"), childMap(metrics, "origin")
	response := "-"
	if ms, ok := protectFloat(origin["ttfb_ms"]); ok {
		response = strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
	}
	protectPairs(os.Stdout, [][2]string{
		{T("Measured"), protectLocalTime(strval(report["measured_from"])) + " - " + protectLocalTime(strval(report["measured_to"]))},
		{T("Requests"), usageCount(metrics["requests"])},
		{T("Traffic"), usageBytes(metrics["bytes_out"])},
		{T("Data served from cache"), usageShare(cache["byte_hit"])},
		{T("Requests from cache"), usageShare(cache["request_hit"])},
		{"HTTP/1.x", usageShare(protocol["h1"])},
		{"HTTP/2", usageShare(protocol["h2"])},
		{"HTTP/3", usageShare(protocol["h3"])},
		{"IPv6", usageShare(protocol["v6"])},
		{T("4xx answers"), fmt.Sprintf(T("%s (edge %s, origin or cache %s)"), usageShare(status["s4"]), usageCount(status["edge_4xx"]), usageCount(status["upstream_4xx"]))},
		{T("5xx answers"), fmt.Sprintf(T("%s (edge %s, origin or cache %s)"), usageShare(status["s5"]), usageCount(status["edge_5xx"]), usageCount(status["upstream_5xx"]))},
		{T("Origin requests"), usageCount(origin["requests"])},
		{T("Origin response time"), response},
		{T("Origin connection errors"), fmt.Sprintf("%s (%s)", usageShare(origin["fail"]), usageCount(origin["fail_count"]))},
	})

	codes := childMap(status, "codes")
	names := make([]string, 0, len(codes))
	for code := range codes {
		names = append(names, code)
	}
	sort.Strings(names)
	table := [][]string{{T("STATUS"), T("COUNT"), T("SHARE")}}
	for _, code := range names {
		row := childMap(codes, code)
		if count, ok := wafInt(row["count"]); ok && count > 0 {
			table = append(table, []string{terminalSafe(code), strconv.FormatInt(count, 10), usageShare(row["share"])})
		}
	}
	if len(table) > 1 {
		fmt.Println()
		protectTable(table)
	}

	table = [][]string{{T("WHEN"), T("REQUESTS"), T("TRAFFIC"), "4XX", "5XX", "HTTP/3"}}
	for _, bucket := range arrayMap(report["series"]) {
		start, ok := wafInt(bucket["t"])
		if !ok {
			continue
		}
		table = append(table, []string{
			time.Unix(start, 0).Local().Format("2006-01-02 15:04"),
			usageCount(bucket["rq"]), usageBytes(bucket["by"]), usageCount(bucket["s4"]), usageCount(bucket["s5"]), usageCount(bucket["h3"]),
		})
	}
	if len(table) > 1 {
		fmt.Println()
		protectTable(table)
	}
	if restarts, ok := wafInt(report["restarts"]); ok && restarts > 0 {
		fmt.Fprintln(os.Stderr, T("An edge restarted in this period: up to 5 minutes of traffic around it may be missing."))
	}
	return nil
}
