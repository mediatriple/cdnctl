package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	usageTrafficRoute = "GET /api/accounts/acct-uuid/analytics/traffic"
	usageCacheRoute   = "GET /api/accounts/acct-uuid/analytics/cache"
	usageEdgeRoute    = "GET /api/accounts/acct-uuid/analytics/edge"

	// The rows stand out of order on purpose.
	usageTrafficBody = `{"status":"success","account_uuid":"acct-uuid","timezone":"Europe/Istanbul","granularity":"day","from":"2026-12-01","to":"2026-12-03",
"rows":[{"period":"2026-12-02","bytes":2097153},{"period":"2026-12-01","bytes":4194304}],"total_bytes":6291457}`
	usageCacheBody = `{"status":"success","account_uuid":"acct-uuid","timezone":"Europe/Istanbul","granularity":"hour","from":"2026-12-01","to":"2026-12-01",
"rows":[{"period":"2026-12-01T10:00","hit":80,"miss":20,"other":0,"hit_ratio":80},{"period":"2026-12-01T11:00","hit":60,"miss":30,"other":10,"hit_ratio":60.5}],
"totals":{"hit":140,"miss":50,"other":10,"hit_ratio":70},"pending":false}`
	usageEdgeBody = `{"status":"success","account_uuid":"acct-uuid","period":"7d","periods":["24h","7d","30d"],"report":{"period":"7d",
"from":"2026-12-18T10:00:00+03:00","to":"2026-12-25T10:00:00+03:00","found":true,"measured_from":"2026-12-18T10:05:00+03:00","measured_to":"2026-12-25T09:55:00+03:00",
"restarts":1,"bucket_seconds":21600,"metrics":{"requests":1000,"bytes_out":1048576,"protocol":{"h1":0.1,"h2":0.6,"h3":0.3,"v6":0.005},
"status":{"s4":0.04,"s5":null,"codes":{"404":{"count":30,"share":0.03},"403":{"count":10,"share":0.01},"500":{"count":0,"share":0}},"edge_4xx":10,"edge_5xx":0,"upstream_4xx":30,"upstream_5xx":0},
"cache":{"byte_hit":0.875,"request_hit":0.5},"origin":{"requests":400,"fail":0.0025,"fail_count":1,"ttfb_ms":123.4}},
"series":[{"t":1797620400,"rq":600,"by":524288,"s4":25,"s5":0,"kb_hit":1,"kb_miss":1,"h3":200},{"t":1797642000,"rq":400,"by":524288,"s4":15,"s5":0,"kb_hit":1,"kb_miss":1,"h3":100}]}}`
)

func TestUsageTraffic(t *testing.T) {
	fake := newProtectFake(t)
	fake.on(usageTrafficRoute, 200, usageTrafficBody)
	stdout, stderr, code, message := protectRun(t, "usage", "traffic", "--from", "2026-12-01", "--to", "2026-12-03", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d, %s", code, message)
	}
	for _, want := range []string{"2026-12-01 - 2026-12-03 (Europe/Istanbul)", "6.0 MiB", "2026-12-01  4.0 MiB\n2026-12-02  2.0 MiB\n"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "DAY") {
		t.Errorf("header: %s", stderr)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/analytics/traffic?from=2026-12-01&to=2026-12-03" {
		t.Errorf("requests: %s", got)
	}

	stdout, _, code, _ = protectRun(t, "usage", "traffic", "--format", "csv", "--account", protectAccount)
	if code != 0 || stdout != "period,bytes\n2026-12-01,4194304\n2026-12-02,2097153\n" {
		t.Errorf("csv: exit %d\n%s", code, stdout)
	}
	if last := fake.calls[len(fake.calls)-1].Path; last != "/api/accounts/acct-uuid/analytics/traffic" {
		t.Errorf("without dates the request is %s", last)
	}
	stdout, _, code, _ = protectRun(t, "usage", "traffic", "--format", "json", "--account", protectAccount)
	if got := oneJSONObject(t, stdout); code != 0 || wafNumber(got["total_bytes"]) != "6291457" {
		t.Errorf("json: exit %d, %v", code, got)
	}
}

func TestUsageCache(t *testing.T) {
	fake := newProtectFake(t)
	fake.on(usageCacheRoute, 200, usageCacheBody)
	stdout, stderr, code, message := protectRun(t, "usage", "cache", "--to", "2026-12-01", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d, %s", code, message)
	}
	for _, want := range []string{"2026-12-01 (Europe/Istanbul)", "70.00%", "2026-12-01 10:00  80   20    0      80.00%", "60.50%"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "HOUR") || !strings.Contains(fake.seen(), "/analytics/cache?to=2026-12-01") {
		t.Errorf("header %q, requests %s", stderr, fake.seen())
	}

	// --out alone writes csv.
	out := filepath.Join(t.TempDir(), "cache.csv")
	stdout, stderr, code, message = protectRun(t, "usage", "cache", "--out", out, "--account", protectAccount)
	data, err := os.ReadFile(out)
	if code != 0 || err != nil || stdout != "" || !strings.Contains(stderr, "2 rows written to "+out) {
		t.Fatalf("exit %d, %q, %v, stdout %q, stderr %q", code, message, err, stdout, stderr)
	}
	if string(data) != "period,hit,miss,other,hit_ratio\n2026-12-01T10:00,80,20,0,80\n2026-12-01T11:00,60,30,10,60.5\n" {
		t.Errorf("file:\n%s", data)
	}
	if _, _, code, _ = protectRun(t, "usage", "cache", "--out", out, "--format", "json", "--account", protectAccount); code != 0 {
		t.Fatalf("json file: exit %d", code)
	}
	data, _ = os.ReadFile(out)
	if got := oneJSONObject(t, string(data)); got["granularity"] != "hour" || got["_http_status"] != nil {
		t.Errorf("json file: %v", got)
	}
}

// An empty report is said in words, and today's first hour is not "no traffic".
func TestUsageRangeWithoutRows(t *testing.T) {
	fake := newProtectFake(t)
	empty := `{"status":"success","timezone":"Europe/Istanbul","granularity":"hour","from":"2026-12-25","to":"2026-12-25","rows":[],"total_bytes":0,"totals":{"hit":0,"miss":0,"other":0,"hit_ratio":0},"pending":PENDING}`
	fake.on(usageTrafficRoute, 200, strings.Replace(empty, "PENDING", "false", 1))
	fake.on(usageCacheRoute, 200, strings.Replace(empty, "PENDING", "true", 1))
	if stdout, stderr, code, _ := protectRun(t, "usage", "traffic", "--account", protectAccount); code != 0 || !strings.Contains(stderr, "No traffic in this range.") || !strings.Contains(stdout, "0 B") {
		t.Errorf("traffic: exit %d, %q, %q", code, stdout, stderr)
	}
	if _, stderr, code, _ := protectRun(t, "usage", "cache", "--account", protectAccount); code != 0 || !strings.Contains(stderr, "on their way") || strings.Contains(stderr, "No traffic") {
		t.Errorf("cache: exit %d, %q", code, stderr)
	}
}

func TestUsageEdge(t *testing.T) {
	fake := newProtectFake(t)
	fake.on(usageEdgeRoute, 200, usageEdgeBody)
	stdout, stderr, code, message := protectRun(t, "usage", "edge", "--period", "7d", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d, %s", code, message)
	}
	for _, want := range []string{"1000", "1.0 MiB", "87.5%", "30.0%", "0.50%", "4.0% (edge 10, origin or cache 30)", "- (edge 0, origin or cache 0)", "123 ms", "0.25% (1)", "403  10  1.0%\n404  30  3.0%\n", "600  512.0 KiB  25  0  200"} {
		if !strings.Contains(strings.Join(strings.Fields(stdout), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "\n500 ") {
		t.Errorf("a code nobody got is listed:\n%s", stdout)
	}
	if !strings.Contains(stderr, "An edge restarted") {
		t.Errorf("stderr %q", stderr)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/analytics/edge?period=7d" {
		t.Errorf("requests: %s", got)
	}

	fake.on(usageEdgeRoute, 200, `{"status":"success","period":"24h","report":{"found":false,"metrics":{"requests":0},"series":[]}}`)
	stdout, stderr, code, _ = protectRun(t, "usage", "edge", "--account", protectAccount)
	if code != 0 || stdout != "" || !strings.Contains(stderr, "Nothing was measured") || !strings.HasSuffix(fake.seen(), "?period=24h") {
		t.Errorf("not found: exit %d, %q, %q, %s", code, stdout, stderr, fake.seen())
	}
}

func TestUsageReportsRefusals(t *testing.T) {
	fake := newProtectFake(t)
	for _, args := range [][]string{
		{"usage", "traffic", "--from", "01.12.2026"},
		{"usage", "traffic", "--from", "2026-02-30"},
		{"usage", "traffic", "--from"},
		{"usage", "cache", "--from", "2026-12-03", "--to", "2026-12-01"},
		{"usage", "traffic", "--format", "xml"},
		{"usage", "traffic", "--format", "table", "--out", "x.csv"},
		{"usage", "traffic", "--out"},
		{"usage", "edge", "--period", "1h"},
		{"usage", "edge", "--format", "csv"},
		// A flag of another report is refused, not passed over.
		{"usage", "traffic", "--period", "7d"},
		{"usage", "edge", "--from", "2026-12-01"},
		{"usage", "quota", "--from", "2026-12-01"},
		{"usage", "platform", "--out", "x.csv"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account="+protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}

	for _, c := range []struct {
		status     int
		body, want string
	}{
		{404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`, "The report could not be read: Account not found."},
		{422, `{"status":"error","error_code":"analytics_bad_range","message":"The range is at most 366 days."}`, "The report could not be read: The range is at most 366 days."},
		{503, `{"status":"error","error_code":"analytics_unavailable","message":"Try again."}`, "The report could not be read: Try again."},
		{404, `<html>not found</html>`, "This installation cannot give this report to the terminal yet. The panel shows it."},
		{200, `{"status":"success"}`, "The report could not be read: unexpected response from the API"},
	} {
		for command, route := range map[string]string{"traffic": usageTrafficRoute, "cache": usageCacheRoute, "edge": usageEdgeRoute} {
			fake.on(route, c.status, c.body)
			if _, _, code, message := protectRun(t, "usage", command, "--account", protectAccount); code != 1 || message != c.want {
				t.Errorf("%s with %s: exit %d, %q", command, c.body, code, message)
			}
		}
	}
	fake.on(usageTrafficRoute, 404, `{"status":"error","message":"Account not found."}`)
	stdout, _, code, _ := protectRun(t, "usage", "traffic", "--format", "json", "--account", protectAccount)
	if got := oneJSONObject(t, stdout); code != 1 || got["message"] != "Account not found." {
		t.Errorf("json refusal: exit %d, %v", code, got)
	}
}

func TestUsageReportsMcpTools(t *testing.T) {
	fake := newProtectFake(t)
	fake.on(usageTrafficRoute, 200, usageTrafficBody)
	fake.on(usageCacheRoute, 200, usageCacheBody)
	fake.on(usageEdgeRoute, 200, usageEdgeBody)
	answers := mcpSession(t,
		mcpCallLine(1, "usage_traffic", `{"account":"acct-uuid","from":"2026-12-01","to":"2026-12-03"}`),
		mcpCallLine(2, "usage_cache", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "usage_edge", `{"account":"acct-uuid","period":"30d"}`),
		mcpCallLine(4, "usage_edge", `{"account":"acct-uuid","period":"1h"}`),
	)
	for i, want := range []string{`"total_bytes": 6291457`, `"hit_ratio": 60.5`, `"byte_hit": 0.875`} {
		if text, isError := mcpText(t, answers[i]); isError || !strings.Contains(text, want) {
			t.Errorf("call %d: isError %v, %s", i+1, isError, text)
		}
	}
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, "period must be one of 24h, 7d, 30d") {
		t.Errorf("a bad period: isError %v, %s", isError, text)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/analytics/traffic?from=2026-12-01&to=2026-12-03, GET /api/accounts/acct-uuid/analytics/cache, GET /api/accounts/acct-uuid/analytics/edge?period=30d" {
		t.Errorf("requests: %s", got)
	}
}
