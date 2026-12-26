package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wafExportBody = `{"status":"success","account_uuid":"acct-uuid","range":"1d","mode":"blocked","total":3,"returned":3,"capped":false,"max_rows":10000,
 "columns":["ref_id","timestamp","client_ip","country","method","url","attack_type","rule_id","response_code"],
 "rows":[
  {"ref_id":"aaa111","timestamp":"2026-12-25T09:00:00Z","client_ip":"198.51.100.4","country":"Türkiye","method":"POST","url":"/login?a=1,2","attack_type":"SQL Injection","rule_id":"942100","response_code":403},
  {"ref_id":"bbb222","timestamp":"2026-12-25T08:00:00Z","client_ip":"198.51.100.5","country":"Germany","method":"GET","url":"=HYPERLINK(\"x\")","attack_type":"XSS","rule_id":941100,"response_code":403},
  {"ref_id":"ccc333","timestamp":"2026-12-25T07:00:00Z","client_ip":"198.51.100.6","country":"","method":"GET","url":"/a","attack_type":"Scanner","rule_id":"913100","response_code":"403"}
 ]}`

func TestWafLogsExportWritesTheRowsAsCsv(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/logs/export", 200, wafExportBody)
	stdout, _, code, _ := protectRun(t, "waf", "logs", "export", "--range", "1d", "--show", "log-only", "--account", protectAccount)
	if got := fake.seen(); code != 0 || got != "GET /api/accounts/acct-uuid/waf/logs/export?range=1d&mode=log_only&format=json" {
		t.Fatalf("exit %d, requests: %s", code, got)
	}
	want := "ref_id,timestamp,client_ip,country,method,url,attack_type,rule_id,response_code\n" +
		"aaa111,2026-12-25T09:00:00Z,198.51.100.4,Türkiye,POST,\"/login?a=1,2\",SQL Injection,942100,403\n" +
		// what a spreadsheet would run as a formula is written as text
		"bbb222,2026-12-25T08:00:00Z,198.51.100.5,Germany,GET,\"'=HYPERLINK(\"\"x\"\")\",XSS,941100,403\n" +
		"ccc333,2026-12-25T07:00:00Z,198.51.100.6,,GET,/a,Scanner,913100,403\n"
	if stdout != want {
		t.Errorf("csv:\n%s\nwant:\n%s", stdout, want)
	}

	// --out: the file, readable by its owner only, and nothing on the standard output.
	file := filepath.Join(t.TempDir(), "waf.csv")
	stdout, stderr, code, _ := protectRun(t, "waf", "logs", "export", "--out", file, "--limit", "2", "--account", protectAccount)
	written, err := os.ReadFile(file)
	if err != nil || code != 0 || stdout != "" || strings.Count(string(written), "\n") != 3 || !strings.Contains(stderr, "2 rows written to "+file) {
		t.Fatalf("--out: exit %d, err %v, stdout %q, stderr %q\n%s", code, err, stdout, stderr, written)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v, want 0600", info.Mode().Perm())
	}

	stdout, _, _, _ = protectRun(t, "waf", "logs", "export", "--format", "json", "--limit", "1", "--account", protectAccount)
	if got := oneJSONObject(t, stdout); len(arrayMap(got["rows"])) != 1 || got["returned"] != float64(1) || got["total"] != float64(3) || got["_http_status"] != nil {
		t.Errorf("json: %v", got)
	}
}

func TestWafLogsExportSaysWhenTheFilterMatchedMore(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/logs/export", 200, strings.Replace(strings.Replace(wafExportBody, `"capped":false`, `"capped":true`, 1), `"total":3`, `"total":25000`, 1))
	_, stderr, code, _ := protectRun(t, "waf", "logs", "export", "--account", protectAccount)
	if code != 0 || !strings.Contains(stderr, "The filter matched 25000 requests; the export holds the newest 3. Use a shorter --range") {
		t.Fatalf("capped: exit %d, %q", code, stderr)
	}
	// The caller asked for fewer than came: the cap is not what cut them.
	_, stderr, _, _ = protectRun(t, "waf", "logs", "export", "--limit", "2", "--account", protectAccount)
	if strings.Contains(stderr, "shorter --range") {
		t.Errorf("--limit 2: %q", stderr)
	}

	fake.on("GET /api/accounts/acct-uuid/waf/logs/export", 200, `{"status":"success","total":0,"returned":0,"capped":false,"columns":["ref_id","url"],"rows":[]}`)
	stdout, stderr, code, _ := protectRun(t, "waf", "logs", "export", "--account", protectAccount)
	if code != 0 || stdout != "ref_id,url\n" || !strings.Contains(stderr, "No request matched in this range.") {
		t.Errorf("empty: exit %d, %q, %q", code, stdout, stderr)
	}
}

func TestWafLogsExportRefusals(t *testing.T) {
	fake := newProtectFake(t)
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{503, `{"status":"error","error_code":"search_failed","message":"The WAF logs could not be read right now. Please try again in a moment."}`, "The WAF rows could not be read: The WAF logs could not be read right now."},
		{404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`, "The WAF rows could not be read: Account not found."},
		{404, `{"message":"The route api/accounts/acct-uuid/waf/logs/export could not be found."}`, "cannot export the WAF rows from the terminal yet"},
	} {
		fake.on("GET /api/accounts/acct-uuid/waf/logs/export", c.status, c.body)
		file := filepath.Join(t.TempDir(), "waf.csv")
		stdout, _, code, message := protectRun(t, "waf", "logs", "export", "--out", file, "--account", protectAccount)
		if _, err := os.Stat(file); code != 1 || !strings.Contains(message, c.want) || stdout != "" || err == nil {
			t.Errorf("HTTP %d: exit %d, %q, stdout %q, file exists %v", c.status, code, message, stdout, err == nil)
		}
	}
	fake.calls = nil
	for _, args := range [][]string{
		{"waf", "logs", "export", "--range", "2d"}, {"waf", "logs", "export", "--show", "everything"}, {"waf", "logs", "export", "--format", "xlsx"},
		{"waf", "logs", "export", "--limit", "0"}, {"waf", "logs", "export", "extra"}, {"waf", "logs", "export", "--out"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account="+protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestWafLogRowsMcpToolKeepsTheAnswerSmall(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/logs/export", 200, wafExportBody)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "waf_log_rows", `{"account":"acct-uuid","range":"7d","show":"all","limit":2}`),
		mcpCallLine(3, "waf_log_rows", `{"account":"acct-uuid","limit":5000}`),
	)
	if !containsString(protectToolNames(t, answers[0]), "waf_log_rows") {
		t.Errorf("tools/list lacks waf_log_rows")
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "aaa111") || !strings.Contains(text, "bbb222") || strings.Contains(text, "ccc333") {
		t.Errorf("waf_log_rows: isError %v, %s", isError, text)
	}
	if _, isError := mcpText(t, answers[2]); !isError {
		t.Errorf("limit 5000 must be refused")
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/waf/logs/export?range=7d&mode=all&format=json" {
		t.Errorf("requests: %s", got)
	}
}
