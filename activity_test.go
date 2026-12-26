package main

import (
	"strings"
	"testing"
)

const activityBody = `{"status":"success","account":{"uuid":"acct-uuid","domain":"shop.example"},"action_types":["purge","setting_update","dns_record_create"],
 "data":[
  {"id":9,"action_type":"purge","action_label":"Cache purged","description":"Cache purged: exact","detail":"exact","metadata":{},"ip_address":"198.51.100.4","created_at":"2026-12-25T09:00:00+00:00","actor":{"id":1,"name":"Ada Lovelace","email":"ada@example.com"}},
  {"id":8,"action_type":"setting_update","action_label":"Setting updated","description":"Setting updated: asn_blacklist","detail":"asn_blacklist","metadata":{},"ip_address":"198.51.100.4","created_at":"2026-12-24T09:00:00+00:00","actor":{"id":2,"name":"","email":"sam@example.com"}}
 ],"meta":{"current_page":1,"last_page":4,"per_page":10,"total":40,"has_more":true}}`

func TestActivityListShowsWhoDidWhat(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/activities", 200, activityBody)
	stdout, stderr, code, _ := protectRun(t, "activity", "list", "--account", protectAccount)
	flat := dnsFlat(stdout)
	if code != 0 || !strings.Contains(flat, "Ada Lovelace Cache purged exact") || !strings.Contains(flat, "sam@example.com Setting updated asn_blacklist") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "40 entries in all. The next ones: --page 2") {
		t.Errorf("stderr: %q", stderr)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/activities?per_page=25&page=1" {
		t.Errorf("requests: %s", got)
	}

	// The API serves at least 10 a page: a smaller limit is cut here.
	fake.calls = nil
	stdout, _, _, _ = protectRun(t, "activity", "list", "--account", protectAccount, "--limit", "1", "--page", "2", "--action", "purge", "--format", "json")
	answer := oneJSONObject(t, stdout)
	if got := arrayMap(answer["data"]); len(got) != 1 || got[0]["id"] != float64(8) {
		t.Errorf("--limit 1 --page 2 is the second entry: %v", got)
	}
	if meta := childMap(answer, "meta"); meta["current_page"] != float64(2) || meta["per_page"] != float64(1) || meta["last_page"] != float64(40) || meta["has_more"] != true {
		t.Errorf("the page numbers must be those of --limit: %v", meta)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/activities?per_page=10&page=1&action_type=purge" {
		t.Errorf("requests: %s", got)
	}
	// 4 a page: entries 9 to 12 are page 3 of 4, the end of the API's first 12.
	fake.calls = nil
	_, stderr, _, _ = protectRun(t, "activity", "list", "--account", protectAccount, "--limit", "4", "--page", "4")
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/activities?per_page=12&page=2" {
		t.Errorf("--limit 4 --page 4: %s", got)
	}
	// Rows cut by --limit are said, also when the API has no page after this one.
	fake.on("GET /api/accounts/acct-uuid/activities", 200, strings.Replace(activityBody, `"last_page":4,"per_page":10,"total":40,"has_more":true`, `"last_page":1,"per_page":10,"total":2,"has_more":false`, 1))
	_, stderr, _, _ = protectRun(t, "activity", "list", "--account", protectAccount, "--limit", "1")
	if !strings.Contains(stderr, "2 entries in all. The next ones: --page 2") {
		t.Errorf("a cut answer must say so: %q", stderr)
	}
}

func TestActivityListRefusals(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/activities", 200, activityBody)
	// The API drops an action type it does not know and answers with the whole
	// log: that is not shown as if it matched.
	stdout, _, code, message := protectRun(t, "activity", "list", "--account", protectAccount, "--action", "purged")
	if code != 2 || stdout != "" || !strings.Contains(message, "purged is not an action type") || !strings.Contains(message, "purge, setting_update, dns_record_create") {
		t.Fatalf("unknown action: exit %d, %q\n%s", code, message, stdout)
	}
	fake.on("GET /api/accounts/acct-uuid/activities", 404, `{"status":"error","message":"Account not found."}`)
	_, _, code, message = protectRun(t, "activity", "list", "--account", protectAccount)
	if code != 1 || message != "The activity log could not be read: Account not found." {
		t.Fatalf("404: exit %d, %q", code, message)
	}
	fake.calls = nil
	for _, args := range [][]string{{"activity"}, {"activity", "show"}, {"activity", "list", "--limit", "500"}, {"activity", "list", "--page", "0"}, {"activity", "list", "--limit", "many"}} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestActivityListMcpTool(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/activities", 200, activityBody)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "activity_list", `{"account":"acct-uuid","action":"purge","limit":50,"page":2}`),
	)
	if !containsString(protectToolNames(t, answers[0]), "activity_list") {
		t.Errorf("tools/list lacks activity_list")
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "Cache purged") {
		t.Errorf("activity_list: isError %v, %s", isError, text)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/activities?per_page=50&page=2&action_type=purge" {
		t.Errorf("requests: %s", got)
	}
}
