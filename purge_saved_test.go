package main

import (
	"strings"
	"testing"
)

func purgeSavedFake(t *testing.T) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.handle("GET /api/purge_management/acct-uuid/saved_paths", func(call protectCall) (int, string) {
		if strings.Contains(call.Path, "&page=2") {
			return 200, `{"status":"success","paths":[{"id":3,"paths":["/old.css"]}],"pagination":{"current_page":2,"last_page":2,"per_page":100,"total":3}}`
		}
		return 200, `{"status":"success","paths":[{"id":9,"paths":["/sitemap.xml","/feed/"]},{"id":7,"paths":["/assets/"]}],"pagination":{"current_page":1,"last_page":2,"per_page":100,"total":3}}`
	})
	fake.on("POST /api/purge_management/acct-uuid/saved_paths_purge/9", 200, `{"status":"success","message":"Purge started."}`)
	fake.on("POST /api/purge_management/acct-uuid/delete_saved_paths/9", 200, `{"status":"success","message":"Deleted."}`)
	return fake
}

func TestPurgeSavedListReadsEveryPageOfTheNamedAccount(t *testing.T) {
	fake := purgeSavedFake(t)
	stdout, stderr, code, _ := protectRun(t, "purge", "saved", "list", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	flat := dnsFlat(stdout)
	if !strings.Contains(flat, "9 /sitemap.xml /feed/ 7 /assets/ 3 /old.css") {
		t.Errorf("stdout:\n%s", stdout)
	}
	if got := fake.seen(); got != "GET /api/purge_management/acct-uuid/saved_paths?per_page=100&page=1, GET /api/purge_management/acct-uuid/saved_paths?per_page=100&page=2" {
		t.Errorf("requests: %s", got)
	}
	stdout, _, _, _ = protectRun(t, "purge", "saved", "list", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); len(arrayMap(got["paths"])) != 3 {
		t.Errorf("json: %v", got)
	}
}

func TestPurgeSavedRunPostsToTheEntryOfTheNamedAccount(t *testing.T) {
	fake := purgeSavedFake(t)
	stdout, _, code, _ := protectRun(t, "purge", "saved", "run", "--id", "9", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "The purge of saved entry 9 was accepted") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if got := fake.seen(); got != "POST /api/purge_management/acct-uuid/saved_paths_purge/9" {
		t.Errorf("requests: %s", got)
	}
	// HTTP 200 with status error is a refusal: exit 1.
	fake.on("POST /api/purge_management/acct-uuid/saved_paths_purge/9", 200, `{"status":"error","message":"Path not found."}`)
	_, _, code, message := protectRun(t, "purge", "saved", "run", "--id", "9", "--account", protectAccount)
	if code != 1 || message != "The purge was not started: Path not found." {
		t.Fatalf("refused: exit %d, %q", code, message)
	}
}

func TestPurgeSavedRmNeedsYesAndPurgesNothing(t *testing.T) {
	fake := purgeSavedFake(t)
	if _, _, code, _ := protectRun(t, "purge", "saved", "rm", "--id", "9", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Fatalf("without --yes: exit %d, requests %s", code, fake.seen())
	}
	stdout, _, code, _ := protectRun(t, "purge", "saved", "rm", "--id", "9", "--yes", "--account", protectAccount)
	if code != 0 || fake.seen() != "POST /api/purge_management/acct-uuid/delete_saved_paths/9" || !strings.Contains(stdout, "Deleted saved entry 9. Nothing was purged.") {
		t.Fatalf("exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestPurgeSavedMalformedCallsAndThePlainPurgeStillWork(t *testing.T) {
	fake := purgeSavedFake(t)
	for _, args := range [][]string{
		{"purge", "saved"},
		{"purge", "saved", "show"},
		{"purge", "saved", "run"},
		{"purge", "saved", "run", "--id", "abc"},
		{"purge", "saved", "rm", "--yes"},
		{"purge", "saved", "list", "extra"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("requests were sent: %s", fake.seen())
	}
	// The purge command itself is untouched by the new first line.
	fake.on("POST /api/purge_management/acct-uuid/purge", 200, `{"status":"success","message":"ok"}`)
	if _, _, code, _ := protectRun(t, "purge", "--account", protectAccount, "--path", "/saved"); code != 0 || fake.count("POST", "/api/purge_management/acct-uuid/purge") != 1 {
		t.Errorf("plain purge: exit %d, requests %s", code, fake.seen())
	}
}

func TestPurgeSavedListMcpTool(t *testing.T) {
	purgeSavedFake(t)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "purge_saved_list", `{"account":"acct-uuid"}`),
	)
	names := protectToolNames(t, answers[0])
	if !containsString(names, "purge_saved_list") || containsString(names, "purge_saved_rm") {
		t.Errorf("tools: %v", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "/sitemap.xml") || !strings.Contains(text, "/old.css") {
		t.Errorf("purge_saved_list: isError %v, %s", isError, text)
	}
}
