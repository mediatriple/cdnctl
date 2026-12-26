package main

import (
	"strings"
	"testing"
)

func notificationsFake(t *testing.T) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/profile", 200, `{"status":"success","user":{"id":77,"name":"Ada","email":"ada@example.com"}}`)
	fake.on("GET /api/notification/user/77", 200, `{"data":[
 {"id":5,"account":{"domain":"shop.example","uuid":"acct-uuid"},"type":"deploy_failed","title":"Deploy failed","description":"The build stopped at step 3.","is_read":0,"status":"error","created_at":"2026-12-25T09:00:00Z","url":"/x"},
 {"id":4,"account":{"domain":"blog.example","uuid":"other-uuid"},"type":"cert","title":"Certificate renewed","description":"Certificate renewed","is_read":1,"status":"success","created_at":"2026-12-24T09:00:00Z","url":"/y"}
],"links":{},"meta":{"current_page":1,"last_page":1,"total":2}}`)
	fake.on("GET /api/notification/user/notifications/count", 200, `{"notification_count":1}`)
	fake.on("POST /api/notification/read/selectedId", 200, `{"status":"success","message":"Selected notification readed successfully."}`)
	fake.on("POST /api/notification/user/77/readAll", 200, `{"data":[]}`)
	fake.on("POST /api/notification/delete_selected_id", 200, `{"status":"success","message":"Selected notifications deleted successfully."}`)
	return fake
}

func TestNotificationsListTakesTheUserIdFromTheProfile(t *testing.T) {
	fake := notificationsFake(t)
	stdout, _, code, _ := protectRun(t, "notifications", "list")
	flat := dnsFlat(stdout)
	if code != 0 || !strings.Contains(flat, "shop.example yes Deploy failed: The build stopped at step 3.") || !strings.Contains(flat, "blog.example - Certificate renewed") || strings.Contains(flat, "Certificate renewed: Certificate renewed") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if got := fake.seen(); got != "GET /api/profile, GET /api/notification/user/77?paginate=100&order_by=created_at&direction=desc&page=1" {
		t.Errorf("requests: %s", got)
	}
	stdout, _, _, _ = protectRun(t, "notifications", "list", "--unread", "--format", "json")
	if got := arrayMap(oneJSONObject(t, stdout)["data"]); len(got) != 1 || got[0]["id"] != float64(5) {
		t.Errorf("--unread json: %v", got)
	}
}

func TestNotificationsCountReadAndRemove(t *testing.T) {
	fake := notificationsFake(t)
	stdout, _, code, _ := protectRun(t, "notifications", "count")
	if code != 0 || stdout != "1\n" {
		t.Fatalf("count: exit %d, %q", code, stdout)
	}

	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "notifications", "read", "5", "4")
	call := fake.only("POST", "/api/notification/read/selectedId")
	if code != 0 || call.Raw != `{"ids":[5,4]}` || !strings.Contains(stdout, "Marked 2 notifications as read.") {
		t.Fatalf("read: exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "notifications", "read", "--all")
	if code != 0 || fake.seen() != "GET /api/profile, POST /api/notification/user/77/readAll" || !strings.Contains(stdout, "marked as read") {
		t.Fatalf("read --all: exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}

	// rm needs --yes before any request.
	fake.calls = nil
	if _, _, code, _ := protectRun(t, "notifications", "rm", "5"); code != 2 || len(fake.calls) != 0 {
		t.Fatalf("rm without --yes: exit %d, requests %s", code, fake.seen())
	}
	stdout, _, code, _ = protectRun(t, "notifications", "rm", "5", "--yes")
	call = fake.only("POST", "/api/notification/delete_selected_id")
	if code != 0 || call.Raw != `{"ids":[5]}` || !strings.Contains(stdout, "Deleted 1 notifications.") {
		t.Fatalf("rm: exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	// An id the API does not know: its 422, exit 1.
	fake.on("POST /api/notification/read/selectedId", 422, `{"message":"The given data was invalid.","errors":{"ids.0":["INVALID_NOTIFICATION_ID"]}}`)
	_, _, code, message := protectRun(t, "notifications", "read", "999")
	if code != 1 || !strings.Contains(message, "The notifications were not marked as read:") || !strings.Contains(message, "INVALID_NOTIFICATION_ID") {
		t.Fatalf("422: exit %d, %q", code, message)
	}

	fake.calls = nil
	for _, args := range [][]string{{"notifications"}, {"notifications", "read"}, {"notifications", "read", "abc"}, {"notifications", "read", "5", "--all"}, {"notifications", "rm", "--yes"}, {"notifications", "rm", "--all", "--yes"}, {"notifications", "list", "extra"}, {"notifications", "list", "--limit", "0"}} {
		if _, _, code, _ := protectRun(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestNotificationsListMcpToolReadsOnly(t *testing.T) {
	fake := notificationsFake(t)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "notifications_list", `{"unread":true}`),
	)
	names := protectToolNames(t, answers[0])
	if !containsString(names, "notifications_list") || containsString(names, "notifications_rm") || containsString(names, "notifications_read") {
		t.Errorf("tools: %v", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "Deploy failed") || strings.Contains(text, "Certificate renewed") {
		t.Errorf("notifications_list: isError %v, %s", isError, text)
	}
	if fake.count("POST", "/api/") != 0 {
		t.Errorf("the list tool wrote something: %s", fake.seen())
	}
}
