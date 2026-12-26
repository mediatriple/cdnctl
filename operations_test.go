package main

import (
	"strings"
	"testing"
)

const operationsListBody = `{"success":true,"data":[
 {"id":1,"uuid":"op-running","operation_type":"container_app_deploy","status":"in_progress","step":"build","progress":40,"last_error":null,"created_at":"2026-12-25T09:00:00.000000Z","account":{"id":3,"domain":"shop.example","uuid":"acct-uuid"}},
 {"id":2,"uuid":"op-failed","operation_type":"account_setup","status":"failed","step":"dns","progress":70,"last_error":"The origin did not answer.","created_at":"2026-12-24T09:00:00.000000Z","account":{"id":4,"domain":"blog.example","uuid":"other-uuid"}},
 {"id":3,"uuid":"op-done","operation_type":"account_setup","status":"success","step":"done","progress":100,"last_error":null,"created_at":"2026-12-23T09:00:00.000000Z","account":{"id":3,"domain":"shop.example","uuid":"acct-uuid"}}
],"active_operations":[],"accounts":[],"meta":{"current_page":1,"last_page":1,"per_page":100,"total":3,"has_more":false}}`

func operationsFake(t *testing.T) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/operations", 200, operationsListBody)
	fake.on("GET /api/operations/op-failed", 200, `{"success":true,"data":{"uuid":"op-failed","operation_type":"account_setup","status":"failed","step":"dns","progress":70,"last_error":"The origin did not answer.","created_at":"2026-12-24T09:00:00.000000Z","started_at":"2026-12-24T09:00:05.000000Z","finished_at":"2026-12-24T09:02:00.000000Z","account":{"domain":"blog.example","uuid":"other-uuid"}}}`)
	fake.on("GET /api/operations/op-missing", 404, `{"success":false,"message":"Operation not found"}`)
	return fake
}

func TestOperationsListFiltersInTheClient(t *testing.T) {
	fake := operationsFake(t)
	stdout, _, code, _ := protectRun(t, "operations", "list")
	flat := dnsFlat(stdout)
	if code != 0 || !strings.Contains(flat, "shop.example container_app_deploy in_progress 40% op-running") || !strings.Contains(flat, "blog.example account_setup failed 70% op-failed") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if got := fake.seen(); got != "GET /api/operations?per_page=100&page=1" {
		t.Errorf("requests: %s", got)
	}

	stdout, _, _, _ = protectRun(t, "operations", "list", "--status", "failed")
	if strings.Contains(stdout, "op-running") || strings.Contains(stdout, "op-done") || !strings.Contains(stdout, "op-failed") {
		t.Errorf("--status failed:\n%s", stdout)
	}
	stdout, _, _, _ = protectRun(t, "operations", "list", "--account", protectAccount, "--format", "json")
	if got := arrayMap(oneJSONObject(t, stdout)["data"]); len(got) != 2 || got[0]["uuid"] != "op-running" || got[1]["uuid"] != "op-done" {
		t.Errorf("--account json: %v", got)
	}
	stdout, _, _, _ = protectRun(t, "operations", "list", "--limit", "1")
	if strings.Contains(stdout, "op-failed") || !strings.Contains(stdout, "op-running") {
		t.Errorf("--limit 1:\n%s", stdout)
	}
	for _, args := range [][]string{{"operations"}, {"operations", "list", "--status", "weird"}, {"operations", "list", "--limit", "0"}, {"operations", "show"}, {"operations", "show", "a b"}, {"operations", "cancel", "op-running"}} {
		if _, _, code, _ := protectRun(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestOperationsShowAFailedOperationIsNotARefusal(t *testing.T) {
	operationsFake(t)
	stdout, _, code, _ := protectRun(t, "operations", "show", "op-failed")
	flat := dnsFlat(stdout)
	// The operation's own status says what happened to it: reading it worked, exit 0.
	if code != 0 || !strings.Contains(flat, "Status failed") || !strings.Contains(flat, "Error The origin did not answer.") || !strings.Contains(flat, "Account blog.example") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	_, _, code, message := protectRun(t, "operations", "show", "op-missing")
	if code != 1 || !strings.Contains(message, "No operation with the id op-missing") {
		t.Fatalf("missing: exit %d, %q", code, message)
	}
	stdout, _, code, _ = protectRun(t, "operations", "show", "op-missing", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["success"] != false {
		t.Fatalf("missing json: exit %d, %v", code, got)
	}
}

func TestOperationsWaitEndsWithTheOperation(t *testing.T) {
	fake := operationsFake(t)
	pauses := protectFakeClock(t)
	looks := 0
	fake.handle("GET /api/operations/op-running", func(protectCall) (int, string) {
		looks++
		if looks < 3 {
			return 200, `{"success":true,"data":{"uuid":"op-running","status":"in_progress","step":"build","progress":40}}`
		}
		return 200, `{"success":true,"data":{"uuid":"op-running","status":"success","step":"done","progress":100}}`
	})
	stdout, stderr, code, _ := protectRun(t, "operations", "wait", "op-running")
	if code != 0 || looks != 3 || *pauses != 2 || !strings.Contains(stdout, "The operation finished: it succeeded.") {
		t.Fatalf("success: exit %d, looks %d, pauses %d\n%s", code, looks, *pauses, stdout)
	}
	// A step is said once, not at every look.
	if strings.Count(stderr, "in_progress build 40%") != 1 {
		t.Errorf("stderr: %q", stderr)
	}

	// It failed: exit 1 with its error.
	_, _, code, message := protectRun(t, "operations", "wait", "op-failed")
	if code != 1 || message != "The operation failed: The origin did not answer." {
		t.Fatalf("failed: exit %d, %q", code, message)
	}

	// Never ends inside the time: exit 1, after as many looks as the time allows.
	looks = 0
	fake.handle("GET /api/operations/op-running", func(protectCall) (int, string) {
		looks++
		return 200, `{"success":true,"data":{"uuid":"op-running","status":"in_queue","step":"","progress":0}}`
	})
	_, _, code, message = protectRun(t, "operations", "wait", "op-running", "--timeout", "9")
	if code != 1 || looks != 3 || !strings.Contains(message, "still running after 9 seconds") || !strings.Contains(message, "`cdnctl operations show op-running`") {
		t.Fatalf("timeout: exit %d, looks %d, %q", code, looks, message)
	}
	if _, _, code, _ := protectRun(t, "operations", "wait", "op-running", "--timeout", "0"); code != 2 {
		t.Errorf("--timeout 0: exit %d, want 2", code)
	}
}

func TestOperationsMcpTools(t *testing.T) {
	operationsFake(t)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "operations_list", `{"status":"running"}`),
		mcpCallLine(3, "operation_show", `{"id":"op-failed"}`),
		mcpCallLine(4, "operation_show", `{"id":"../accounts"}`),
	)
	names := protectToolNames(t, answers[0])
	if !containsString(names, "operations_list") || !containsString(names, "operation_show") {
		t.Errorf("tools: %v", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "op-running") || strings.Contains(text, "op-failed") {
		t.Errorf("operations_list: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, "The origin did not answer.") {
		t.Errorf("operation_show: isError %v, %s", isError, text)
	}
	if _, isError := mcpText(t, answers[3]); !isError {
		t.Errorf("an id that is a path must be refused")
	}
}
