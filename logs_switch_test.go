package main

import (
	"fmt"
	"strings"
	"testing"
)

func logsState(enabled, mask, changed bool) string {
	return fmt.Sprintf(`{"status":"success","changed":%v,"logpush":{"enabled":%v,"mask_ip":%v,"retention_days":30,"can_enable":true,"not_ready_edges":[],"global_tier":false}}`, changed, enabled, mask)
}

func TestLogsEnableSendsMaskingOnlyWhenAsked(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("PUT /api/accounts/acct-uuid/logpush", 200, logsState(true, false, true))

	// Without a flag the stored masking choice stays: mask_ip is not sent.
	stdout, _, code, _ := protectRun(t, "logs", "enable", "--account", protectAccount)
	call := fake.only("PUT", "/api/accounts/acct-uuid/logpush")
	if code != 0 || call.Raw != `{"enabled":true}` {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	for _, want := range []string{"Access-log delivery is on.", "written in full", "reaches the edges within a minute", "kept for 30 days", "`cdnctl logs list`"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	fake.calls = nil
	fake.on("PUT /api/accounts/acct-uuid/logpush", 200, logsState(true, true, false))
	stdout, _, code, _ = protectRun(t, "logs", "enable", "--mask-ip", "--account", protectAccount)
	if call := fake.only("PUT", "/api/"); code != 0 || call.Body["enabled"] != true || call.Body["mask_ip"] != true {
		t.Fatalf("--mask-ip: exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "are masked in the logs") || !strings.Contains(stdout, "Nothing changed: it was already set this way.") || strings.Contains(stdout, "reaches the edges") {
		t.Errorf("unchanged:\n%s", stdout)
	}

	fake.calls = nil
	protectRun(t, "logs", "enable", "--no-mask-ip", "--account", protectAccount)
	if call := fake.only("PUT", "/api/"); call.Body["mask_ip"] != false {
		t.Errorf("--no-mask-ip: body %s", call.Raw)
	}

	fake.calls = nil
	if _, _, code, _ := protectRun(t, "logs", "enable", "--mask-ip", "--no-mask-ip", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Errorf("both flags: exit %d, requests %s", code, fake.seen())
	}
}

func TestLogsDisableNeedsYes(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("PUT /api/accounts/acct-uuid/logpush", 200, logsState(false, true, true))
	if _, _, code, _ := protectRun(t, "logs", "disable", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Fatalf("without --yes: exit %d, requests %s", code, fake.seen())
	}
	if _, _, code, _ := protectRun(t, "logs", "disable", "--yes", "--mask-ip", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Fatalf("disable --mask-ip: exit %d, requests %s", code, fake.seen())
	}
	stdout, _, code, _ := protectRun(t, "logs", "disable", "--yes", "--account", protectAccount)
	call := fake.only("PUT", "/api/accounts/acct-uuid/logpush")
	if code != 0 || call.Raw != `{"enabled":false}` {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "Access-log delivery is off. The files already delivered stay for their 30 days") || !strings.Contains(stdout, "reaches the edges within a minute") {
		t.Errorf("stdout:\n%s", stdout)
	}
	stdout, _, code, _ = protectRun(t, "logs", "disable", "--yes", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || got["changed"] != true || childMap(got, "logpush")["enabled"] != false {
		t.Errorf("json: exit %d, %v", code, got)
	}
}

func TestLogsEnableRefusals(t *testing.T) {
	fake := newProtectFake(t)
	cases := []struct {
		status int
		body   string
		want   string
	}{
		{403, `{"status":"error","error_code":"permission_denied","message":"Your role does not have permission to switch access-log delivery."}`, "The account's owner or an editor can."},
		{422, `{"status":"error","error_code":"logpush_unavailable","message":"This account has no edge to deliver from yet."}`, "cannot be turned on for this account yet"},
		{404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`, "Access-log delivery was not changed: Account not found."},
		// An installation from before the switch could be reached with a token.
		{405, `{"message":"The PUT method is not supported for route api/accounts/acct-uuid/logpush. Supported methods: GET, HEAD."}`, "cannot switch access-log delivery from the terminal yet. Switch it in the panel"},
	}
	for _, c := range cases {
		fake.on("PUT /api/accounts/acct-uuid/logpush", c.status, c.body)
		stdout, _, code, message := protectRun(t, "logs", "enable", "--account", protectAccount)
		if code != 1 || !strings.Contains(message, c.want) || strings.Contains(stdout, "delivery is on") {
			t.Errorf("HTTP %d: exit %d, %q\n%s", c.status, code, message, stdout)
		}
	}
}

func TestLogsStatusSaysHowToTurnDeliveryOn(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/logpush", 200, `{"status":"success","logpush":{"enabled":false,"mask_ip":false,"retention_days":30,"can_enable":true}}`)
	_, stderr, code, _ := protectRun(t, "logs", "status", "--account", protectAccount)
	if code != 0 || !strings.Contains(stderr, "Turn it on with `cdnctl logs enable`.") || strings.Contains(stderr, "panel") {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	fake.on("GET /api/accounts/acct-uuid/logpush", 200, `{"status":"success","logpush":{"enabled":false,"mask_ip":false,"retention_days":30,"can_enable":false}}`)
	_, stderr, _, _ = protectRun(t, "logs", "status", "--account", protectAccount)
	if !strings.Contains(stderr, "it cannot be turned on for this account yet") || strings.Contains(stderr, "logs enable") {
		t.Errorf("cannot enable: stderr %q", stderr)
	}
}

func TestLogsMcpToolsNeverTurnDeliveryOff(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("PUT /api/accounts/acct-uuid/logpush", 200, logsState(true, true, true))
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "logs_enable", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "logs_enable", `{"account":"acct-uuid","mask_ip":false,"confirm":true}`),
	)
	names := protectToolNames(t, answers[0])
	if !containsString(names, "logs_enable") || containsString(names, "logs_disable") {
		t.Errorf("tools: %v", names)
	}
	if _, isError := mcpText(t, answers[1]); !isError {
		t.Errorf("logs_enable without confirm must be refused")
	}
	call := fake.only("PUT", "/api/accounts/acct-uuid/logpush")
	if call.Body["enabled"] != true || call.Body["mask_ip"] != false {
		t.Errorf("logs_enable body: %s", call.Raw)
	}
	if _, isError := mcpText(t, answers[2]); isError {
		t.Errorf("logs_enable with confirm failed")
	}
}
