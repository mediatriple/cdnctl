package main

import (
	"strings"
	"testing"
)

const wafBotCheckBody = `{"status":"success","account_uuid":"acct-uuid","mode":"risk","modes":["off","risk","all"],"range":"7d","ranges":["1h","1d","7d","30d"],
 "stats":{"totals":{"challenged":120,"solved":80,"crawler_pass":5,"verify_bad":3},"solve_rate":66.7,
  "reasons":{"short_ua":20,"asn_org":90,"new_reason":10},"orgs":{"Example Hosting":70,"Other Cloud":50},
  "series":[{"t":"2026-12-25T00:00:00+00:00","challenged":120,"solved":80}]}}`

func TestWafBotCheckStatusShowsTheModeAndTheNumbers(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/challenge", 200, wafBotCheckBody)
	stdout, _, code, _ := protectRun(t, "waf", "bot-check", "status", "--range", "7d", "--account", protectAccount)
	flat := dnsFlat(stdout)
	for _, want := range []string{
		"Bot check on for requests that look risky", "Range 7d", "Checks shown 120", "Checks passed 80 (66.7%)", "Search engines let through 5", "Failed verifications 3",
		// highest count first, the panel's names, an unknown reason as it came
		"datacenter or proxy network 90 anonymous client 20 new_reason 10",
		"Example Hosting 70 Other Cloud 50",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("status lacks %q:\n%s", want, stdout)
		}
	}
	if got := fake.seen(); code != 0 || got != "GET /api/accounts/acct-uuid/waf/challenge?range=7d" {
		t.Errorf("exit %d, requests: %s", code, got)
	}

	// Nothing was checked: the two empty objects arrive as lists.
	fake.on("GET /api/accounts/acct-uuid/waf/challenge", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"off","range":"1d","stats":{"totals":{"challenged":0,"solved":0,"crawler_pass":0,"verify_bad":0},"solve_rate":null,"reasons":[],"orgs":[],"series":[]}}`)
	stdout, stderr, code, _ := protectRun(t, "waf", "bot-check", "status", "--account", protectAccount)
	if flat := dnsFlat(stdout); code != 0 || !strings.Contains(flat, "Bot check off") || !strings.Contains(flat, "Checks passed 0 Search") || !strings.Contains(stderr, "`cdnctl waf bot-check risk`") {
		t.Errorf("empty: exit %d\n%s\n%s", code, stdout, stderr)
	}

	fake.calls = nil
	for _, args := range [][]string{{"waf", "bot-check"}, {"waf", "bot-check", "status", "--range", "2d"}, {"waf", "bot-check", "status", "extra"}, {"waf", "bot-check", "on"}} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestWafBotCheckStatusOnAnInstallationWithoutTheRoute(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/challenge", 404, `{"message":"The route api/accounts/acct-uuid/waf/challenge could not be found."}`)
	fake.on("GET /api/accounts/acct-uuid/get_presets", 200, `{"status":"success","presets":["Waf"],"challenge_mode":"all","preset_values":{}}`)
	stdout, stderr, code, _ := protectRun(t, "waf", "bot-check", "status", "--account", protectAccount)
	if code != 0 || !strings.Contains(dnsFlat(stdout), "Bot check on for every visitor") || !strings.Contains(stderr, "cannot be read on this installation yet") {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	// The account is not the caller's: the controller's own 404, not a missing route.
	fake.on("GET /api/accounts/acct-uuid/waf/challenge", 404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`)
	fake.calls = nil
	_, _, code, message := protectRun(t, "waf", "bot-check", "status", "--account", protectAccount)
	if code != 1 || message != "The bot check could not be read: Account not found." || fake.count("GET", "/api/accounts/acct-uuid/get_presets") != 0 {
		t.Fatalf("404 of the controller: exit %d, %q, requests %s", code, message, fake.seen())
	}
}

func TestWafBotCheckSet(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("PUT /api/accounts/acct-uuid/waf/challenge", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"risk","changed":true,"deployed":true}`)
	stdout, _, code, _ := protectRun(t, "waf", "bot-check", "risk", "--account", protectAccount)
	call := fake.only("PUT", "/api/accounts/acct-uuid/waf/challenge")
	if code != 0 || call.Raw != `{"mode":"risk"}` || !strings.Contains(stdout, "Bot check: on for requests that look risky.") || !strings.Contains(stdout, "goes live at the edge within a few minutes") {
		t.Fatalf("risk: exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	// all stops tools without JavaScript: nothing is sent without --yes.
	fake.calls = nil
	_, _, code, message := protectRun(t, "waf", "bot-check", "all", "--account", protectAccount)
	if code != 2 || len(fake.calls) != 0 || !strings.Contains(message, "`cdnctl waf bot-check all --yes`") {
		t.Fatalf("all without --yes: exit %d, requests %s, %q", code, fake.seen(), message)
	}
	fake.on("PUT /api/accounts/acct-uuid/waf/challenge", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"all","changed":true,"deployed":false}`)
	stdout, _, code, _ = protectRun(t, "waf", "bot-check", "all", "--yes", "--account", protectAccount)
	if call := fake.only("PUT", "/api/"); code != 0 || call.Raw != `{"mode":"all"}` || !strings.Contains(stdout, "it was not sent to the edge") || strings.Contains(stdout, "goes live") {
		t.Fatalf("all, not deployed: exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	fake.on("PUT /api/accounts/acct-uuid/waf/challenge", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"off","changed":false,"deployed":false}`)
	stdout, _, code, _ = protectRun(t, "waf", "bot-check", "off", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Bot check: off.") || !strings.Contains(stdout, "Nothing changed: it was already set this way.") || strings.Contains(stdout, "not sent to the edge") {
		t.Fatalf("unchanged: exit %d\n%s", code, stdout)
	}

	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{403, `{"status":"error","error_code":"permission_denied","message":"Your role does not have permission to change the bot check."}`, "The account's owner or an editor can."},
		{503, `{"status":"error","error_code":"challenge_not_configured","message":"The bot check is not available right now."}`, "cannot be set right now"},
		{404, `{"message":"Not Found"}`, "cannot set the bot check from the terminal yet. Set it in the panel"},
	} {
		fake.on("PUT /api/accounts/acct-uuid/waf/challenge", c.status, c.body)
		stdout, _, code, message := protectRun(t, "waf", "bot-check", "risk", "--account", protectAccount)
		if code != 1 || !strings.Contains(message, c.want) || strings.Contains(stdout, "Bot check:") {
			t.Errorf("HTTP %d: exit %d, %q\n%s", c.status, code, message, stdout)
		}
	}
	fake.on("PUT /api/accounts/acct-uuid/waf/challenge", 403, `{"status":"error","error_code":"permission_denied","message":"no"}`)
	stdout, _, code, _ = protectRun(t, "waf", "bot-check", "risk", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["error_code"] != "permission_denied" {
		t.Errorf("json refusal: exit %d, %v", code, got)
	}
}

func TestWafBotCheckMcpToolsCannotTurnItOff(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/waf/challenge", 200, wafBotCheckBody)
	fake.on("PUT /api/accounts/acct-uuid/waf/challenge", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"all","changed":true,"deployed":true}`)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "waf_bot_check_status", `{"account":"acct-uuid","range":"7d"}`),
		mcpCallLine(3, "waf_bot_check_set", `{"account":"acct-uuid","mode":"off","confirm":true}`),
		mcpCallLine(4, "waf_bot_check_set", `{"account":"acct-uuid","mode":"all"}`),
		mcpCallLine(5, "waf_bot_check_set", `{"account":"acct-uuid","mode":"all","confirm":true}`),
	)
	names := protectToolNames(t, answers[0])
	if !containsString(names, "waf_bot_check_status") || !containsString(names, "waf_bot_check_set") {
		t.Errorf("tools: %v", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"challenged": 120`) {
		t.Errorf("status: isError %v, %s", isError, text)
	}
	if _, isError := mcpText(t, answers[2]); !isError {
		t.Errorf("mode off must be refused by the tool")
	}
	if _, isError := mcpText(t, answers[3]); !isError {
		t.Errorf("a write without confirm must be refused")
	}
	if text, isError := mcpText(t, answers[4]); isError || !strings.Contains(text, `"mode": "all"`) {
		t.Errorf("set all: isError %v, %s", isError, text)
	}
	if call := fake.only("PUT", "/api/accounts/acct-uuid/waf/challenge"); call.Raw != `{"mode":"all"}` {
		t.Errorf("body: %s", call.Raw)
	}
}
