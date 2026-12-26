package main

import (
	"net/url"
	"strings"
	"testing"
)

const securityReceipt = `"saved_at":"2026-12-25T12:00:00.125+03:00","deploy":{"queued":true}`

// securityFake answers the reads of `security show` and records the writes.
func securityFake(t *testing.T, presets string) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/get_presets", 200, presets)
	fake.on("GET /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","account_uuid":"acct-uuid","mode":"block","scope":"site","paths":[],"detect_until":null,"days_left":null,"waf_on":true,"route_waf":false}`)
	fake.on("GET /api/accounts/acct-uuid/ip_list", 200, `{"status":"success","ip_lists":{"whitelist":["192.0.2.1"],"blacklist":["203.0.113.7","198.51.100.0/24"]}}`)
	fake.on("GET /api/accounts/acct-uuid/country_blacklist", 200, `{"status":"success","country_lists":{"whitelist":[],"blacklist":["KP"]}}`)
	fake.on("GET /api/accounts/acct-uuid/asn_blacklist", 200, `{"status":"success","asn_lists":{"whitelist":[],"blacklist":[64500]}}`)
	fake.on("GET /api/accounts/show/acct-uuid", 200, `{"status":"success","account":{"uuid":"acct-uuid","rate_limit":90,"rate_second":2,"expiration_password":"s3cret-signing-key","is_expiration_active":1,"api_password":"another-secret","ip_lists":"{\"whitelist\":[\"192.0.2.1\"],\"blacklist\":[]}","hotlink_lists":"{\"whitelist\":[\"partner.example\"],\"blacklist\":[]}"}}`)
	for _, route := range []string{"ip_list_update", "country_blacklist_update", "asn_blacklist_update", "rate_limit"} {
		fake.on("POST /api/accounts/acct-uuid/"+route, 200, `{"status":"success","message":"Updated.",`+securityReceipt+`}`)
	}
	fake.on("POST /api/accounts/update_account_presets/acct-uuid", 200, `{"status":"success","message":"Presets updated",`+securityReceipt+`}`)
	return fake
}

const securityPresetsWafHsts = `{"status":"success","presets":["Waf","Hsts"],"preset_values":{"Waf":{"allowed_methods":["GET","POST","PUT"]},"Hsts":{}},"challenge_mode":"risk"}`

func TestSecurityShowPutsEverythingOnOneScreen(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	stdout, stderr, code, _ := protectRun(t, "security", "show", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"WAF                     on",
		"Mode                    blocks",
		"Allowed methods         GET, POST, PUT",
		"Bot check               on for requests that look risky",
		"HSTS                    on",
		"Rate limit              45 requests per second for each visitor IP",
		"Blocked IP addresses    2 (203.0.113.7, 198.51.100.0/24)",
		"Blocked countries       1 (KP)",
		"Blocked networks (ASN)  1 (64500)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	// Values that are stored but that the edge does not apply are named as such.
	for _, want := range []string{"IP allow list is saved, but the edge does not apply it", "hotlink list is saved, but the edge does not apply it", "signed URLs are saved as on, but the edge does not check"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if fake.count("POST", "/api/") != 0 {
		t.Errorf("show wrote something: %s", fake.seen())
	}
}

func TestSecurityShowJSONNeverCarriesASecret(t *testing.T) {
	securityFake(t, securityPresetsWafHsts)
	stdout, stderr, code, _ := protectRun(t, "security", "show", "--account", protectAccount, "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["hsts"] != true || got["bot_check"] != "risk" || got["rate_limit_per_second"] != float64(45) {
		t.Fatalf("exit %d, %v", code, got)
	}
	if ips := toStringSlice(got["blocked_ips"]); len(ips) != 2 || ips[0] != "203.0.113.7" {
		t.Errorf("blocked_ips: %v", got["blocked_ips"])
	}
	if stale := strings.Join(toStringSlice(got["saved_but_not_applied"]), ","); stale != "ip_allow_list,hotlink_list,signed_urls" {
		t.Errorf("saved_but_not_applied: %q", stale)
	}
	for _, secret := range []string{"s3cret-signing-key", "another-secret", "expiration_password"} {
		if strings.Contains(stdout+stderr, secret) {
			t.Errorf("the output carries %q:\n%s", secret, stdout)
		}
	}
}

func TestSecurityBlockReadsTheListAndSendsItWhole(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	stdout, _, code, _ := protectRun(t, "security", "ip", "block", "192.0.2.50", "203.0.113.7", "2001:db8::/32", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("POST", "/api/accounts/acct-uuid/ip_list_update")
	if got := strings.Join(toStringSlice(call.Body["ips"]), " "); call.Body["listType"] != "blacklist" || got != "203.0.113.7 198.51.100.0/24 192.0.2.50 2001:db8::/32" {
		t.Errorf("body: %s", call.Raw)
	}
	for _, want := range []string{"Blocked: 192.0.2.50, 2001:db8::/32", "Already on the block list: 203.0.113.7", "The block list now has 4 entries.", "Add --wait to wait until it is live."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/ip_list, POST /api/accounts/acct-uuid/ip_list_update" {
		t.Errorf("requests: %s", got)
	}

	// Everything asked for is on the list already: nothing is written.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "security", "ip", "block", "203.0.113.7", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Nothing to change.") || fake.count("POST", "/api/") != 0 {
		t.Errorf("exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestSecurityUnblockKeepsTheRestAndAsksBeforeEmptying(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	stdout, _, code, _ := protectRun(t, "security", "ip", "unblock", "203.0.113.7", "192.0.2.99", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/acct-uuid/ip_list_update")
	if got := strings.Join(toStringSlice(call.Body["ips"]), " "); code != 0 || got != "198.51.100.0/24" {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "Unblocked: 203.0.113.7") || !strings.Contains(stdout, "Not on the block list: 192.0.2.99") {
		t.Errorf("stdout:\n%s", stdout)
	}

	// Removing the last entries empties the list: only with --yes, and nothing is written without it.
	fake.calls = nil
	_, stderr, code, _ := protectRun(t, "security", "country", "unblock", "kp", "--account", protectAccount)
	if code != 2 || fake.count("POST", "/api/") != 0 || !strings.Contains(stderr, "--yes") {
		t.Fatalf("exit %d, requests %s, stderr %q", code, fake.seen(), stderr)
	}
	_, _, code, _ = protectRun(t, "security", "country", "unblock", "kp", "--yes", "--account", protectAccount)
	call = fake.only("POST", "/api/accounts/acct-uuid/country_blacklist_update")
	if code != 0 || !strings.Contains(call.Raw, `"country_codes":[]`) {
		t.Fatalf("exit %d, body %s (an empty list must be sent as [], not null)", code, call.Raw)
	}
}

func TestSecurityClearNeedsYesBeforeAnyRequest(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	if _, _, code, _ := protectRun(t, "security", "asn", "clear", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Fatalf("exit %d, requests %s", code, fake.seen())
	}
	stdout, _, code, _ := protectRun(t, "security", "asn", "clear", "--yes", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/acct-uuid/asn_blacklist_update")
	if code != 0 || !strings.Contains(call.Raw, `"asns":[]`) || !strings.Contains(stdout, "The block list was emptied: 1 entries removed.") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}
}

func TestSecurityEntriesAreCheckedBeforeAnyRequest(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	for _, args := range [][]string{
		{"security", "ip", "block", "not-an-ip"},
		{"security", "ip", "block", "203.0.113.7/99"},
		{"security", "country", "block", "Turkey"},
		{"security", "asn", "block", "0"},
		{"security", "asn", "block", "google"},
		{"security", "ip", "block"},
		{"security", "ip", "allow", "192.0.2.1"},
		{"security", "hotlink", "show"},
		{"security", "rate-limit", "set"},
		{"security", "rate-limit", "set", "--requests", "0"},
		{"security", "rate-limit", "off", "--requests", "5"},
		{"security", "hsts", "maybe"},
		{"security"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestSecurityCountryAndAsnAreNormalised(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	if _, _, code, _ := protectRun(t, "security", "country", "block", "ru,cn", "KP", "--account", protectAccount); code != 0 {
		t.Fatalf("country block: exit %d", code)
	}
	call := fake.only("POST", "/api/accounts/acct-uuid/country_blacklist_update")
	if got := strings.Join(toStringSlice(call.Body["country_codes"]), " "); got != "KP RU CN" {
		t.Errorf("country_codes: %s", call.Raw)
	}
	if _, _, code, _ := protectRun(t, "security", "asn", "block", "AS64501", "--account", protectAccount); code != 0 {
		t.Fatalf("asn block: exit %d", code)
	}
	call = fake.only("POST", "/api/accounts/acct-uuid/asn_blacklist_update")
	if !strings.Contains(call.Raw, `"asns":[64500,64501]`) {
		t.Errorf("asns must be numbers: %s", call.Raw)
	}
}

func TestSecurityListPrintsTheEntries(t *testing.T) {
	securityFake(t, securityPresetsWafHsts)
	stdout, stderr, code, _ := protectRun(t, "security", "ip", "list", "--account", protectAccount)
	if code != 0 || stdout != "203.0.113.7\n198.51.100.0/24\n" || !strings.Contains(stderr, "2 entries on the block list") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	stdout, _, code, _ = protectRun(t, "security", "asn", "list", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || strings.Join(toStringSlice(got["blocked"]), ",") != "64500" {
		t.Fatalf("exit %d, %v", code, got)
	}
}

func TestSecurityHstsSendsTheOtherPresetsBack(t *testing.T) {
	fake := securityFake(t, `{"status":"success","presets":["Waf"],"preset_values":{"Waf":{"allowed_methods":["GET","POST","PUT"]}},"challenge_mode":"off"}`)
	stdout, _, code, _ := protectRun(t, "security", "hsts", "on", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid")
	if got := strings.Join(toStringSlice(call.Body["presets"]), " "); code != 0 || got != "Waf Hsts" || call.Body["type"] != "security" {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}
	// No value is sent: the API then keeps the WAF's stored method list.
	if _, sent := call.Body["preset_values"]; sent {
		t.Errorf("preset_values must not be sent by hsts: %s", call.Raw)
	}
	if !strings.Contains(stdout, "HSTS turned on") {
		t.Errorf("stdout:\n%s", stdout)
	}

	fake = securityFake(t, securityPresetsWafHsts)
	if _, _, code, _ := protectRun(t, "security", "hsts", "off", "--account", protectAccount); code != 0 {
		t.Fatalf("hsts off: exit %d", code)
	}
	call = fake.only("POST", "/api/accounts/update_account_presets/acct-uuid")
	if got := strings.Join(toStringSlice(call.Body["presets"]), " "); got != "Waf" {
		t.Errorf("hsts off must keep the WAF: %s", call.Raw)
	}
	// Already on: nothing is written.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "security", "hsts", "on", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/") != 0 || !strings.Contains(stdout, "already on") {
		t.Errorf("exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestSecurityRateLimit(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	stdout, _, code, _ := protectRun(t, "security", "rate-limit", "set", "--requests", "100", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/acct-uuid/rate_limit")
	if code != 0 || call.Body["rate_limit"] != float64(100) || call.Body["rate_second"] != float64(1) || !strings.Contains(stdout, "100 requests per second") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "security", "rate-limit", "off", "--account", protectAccount)
	call = fake.only("POST", "/api/accounts/acct-uuid/rate_limit")
	if code != 0 || call.Body["rate_limit"] != float64(0) || call.Body["rate_second"] != float64(0) || !strings.Contains(stdout, "Rate limit removed") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}
}

func TestSecurityRefusalsExitOne(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	// HTTP 200 with status warning is how these routes answer an account that is not the caller's.
	fake.on("GET /api/accounts/acct-uuid/ip_list", 200, `{"status":"warning","message":"Domain not found"}`)
	_, _, code, message := protectRun(t, "security", "ip", "block", "192.0.2.50", "--account", protectAccount)
	if code != 1 || message != "The block list could not be read: Domain not found" || fake.count("POST", "/api/") != 0 {
		t.Fatalf("exit %d, %q, requests %s", code, message, fake.seen())
	}
	// A 422 names the field.
	fake = securityFake(t, securityPresetsWafHsts)
	fake.on("POST /api/accounts/acct-uuid/ip_list_update", 422, `{"message":"The given data was invalid.","errors":{"ips.2":["192.0.2.50 is not an IP address."]}}`)
	_, _, code, message = protectRun(t, "security", "ip", "block", "192.0.2.50", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "The change was not saved: The given data was invalid.") || !strings.Contains(message, "ips.2: 192.0.2.50 is not an IP address.") {
		t.Fatalf("exit %d, %q", code, message)
	}
	// A viewer's write.
	fake.on("POST /api/accounts/acct-uuid/ip_list_update", 403, `{"status":"error","code":"read_only_role","message":"Your role is read-only."}`)
	stdout, _, code, _ := protectRun(t, "security", "ip", "block", "192.0.2.50", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["code"] != "read_only_role" {
		t.Fatalf("json: exit %d, %v", code, got)
	}
}

func TestSecuritySaveReceiptSaysWhetherTheEdgeGetsIt(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	fake.on("POST /api/accounts/acct-uuid/rate_limit", 200, `{"status":"success","saved_at":"2026-12-25T12:00:00.125+03:00","deploy":{"queued":false,"reason":"account_paused"}}`)
	stdout, _, code, _ := protectRun(t, "security", "rate-limit", "set", "--requests", "10", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "The account is paused") {
		t.Errorf("paused: exit %d\n%s", code, stdout)
	}
	fake.on("POST /api/accounts/acct-uuid/rate_limit", 200, `{"status":"success","saved_at":"2026-12-25T12:00:00.125+03:00","deploy":{"queued":false,"reason":"pipeline_unreachable"}}`)
	_, _, code, message := protectRun(t, "security", "rate-limit", "set", "--requests", "10", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "publishing could not be started") {
		t.Errorf("unreachable: exit %d, %q", code, message)
	}
	fake.on("POST /api/accounts/update_account_presets/acct-uuid", 200, `{"status":"success","saved_at":"2026-12-25T12:00:00.125+03:00","deploy":{"queued":false,"reason":"unchanged"}}`)
	stdout, _, code, _ = protectRun(t, "security", "hsts", "off", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Nothing changed at the edge") {
		t.Errorf("unchanged: exit %d\n%s", code, stdout)
	}
}

func TestSecurityWaitPollsThePublishOfThisSave(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	pauses := protectFakeClock(t)
	looks := 0
	fake.handle("GET /api/advanced_managements/acct-uuid/deploy_status", func(call protectCall) (int, string) {
		looks++
		switch looks {
		case 1: // an older publish is live: not the one for this save
			return 200, `{"status":"success","state":"live","covers":false}`
		case 2:
			return 200, `{"status":"success","state":"publishing","covers":false}`
		}
		return 200, `{"status":"success","state":"live","covers":true}`
	})
	stdout, stderr, code, _ := protectRun(t, "security", "ip", "block", "192.0.2.50", "--wait", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "The change is live at the edge.") || looks != 3 || *pauses != 2 {
		t.Fatalf("exit %d, looks %d, pauses %d\n%s\n%s", code, looks, *pauses, stdout, stderr)
	}
	// since carries the receipt's saved_at, with its + kept.
	since := fake.calls[len(fake.calls)-1].Path
	if want := "/api/advanced_managements/acct-uuid/deploy_status?since=" + url.QueryEscape("2026-12-25T12:00:00.125+03:00"); since != want {
		t.Errorf("deploy_status call %q, want %q", since, want)
	}

	// The publish that read the save failed: exit 1 with the API's reason.
	fake.handle("GET /api/advanced_managements/acct-uuid/deploy_status", func(protectCall) (int, string) {
		return 200, `{"status":"success","state":"failed","covers":true,"reason":"config_refused","reason_message":"The edge refused the configuration."}`
	})
	_, _, code, message := protectRun(t, "security", "ip", "block", "192.0.2.51", "--wait", "--account", protectAccount)
	if code != 1 || message != "The change is saved, but publishing it failed: The edge refused the configuration." {
		t.Fatalf("failed publish: exit %d, %q", code, message)
	}

	// Never live inside the time: exit 1, after as many looks as the time allows.
	looks = 0
	fake.handle("GET /api/advanced_managements/acct-uuid/deploy_status", func(protectCall) (int, string) {
		looks++
		return 200, `{"status":"success","state":"publishing","covers":false}`
	})
	_, _, code, message = protectRun(t, "security", "ip", "block", "192.0.2.52", "--wait", "--timeout", "9", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "Still publishing after 9 seconds") || looks != 3 {
		t.Fatalf("timeout: exit %d, looks %d, %q", code, looks, message)
	}
}

func TestSecurityMcpTools(t *testing.T) {
	fake := securityFake(t, securityPresetsWafHsts)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "security_show", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "security_ip_block", `{"account":"acct-uuid","entries":["192.0.2.50"]}`),
		mcpCallLine(4, "security_ip_block", `{"account":"acct-uuid","entries":["192.0.2.50"],"confirm":true}`),
		mcpCallLine(5, "security_country_block", `{"account":"acct-uuid","countries":["ru"],"confirm":true}`),
		mcpCallLine(6, "security_rate_limit", `{"account":"acct-uuid","requests_per_second":25,"confirm":true}`),
		mcpCallLine(7, "security_ip_unblock", `{"account":"acct-uuid","entries":["203.0.113.7","198.51.100.0/24"],"confirm":true}`),
		mcpCallLine(8, "security_ip_block", `{"account":"acct-uuid","entries":["--yes"],"confirm":true}`),
	)
	names := protectToolNames(t, answers[0])
	for _, want := range []string{"security_show", "security_ip_block", "security_ip_unblock", "security_country_block", "security_rate_limit"} {
		if !containsString(names, want) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	for _, never := range []string{"security_ip_clear", "security_clear", "waf_off", "security_signed_urls"} {
		if containsString(names, never) {
			t.Errorf("tools/list offers %s", never)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"bot_check": "risk"`) || strings.Contains(text, "s3cret") {
		t.Errorf("security_show: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("security_ip_block without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("security_ip_block: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[4]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("security_country_block: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[5]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("security_rate_limit: isError %v, %s", isError, text)
	}
	// Emptying a list stays in the terminal: the tool cannot pass --yes.
	if text, isError := mcpText(t, answers[6]); !isError || !strings.Contains(text, `"exit_code": 2`) {
		t.Errorf("security_ip_unblock that empties the list: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[7]); !isError || !strings.Contains(text, "entries") {
		t.Errorf("an entry that is a flag: isError %v, %s", isError, text)
	}
	if got := fake.count("POST", "/api/accounts/acct-uuid/ip_list_update"); got != 1 {
		t.Errorf("ip_list_update was posted %d times, want 1 (requests: %s)", got, fake.seen())
	}
	if call := fake.only("POST", "/api/accounts/acct-uuid/rate_limit"); call.Body["rate_limit"] != float64(25) {
		t.Errorf("rate limit body: %s", call.Raw)
	}
}
