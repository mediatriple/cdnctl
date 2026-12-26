package main

import (
	"strings"
	"testing"
)

const wafModeBlock = `{"status":"success","account_uuid":"acct-uuid","mode":"block","scope":"site","paths":[],"detect_until":null,"days_left":null,"waf_on":true,"route_waf":false}`
const wafModeDetectPaths = `{"mode":"detect","scope":"paths","paths":[{"path":"/wp-admin/admin-ajax.php","match":"exact"},{"path":"/api","match":"prefix"}],"detect_until":"2027-01-08T12:00:00+03:00","days_left":14,"waf_on":true,"route_waf":false}`

// wafSwitchFake answers the presets and the mode, and accepts the writes.
func wafSwitchFake(t *testing.T, presets string) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/get_presets", 200, presets)
	fake.on("GET /api/accounts/acct-uuid/waf/mode", 200, wafModeBlock)
	fake.on("POST /api/accounts/update_account_presets/acct-uuid", 200, `{"status":"success","message":"Presets updated",`+securityReceipt+`}`)
	return fake
}

const wafPresetsOff = `{"status":"success","presets":["Hsts"],"preset_values":{"Hsts":{}},"challenge_mode":"off"}`

func TestWafStatusSaysEverythingTheHeaderSays(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	fake.on("GET /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","account_uuid":"acct-uuid",`+wafModeDetectPaths[1:])
	stdout, stderr, code, _ := protectRun(t, "waf", "status", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	flat := strings.Join(strings.Fields(stdout), " ")
	for _, want := range []string{
		"WAF on",
		"Mode only logs on 2 paths, until ",
		"(14 days left); blocks everywhere else",
		"Allowed methods GET, POST, PUT",
		"Bot check on for requests that look risky",
		"/wp-admin/admin-ajax.php exact",
		"/api prefix",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/get_presets?type=security, GET /api/accounts/acct-uuid/waf/mode" {
		t.Errorf("requests: %s", got)
	}

	stdout, _, code, _ = protectRun(t, "waf", "status", "--account", protectAccount, "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["on"] != true || got["mode"] != "detect" || got["scope"] != "paths" || got["bot_check"] != "risk" || strings.Join(toStringSlice(got["allowed_methods"]), " ") != "GET POST PUT" {
		t.Fatalf("json: exit %d, %v", code, got)
	}
}

func TestWafStatusWhenOffSaysHowToTurnItOn(t *testing.T) {
	wafSwitchFake(t, wafPresetsOff)
	stdout, stderr, code, _ := protectRun(t, "waf", "status", "--account", protectAccount)
	if code != 0 || !strings.Contains(strings.Join(strings.Fields(stdout), " "), "WAF off") || strings.Contains(stdout, "Allowed methods") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "Turn it on with `cdnctl waf on`.") {
		t.Errorf("stderr: %q", stderr)
	}
}

func TestWafOnKeepsTheOtherPresets(t *testing.T) {
	fake := wafSwitchFake(t, wafPresetsOff)
	stdout, _, code, _ := protectRun(t, "waf", "on", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid")
	if got := strings.Join(toStringSlice(call.Body["presets"]), " "); code != 0 || got != "Hsts Waf" || call.Body["type"] != "security" {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "WAF turned on") || !strings.Contains(stdout, "Add --wait to wait until it is live.") {
		t.Errorf("stdout:\n%s", stdout)
	}
	// Already on: no write.
	fake = wafSwitchFake(t, securityPresetsWafHsts)
	stdout, _, code, _ = protectRun(t, "waf", "on", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/") != 0 || !strings.Contains(stdout, "already on") {
		t.Errorf("exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestWafOffNeedsYesAndKeepsHsts(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	_, stderr, code, _ := protectRun(t, "waf", "off", "--account", protectAccount)
	if code != 2 || len(fake.calls) != 0 || !strings.Contains(stderr, "--yes") {
		t.Fatalf("without --yes: exit %d, requests %s, stderr %q", code, fake.seen(), stderr)
	}
	stdout, _, code, _ := protectRun(t, "waf", "off", "--yes", "--account", protectAccount)
	call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid")
	if got := toStringSlice(call.Body["presets"]); code != 0 || len(got) != 1 || got[0] != "Hsts" {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "WAF turned off") {
		t.Errorf("stdout:\n%s", stdout)
	}
	// The last preset goes: the list is sent as [], which the API needs to clear it.
	fake = wafSwitchFake(t, `{"status":"success","presets":["Waf"],"preset_values":{},"challenge_mode":"off"}`)
	if _, _, code, _ := protectRun(t, "waf", "off", "--yes", "--account", protectAccount); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid"); !strings.Contains(call.Raw, `"presets":[]`) {
		t.Errorf("body %s", call.Raw)
	}
}

func TestWafOffRefusedByTheAPIExitsOne(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	fake.on("POST /api/accounts/update_account_presets/acct-uuid", 200, `{"status":"error","message":"Unauthorized"}`)
	_, _, code, message := protectRun(t, "waf", "off", "--yes", "--account", protectAccount)
	if code != 1 || message != "The change was not saved: Unauthorized" {
		t.Fatalf("exit %d, %q", code, message)
	}
	fake.on("GET /api/accounts/acct-uuid/get_presets", 200, `{"status":"error","message":"Unauthorized"}`)
	fake.calls = nil
	_, _, code, message = protectRun(t, "waf", "on", "--account", protectAccount)
	if code != 1 || message != "The security settings could not be read: Unauthorized" || fake.count("POST", "/api/") != 0 {
		t.Fatalf("read refused: exit %d, %q, %s", code, message, fake.seen())
	}
}

func TestWafModeDetectSendsScopePathsAndDays(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	fake.on("PUT /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","mode":`+wafModeDetectPaths+`,"deployed":true}`)
	stdout, _, code, _ := protectRun(t, "waf", "mode", "detect", "--path", "/wp-admin/admin-ajax.php", "--path", "/api", "--days", "14", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("PUT", "/api/accounts/acct-uuid/waf/mode")
	paths := arrayMap(call.Body["paths"])
	if call.Body["mode"] != "detect" || call.Body["scope"] != "paths" || call.Body["days"] != float64(14) || len(paths) != 2 ||
		paths[0]["path"] != "/wp-admin/admin-ajax.php" || paths[0]["match"] != "exact" || paths[1]["match"] != "exact" {
		t.Errorf("body: %s", call.Raw)
	}
	for _, want := range []string{"The WAF only logs on these 2 paths until ", "(14 days left); it blocks everywhere else.", "/wp-admin/admin-ajax.php  (exact)", "attacks its rules match are not stopped", "The edges apply it within 1-2 minutes."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if len(fake.calls) != 1 {
		t.Errorf("requests: %s", fake.seen())
	}

	// --prefix covers everything under each path; no --path is the whole site for 30 days.
	fake.calls = nil
	protectRun(t, "waf", "mode", "detect", "--path", "/api", "--prefix", "--account", protectAccount)
	call = fake.only("PUT", "/api/accounts/acct-uuid/waf/mode")
	if paths := arrayMap(call.Body["paths"]); len(paths) != 1 || paths[0]["match"] != "prefix" || call.Body["days"] != float64(30) {
		t.Errorf("prefix body: %s", call.Raw)
	}
	fake.calls = nil
	fake.on("PUT /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","mode":{"mode":"detect","scope":"site","paths":[],"detect_until":"2027-01-24T12:00:00+03:00","days_left":30},"deployed":true}`)
	stdout, _, _, _ = protectRun(t, "waf", "mode", "detect", "--account", protectAccount)
	call = fake.only("PUT", "/api/accounts/acct-uuid/waf/mode")
	if _, sent := call.Body["paths"]; sent || call.Body["scope"] != "site" || !strings.Contains(stdout, "The WAF only logs on the whole site until ") {
		t.Errorf("site body: %s\n%s", call.Raw, stdout)
	}
}

func TestWafModeBlockAndItsRefusals(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	fake.on("PUT /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","mode":{"mode":"block","scope":"site","paths":[],"detect_until":null,"days_left":null},"deployed":false}`)
	stdout, _, code, _ := protectRun(t, "waf", "mode", "block", "--account", protectAccount)
	call := fake.only("PUT", "/api/accounts/acct-uuid/waf/mode")
	if code != 0 || call.Raw != `{"mode":"block"}` || !strings.Contains(stdout, "The WAF blocks:") || !strings.Contains(stdout, "Nothing changed at the edge") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	// The API's reason for a refusal is what the person reads; exit 1.
	fake.on("PUT /api/accounts/acct-uuid/waf/mode", 422, `{"status":"error","error_code":"mode_needs_waf","message":"Turn the WAF on first: log-only mode needs it."}`)
	_, _, code, message := protectRun(t, "waf", "mode", "detect", "--account", protectAccount)
	if code != 1 || message != "The WAF mode was not changed: Turn the WAF on first: log-only mode needs it." {
		t.Fatalf("422: exit %d, %q", code, message)
	}
	stdout, _, code, _ = protectRun(t, "waf", "mode", "detect", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["error_code"] != "mode_needs_waf" {
		t.Fatalf("422 json: exit %d, %v", code, got)
	}

	// Malformed calls never reach the API.
	fake.calls = nil
	for _, args := range [][]string{
		{"waf", "mode"},
		{"waf", "mode", "off"},
		{"waf", "mode", "detect", "--days", "10"},
		{"waf", "mode", "detect", "--days", "soon"},
		{"waf", "mode", "detect", "--prefix"},
		{"waf", "mode", "block", "--path", "/api"},
		{"waf", "mode", "detect", "--wait"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestWafMethodsListShowsTheDefaultWhenNoneIsStored(t *testing.T) {
	wafSwitchFake(t, `{"status":"success","presets":["Waf"],"preset_values":{"Waf":[]},"challenge_mode":"off"}`)
	stdout, stderr, code, _ := protectRun(t, "waf", "methods", "list", "--account", protectAccount)
	if code != 0 || stdout != "GET\nHEAD\nPOST\nOPTIONS\n" || !strings.Contains(stderr, "This is the default list.") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	wafSwitchFake(t, securityPresetsWafHsts)
	stdout, _, code, _ = protectRun(t, "waf", "methods", "list", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || strings.Join(toStringSlice(got["allowed_methods"]), " ") != "GET POST PUT" || got["default"] != false || got["waf_on"] != true {
		t.Fatalf("json: exit %d, %v", code, got)
	}
}

func TestWafMethodsSetSendsTheCanonicalOrderAndKeepsThePresets(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	stdout, _, code, _ := protectRun(t, "waf", "methods", "set", "delete", "post,GET", "Head", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid")
	sent := toStringSlice(childMap(childMap(call.Body, "preset_values"), "Waf")["allowed_methods"])
	if got := strings.Join(sent, " "); got != "GET HEAD POST DELETE" {
		t.Errorf("allowed_methods %q, want the edge's order GET HEAD POST DELETE", got)
	}
	if got := strings.Join(toStringSlice(call.Body["presets"]), " "); got != "Waf Hsts" {
		t.Errorf("presets %q: the other presets must be sent back", got)
	}
	if !strings.Contains(stdout, "The WAF now allows: GET, HEAD, POST, DELETE.") {
		t.Errorf("stdout:\n%s", stdout)
	}

	// The default list is stored as "no list".
	fake.calls = nil
	protectRun(t, "waf", "methods", "set", "GET", "HEAD", "POST", "OPTIONS", "--account", protectAccount)
	if call := fake.only("POST", "/api/accounts/update_account_presets/acct-uuid"); !strings.Contains(call.Raw, `"allowed_methods":[]`) {
		t.Errorf("default list body: %s", call.Raw)
	}
}

func TestWafMethodsSetRefusals(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	// Without GET, an unknown method, no method: refused here, nothing is sent.
	for _, args := range [][]string{
		{"waf", "methods", "set", "POST", "PUT"},
		{"waf", "methods", "set", "GET", "TRACE"},
		{"waf", "methods", "set"},
		{"waf", "methods"},
		{"waf", "methods", "add", "PUT"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("requests were sent: %s", fake.seen())
	}
	_, _, _, message := protectRun(t, "waf", "methods", "set", "POST", "--account", protectAccount)
	if !strings.Contains(message, "GET must be on the list") {
		t.Errorf("message %q", message)
	}

	// The WAF is off: read, then refused without a write.
	fake = wafSwitchFake(t, wafPresetsOff)
	_, _, code, message := protectRun(t, "waf", "methods", "set", "GET", "POST", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "Turn it on first: `cdnctl waf on`") || fake.count("POST", "/api/") != 0 {
		t.Fatalf("waf off: exit %d, %q, requests %s", code, message, fake.seen())
	}
}

func TestWafSwitchTextsInTurkish(t *testing.T) {
	fake := wafSwitchFake(t, wafPresetsOff)
	t.Setenv("CDNCTL_LANG", "tr")
	stdout, _, code, _ := protectRun(t, "waf", "on", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "WAF açıldı") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if lang := fake.calls[0].Lang; lang != "tr" {
		t.Errorf("Accept-Language %q, want tr", lang)
	}
}

func TestWafMcpTools(t *testing.T) {
	fake := wafSwitchFake(t, securityPresetsWafHsts)
	fake.on("PUT /api/accounts/acct-uuid/waf/mode", 200, `{"status":"success","mode":`+wafModeDetectPaths+`,"deployed":true}`)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "waf_status", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "waf_set_mode", `{"account":"acct-uuid","mode":"detect","paths":["/api"],"prefix":true,"days":7}`),
		mcpCallLine(4, "waf_set_mode", `{"account":"acct-uuid","mode":"detect","paths":["/api"],"prefix":true,"days":7,"confirm":true}`),
		mcpCallLine(5, "waf_methods_set", `{"account":"acct-uuid","methods":["GET","PUT"]}`),
		mcpCallLine(6, "waf_methods_set", `{"account":"acct-uuid","methods":["GET","PUT"],"confirm":true}`),
		mcpCallLine(7, "waf_set_mode", `{"account":"acct-uuid","mode":"off","confirm":true}`),
		mcpCallLine(8, "waf_methods_set", `{"account":"acct-uuid","methods":["PUT"],"confirm":true}`),
	)
	names := protectToolNames(t, answers[0])
	for _, want := range []string{"waf_status", "waf_set_mode", "waf_methods_set"} {
		if !containsString(names, want) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	for _, never := range []string{"waf_off", "waf_on", "waf_switch"} {
		if containsString(names, never) {
			t.Errorf("tools/list offers %s: turning the WAF off is never a tool", never)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"on": true`) {
		t.Errorf("waf_status: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("waf_set_mode without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("waf_set_mode: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[4]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("waf_methods_set without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[5]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("waf_methods_set: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[6]); !isError || !strings.Contains(text, "mode must be") {
		t.Errorf("waf_set_mode off: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[7]); !isError || !strings.Contains(text, "GET must be on the list") {
		t.Errorf("waf_methods_set without GET: isError %v, %s", isError, text)
	}
	call := fake.only("PUT", "/api/accounts/acct-uuid/waf/mode")
	if paths := arrayMap(call.Body["paths"]); len(paths) != 1 || paths[0]["match"] != "prefix" || call.Body["days"] != float64(7) {
		t.Errorf("mode body: %s", call.Raw)
	}
	if got := fake.count("POST", "/api/accounts/update_account_presets/acct-uuid"); got != 1 {
		t.Errorf("presets were written %d times, want 1", got)
	}
}

const wafExclusionAdded = `{"status":"success","exclusion":{"id":31,"rule_id":942100,"path":"/api/upload","match":"exact","target":"ARGS:content","note":"uploads","source":"api"},"deployed":true}`

func TestWafExclusionsAddByHand(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions", 201, wafExclusionAdded)
	stdout, _, code, _ := protectRun(t, "waf", "exclusions", "add", "--rule", "942100", "--path", "/api/upload", "--field", "ARGS:content", "--note", "uploads", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("POST", "/api/accounts/acct-uuid/waf/exclusions")
	if call.Body["rule"] != "942100" || call.Body["path"] != "/api/upload" || call.Body["match"] != "exact" || call.Body["target"] != "ARGS:content" || call.Body["note"] != "uploads" {
		t.Errorf("body: %s", call.Raw)
	}
	// No blocked request behind it: no Reference ID is sent.
	if _, sent := call.Body["ref"]; sent {
		t.Errorf("a hand-written exception carries no ref: %s", call.Raw)
	}
	for _, want := range []string{"Added WAF exception 31. The edges apply it within 1-2 minutes.", "/api/upload", "ARGS:content", "To remove it: `cdnctl waf exclusions rm 31 --yes`"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// --prefix covers everything under the path; the same exception again changes nothing.
	fake.calls = nil
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions", 200, strings.Replace(wafExclusionAdded, `"deployed":true`, `"deployed":false`, 1))
	stdout, _, code, _ = protectRun(t, "waf", "exclusions", "add", "--rule", "942100", "--path", "/api", "--prefix", "--account", protectAccount)
	call = fake.only("POST", "/api/accounts/acct-uuid/waf/exclusions")
	if code != 0 || call.Body["match"] != "prefix" || call.Body["target"] != "" || !strings.Contains(stdout, "already exists (id 31)") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}
}

func TestWafExclusionsAddDryRunAndRefusals(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions/preview", 200, `{"status":"success","exclusion":{"rule_id":942100,"path":"/api/upload","match":"exact","target":""},"warnings":[],"matches":{"7d":{"events":4,"ips":2},"30d":{"events":9,"ips":3}}}`)
	_, _, code, _ := protectRun(t, "waf", "exclusions", "add", "--rule", "942100", "--path", "/api/upload", "--dry-run", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/accounts/acct-uuid/waf/exclusions") != 1 || !strings.HasSuffix(fake.calls[0].Path, "/preview") {
		t.Fatalf("dry run: exit %d, requests %s", code, fake.seen())
	}

	// Refused before any request: no rule, no path, a word it does not read, a
	// switch given a value, and a whole-site exception without --yes.
	fake.calls = nil
	for _, args := range [][]string{
		{"waf", "exclusions", "add", "--path", "/api/upload"},
		{"waf", "exclusions", "add", "--rule", "sqli", "--path", "/api/upload"},
		{"waf", "exclusions", "add", "--rule", "942100"},
		{"waf", "exclusions", "add", "--rule", "942100", "--path", "/api/upload", "-dry-run"},
		{"waf", "exclusions", "add", "--rule", "942100", "--path", "/api/upload", "--dry-run=no"},
		{"waf", "exclusions", "add", "--rule", "942100", "--path", "/api/upload", "--dryrun"},
		{"waf", "exclusions", "add", "--rule", "942100", "--path", "/", "--prefix"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Fatalf("requests were sent: %s", fake.seen())
	}

	// The API's refusal is what the person reads.
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions", 422, `{"status":"error","error_code":"rule_not_exemptable","message":"Rule 949110 only adds up the score: exempt the rule that matched instead."}`)
	_, _, code, message := protectRun(t, "waf", "exclusions", "add", "--rule", "949110", "--path", "/api/upload", "--account", protectAccount)
	if code != 1 || message != "Rule 949110 only adds up the score: exempt the rule that matched instead." {
		t.Fatalf("422: exit %d, %q", code, message)
	}
}

func TestWafExclusionAddMcpToolPreviewsByDefault(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions/preview", 200, `{"status":"success","exclusion":{"rule_id":942100,"path":"/api/upload","match":"exact","target":""},"warnings":[]}`)
	fake.on("POST /api/accounts/acct-uuid/waf/exclusions", 201, wafExclusionAdded)
	answers := mcpSession(t,
		mcpCallLine(1, "waf_exclusion_add", `{"account":"acct-uuid","rule":942100,"path":"/api/upload"}`),
		mcpCallLine(2, "waf_exclusion_add", `{"account":"acct-uuid","rule":"942100","path":"/api/upload","dry_run":false}`),
		mcpCallLine(3, "waf_exclusion_add", `{"account":"acct-uuid","rule":"942100","path":"/api/upload","field":"ARGS:content","dry_run":false,"confirm":true}`),
		mcpCallLine(4, "waf_exclusion_add", `{"account":"acct-uuid","rule":"942100","path":"/","prefix":true,"dry_run":false,"confirm":true}`),
	)
	if text, isError := mcpText(t, answers[0]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("preview: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("no confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, `"id": 31`) {
		t.Errorf("add: isError %v, %s", isError, text)
	}
	// Off for the whole site needs --yes, which the tool cannot give.
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, `"exit_code": 2`) {
		t.Errorf("whole site: isError %v, %s", isError, text)
	}
	if got := fake.seen(); got != "POST /api/accounts/acct-uuid/waf/exclusions/preview, POST /api/accounts/acct-uuid/waf/exclusions" {
		t.Errorf("requests: %s", got)
	}
}
