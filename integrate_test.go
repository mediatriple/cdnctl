package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Where a command of one family meets a route the panel got in this round:
// the answers below are the ones the routes give (see the Api controllers and
// tests/Feature/CdnctlParity*Test.php).

const (
	integrateSecret = "Zx81-signed-url-secret"
	// The rules list as the API sends it: the signed-URL secret in clear.
	integrateRulesList = `{"status":"success","advanced_managements":[
 {"id":70,"rule_type":"default","path_regex":"/","type":["http2"],"server_domain_names":["example.com"],"expiration_password":"` + integrateSecret + `","basic_auth_set":true},
 {"id":71,"rule_type":"default","path_regex":"/static/","type":["http2"],"server_domain_names":["img.example.com"],"expiration_password":null}
],"system_rules":[]}`
	// One rule from GET .../{id}/edit: secrets masked, and named in masked.
	integrateRuleFile = `{"type":["http2"],"server_domain_names":["example.com"],"path_regex":"/","isExpirationActive":"active","expirationPassword":"(set)","basic_auth":{"user":"team","password":"(set)"}}`
)

func TestRulesListNeverPrintsTheSignedURLSecret(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase, integrateRulesList)
	for _, line := range [][]string{
		{"cdn", "advanced-rules", "list", "--account", "acct-uuid"},
		{"cdn", "advanced-rules", "list", "--account", "acct-uuid", "--format", "json"},
		{"cdn", "advanced-rules", "list", "--account", "acct-uuid", "--format", "table"},
	} {
		stdout, stderr, code, _ := cdnRun(t, line...)
		if code != 0 || strings.Contains(stdout+stderr, integrateSecret) {
			t.Errorf("%v: exit %d, the secret is printed:\n%s%s", line, code, stdout, stderr)
		}
	}
	stdout, _, _, _ := cdnRun(t, "cdn", "advanced-rules", "list", "--account", "acct-uuid", "--format", "json")
	rules := arrayMap(oneJSONObject(t, stdout)["advanced_managements"])
	if len(rules) != 2 || rules[0]["expiration_password"] != "(set)" || rules[1]["expiration_password"] != nil {
		t.Errorf("a stored secret must read (set) and a missing one stay null: %v", rules)
	}

	// The tool an assistant lists the rules with answers the same.
	answers := mcpSession(t, mcpCallLine(1, "rules_list", `{"account":"acct-uuid"}`))
	if text, isError := mcpText(t, answers[0]); isError || strings.Contains(text, integrateSecret) || !strings.Contains(text, `"(set)"`) {
		t.Errorf("rules_list: isError %v, %s", isError, text)
	}

	// An installation without the rule file route: show prints the stored row, without the secret.
	fake.on("GET", cdnRulesBase+"/70/edit", cdnAnswer(404, `{"message":"Not Found"}`))
	stdout, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "70", "--account", "acct-uuid")
	if code != 0 || strings.Contains(stdout+stderr, integrateSecret) || !strings.Contains(stdout, `"(set)"`) || !strings.Contains(stderr, "as it is stored") {
		t.Errorf("stored row: exit %d\n%s%s", code, stdout, stderr)
	}
}

func TestRulesShowFollowsTheRuleFileRoute(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase+"/70/edit", `{"status":"success","id":70,"rule_type":"default","rule":`+integrateRuleFile+`,"masked":["expirationPassword","basic_auth.password"],"updated_at":"2026-12-25T10:00:00+03:00"}`)
	stdout, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "70", "--account", "acct-uuid")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["expirationPassword"] != "(set)" || got["masked"] != nil || got["status"] != nil {
		t.Fatalf("exit %d, %v", code, got)
	}
	for _, want := range []string{"expirationPassword, basic_auth.password", `reads "(set)"`, "update keeps what is stored", "cdnctl cdn advanced-rules update --id 70 --file <file>"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}

	// A redirect is changed with its own command.
	fake.on("GET", cdnRulesBase+"/72/edit", `{"status":"success","id":72,"rule_type":"redirect","rule":{"type":["http"],"server_domain_names":["old.example.com"],"path_regex":"/"},"masked":[]}`)
	_, stderr, code, _ = cdnRun(t, "cdn", "advanced-rules", "show", "--id", "72", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stderr, "`cdnctl cdn redirects update`") || strings.Contains(stderr, "advanced-rules update") || strings.Contains(stderr, "(set)") {
		t.Errorf("redirect: exit %d, %q", code, stderr)
	}

	// The route's own "no such rule" is final: the stored rows are not asked
	// (the fake fails the test for a request nobody scripted).
	fake.on("GET", cdnRulesBase+"/99/edit", cdnAnswer(404, `{"status":"error","error_code":"rule_not_found","message":"Rule not found."}`))
	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "99", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No rule with ID 99 on this account.") {
		t.Errorf("rule_not_found: exit %d, %q", code, message)
	}
	fake.on("GET", cdnRulesBase+"/70/edit", cdnAnswer(404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`))
	_, _, code, message = cdnRun(t, "cdn", "advanced-rules", "show", "--id", "70", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Account not found.") {
		t.Errorf("account_not_found: exit %d, %q", code, message)
	}
	if log := fake.log(); strings.Contains(log, "GET "+cdnRulesBase+",") || strings.HasSuffix(log, "GET "+cdnRulesBase) {
		t.Errorf("the rules list was asked although the rule file route answered: %s", log)
	}
}

func TestRuleFileMarksAreKeptOnUpdateAndRefusedOnCreate(t *testing.T) {
	fake := newCdnFake(t)
	file := filepath.Join(t.TempDir(), "rule.json")
	if err := os.WriteFile(file, []byte(integrateRuleFile), 0o600); err != nil {
		t.Fatal(err)
	}

	// A new rule has nothing behind the marks: exit 2 and no request.
	for _, verb := range []string{"create", "validate"} {
		_, _, code, message := cdnRun(t, "cdn", "advanced-rules", verb, "--file", file, "--account", "acct-uuid")
		if code != 2 || !strings.Contains(message, `"(set)"`) || !strings.Contains(message, "expirationPassword, basic_auth.password") || fake.log() != "" {
			t.Errorf("%s: exit %d, %q, requests %q", verb, code, message, fake.log())
		}
	}

	// An update sends them back as they are: the API keeps what is stored.
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/70/update", `{"status":"success","message":"Rule updated.","advanced_management":{"id":70,"expiration_password":"`+integrateSecret+`"},`+cdnReceipt+`}`)
	stdout, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "70", "--file", file, "--account", "acct-uuid", "--format", "json")
	if code != 0 {
		t.Fatalf("update: exit %d\n%s%s", code, stdout, stderr)
	}
	sent := fake.body("POST", cdnRulesBase+"/70/update")
	if sent["expirationPassword"] != "(set)" || strval(childMap(sent, "basic_auth")["password"]) != "(set)" {
		t.Errorf("update body: %v", sent)
	}
	if check := fake.body("POST", cdnRulesBase+"/validate"); check["expirationPassword"] != "(set)" || check["id"] == nil {
		t.Errorf("validate body: %v", check)
	}
	// The save's answer carries the stored row; none of it but the id is printed.
	if strings.Contains(stdout+stderr, integrateSecret) {
		t.Errorf("the saved rule's secret is printed:\n%s%s", stdout, stderr)
	}
}

func TestLogsJSONLeavesOutTheServersBehindCanEnable(t *testing.T) {
	const state = `"logpush":{"enabled":%s,"mask_ip":true,"retention_days":7,"can_enable":false,"not_ready_edges":["192.0.2.10","192.0.2.11"],"global_tier":false}`
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/logpush", 200, `{"status":"success",`+strings.Replace(state, "%s", "false", 1)+`}`)
	fake.on("PUT /api/accounts/acct-uuid/logpush", 200, `{"status":"success","changed":true,`+strings.Replace(state, "%s", "true", 1)+`}`)

	for _, line := range [][]string{
		{"logs", "status", "--account", protectAccount, "--format", "json"},
		{"logs", "status", "--account", protectAccount},
		{"logs", "enable", "--account", protectAccount, "--format", "json"},
		{"logs", "enable", "--account", protectAccount},
	} {
		stdout, stderr, code, _ := protectRun(t, line...)
		if code != 0 {
			t.Errorf("%v: exit %d", line, code)
		}
		if strings.Contains(stdout+stderr, "192.0.2.") || strings.Contains(stdout+stderr, "not_ready_edges") {
			t.Errorf("%v prints the servers:\n%s%s", line, stdout, stderr)
		}
	}
	stdout, _, _, _ := protectRun(t, "logs", "status", "--account", protectAccount, "--format", "json")
	if got := childMap(oneJSONObject(t, stdout), "logpush"); got["can_enable"] != false || got["retention_days"] != float64(7) {
		t.Errorf("the rest of the state must stay: %v", got)
	}

	// A refusal of the switch is printed as it came, and it carries no such list.
	fake.on("PUT /api/accounts/acct-uuid/logpush", 422, `{"status":"error","error_code":"logpush_unavailable","message":"not yet"}`)
	_, _, code, message := protectRun(t, "logs", "enable", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "cannot be turned on for this account yet") {
		t.Errorf("logpush_unavailable: exit %d, %q", code, message)
	}
}
