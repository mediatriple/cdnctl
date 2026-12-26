package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cdnRulesBase = "/api/advanced_managements/acct-uuid"
	// The list as the API sends it: lists are JSON text in the stored row.
	cdnRulesListAnswer = `{"status":"success","advanced_managements":[
 {"id":70,"rule_type":"default","path_regex":"/","type":"[\"http\",\"http2\"]","server_domain_names":"[\"example.com\",\"www.example.com\"]","cache_valid_time":"300"},
 {"id":71,"rule_type":"default","path_regex":"/static/","type":["http2"],"server_domain_names":["img.example.com"]}
],"system_rules":[]}`
	cdnRuleFileBody = `{"type":["http","http2"],"path_regex":"/static/","server_domain_names":["img.example.com"],"allowed_cache_methods":["GET","HEAD"],"allowed_cache_responses":[200],"compress":["gzip"]}`
	cdnRuleAsks     = `{"status":"confirm","message":"This change affects where some of your domains are served. Check the list and confirm.","action":"rule_update","uncovered":[{"host":"www.example.com","lost":"removed","protocols":["http","https"]}],"confirm_token":"cov-1"}`
)

func cdnRuleFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rule.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCdnRulesListIsATableOnRequestAndJSONOnAPipe(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase, cdnRulesListAnswer)

	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "list", "--account", "acct-uuid", "--format", "table")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != 0 || len(lines) != 3 {
		t.Fatalf("exit %d:\n%s", code, stdout)
	}
	for i, want := range [][]string{
		{"ID", "DOMAINS", "PATH", "TYPE"},
		{"70", "example.com,www.example.com", "/", "http,http2"},
		{"71", "img.example.com", "/static/", "http2"},
	} {
		for _, cell := range want {
			if !strings.Contains(lines[i], cell) {
				t.Errorf("line %d lacks %q: %s", i, cell, lines[i])
			}
		}
	}

	// The command printed JSON before it had a table: a pipe (this test's stdout) still gets it.
	stdout, _, code, _ = cdnRun(t, "cdn", "advanced-rules", "list", "--account", "acct-uuid")
	if got := oneJSONObject(t, stdout); code != 0 || len(arrayMap(got["advanced_managements"])) != 2 {
		t.Errorf("pipe: exit %d, %v", code, got)
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "advanced-rules", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); got["status"] != "success" {
		t.Errorf("--format json without a verb: %v", got)
	}

	// A refusal is exit 1 now (it was exit 0 with the JSON of the refusal).
	fake.on("GET", cdnRulesBase, `{"status":"error","message":"Account not found."}`)
	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "list", "--account", "acct-uuid")
	if code != 1 || message != "The delivery rules could not be read: Account not found." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
}

func TestCdnRulesShowPrintsTheFileFormWhenTheAPIOffersIt(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase+"/71/edit", `{"status":"success","rule":`+cdnRuleFileBody+`}`)

	stdout, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "71", "--account", "acct-uuid")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["path_regex"] != "/static/" || got["status"] != nil {
		t.Fatalf("exit %d, %v", code, got)
	}
	if !strings.Contains(stderr, "cdnctl cdn advanced-rules update --id 71 --file <file>") {
		t.Errorf("stderr: %q", stderr)
	}

	// --out writes the file (private) and prints nothing on stdout.
	out := filepath.Join(t.TempDir(), "rule.json")
	stdout, stderr, code, _ = cdnRun(t, "cdn", "advanced-rules", "show", "--id", "71", "--out", out, "--account", "acct-uuid")
	data, err := os.ReadFile(out)
	if code != 0 || err != nil || stdout != "" || !strings.Contains(string(data), `"path_regex": "/static/"`) || !strings.Contains(stderr, "Rule 71 written to "+out) {
		t.Errorf("--out: exit %d, err %v, stdout %q, stderr %q, file %s", code, err, stdout, stderr, data)
	}
	if info, statErr := os.Stat(out); statErr == nil && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
}

func TestCdnRulesShowFallsBackToTheStoredRowAndSaysSo(t *testing.T) {
	fake := newCdnFake(t)
	// Today the edit route has no method behind it.
	fake.on("GET", cdnRulesBase+"/70/edit", cdnAnswer(500, `{"message":"Server Error"}`))
	fake.on("GET", cdnRulesBase+"/99/edit", cdnAnswer(500, `{"message":"Server Error"}`))
	fake.on("GET", cdnRulesBase, cdnRulesListAnswer)

	stdout, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "70", "--account", "acct-uuid")
	if got := oneJSONObject(t, stdout); code != 0 || got["id"] != float64(70) || got["cache_valid_time"] != "300" {
		t.Fatalf("exit %d, %v", code, got)
	}
	if !strings.Contains(stderr, "this is the rule as it is stored") {
		t.Errorf("stderr must say it is the stored row: %q", stderr)
	}

	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "show", "--id", "99", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No rule with ID 99 on this account.") {
		t.Errorf("no such rule: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "show", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no --id: exit %d, want 2", code)
	}
}

func TestCdnRulesUpdateValidatesThenSavesAndPrintsTheReceipt(t *testing.T) {
	fake := newCdnFake(t)
	file := cdnRuleFile(t, cdnRuleFileBody)
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true,"message":"Rule is valid."}`)
	fake.on("POST", cdnRulesBase+"/71/update", `{"status":"success","message":"Rule updated.","advanced_management":{"id":71,"expirationPassword":"stored-secret"},`+cdnReceipt+`}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Rule 71 saved.") || !strings.Contains(stdout, "cdnctl cdn status --since 2026-12-25T10:00:00.125+03:00") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if strings.Contains(stdout, "Apply Changes") {
		t.Errorf("the stale Apply Changes sentence is back: %s", stdout)
	}
	// The dry run is that of an update: it names the rule.
	if body := fake.body("POST", cdnRulesBase+"/validate"); body["id"] != float64(71) || body["path_regex"] != "/static/" {
		t.Errorf("validate body: %v", body)
	}
	// The save carries the file as it is: no id, and no confirm_uncovered without the flag.
	body := fake.body("POST", cdnRulesBase+"/71/update")
	if _, sent := body["confirm_uncovered"]; sent || body["id"] != nil || body["path_regex"] != "/static/" {
		t.Errorf("update body: %v", body)
	}

	// --format json: one object; the stored row is reduced to its id.
	stdout, _, code, _ = cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["saved_at"] == nil || strings.Contains(stdout, "stored-secret") {
		t.Errorf("json: exit %d, %s", code, stdout)
	}
}

func TestCdnRulesUpdateSendsConfirmUncoveredOnlyWithTheFlag(t *testing.T) {
	fake := newCdnFake(t)
	file := cdnRuleFile(t, cdnRuleFileBody)
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/70/update", cdnRuleAsks)

	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "70", "--file", file, "--account", "acct-uuid")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{"Not saved: with this change no rule would serve these domains any more.", "  www.example.com (http, https)", "--confirm-uncovered"} {
		if !strings.Contains(message, want) {
			t.Errorf("message lacks %q:\n%s", want, message)
		}
	}
	if calls := fake.sent("POST", cdnRulesBase+"/70/update"); len(calls) != 1 || calls[0].Body["confirm_uncovered"] != nil {
		t.Errorf("without the flag: %+v", calls)
	}

	fake.reset()
	fake.on("POST", cdnRulesBase+"/70/update", cdnRuleAsks, `{"status":"success","advanced_management":{"id":70},`+cdnReceipt+`}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "70", "--file", file, "--confirm-uncovered", "--account", "acct-uuid")
	calls := fake.sent("POST", cdnRulesBase+"/70/update")
	if code != 0 || len(calls) != 2 || calls[0].Body["confirm_uncovered"] != nil || calls[1].Body["confirm_uncovered"] != "cov-1" || calls[1].Body["path_regex"] != "/static/" {
		t.Fatalf("with the flag: exit %d, %+v", code, calls)
	}
	if !strings.Contains(stdout, "Rule 70 saved.") {
		t.Errorf("stdout: %q", stdout)
	}
}

func TestCdnRulesSaveRefusalsExitOneFieldByField(t *testing.T) {
	fake := newCdnFake(t)
	file := cdnRuleFile(t, cdnRuleFileBody)

	// Rejected by the dry run: the fields, and no save is sent.
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"error","valid":false,"message":"The data is invalid.","errors":{"path_regex":["This path is used by another rule."],"type":["The type field is required."]}}`)
	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid")
	if code != 1 || message != "Rule was rejected:\n  path_regex: This path is used by another rule.\n  type: The type field is required." {
		t.Errorf("rejected: exit %d, %q", code, message)
	}
	if len(fake.sent("POST", cdnRulesBase+"/71/update")) != 0 {
		t.Errorf("a rejected rule was sent to the save")
	}

	// The save itself refuses with HTTP 200 status error and errors{}.
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/store", `{"status":"error","message":"This path is used by another rule.","errors":{"path_regex":["This path is used by another rule."]}}`)
	_, _, code, message = cdnRun(t, "cdn", "advanced-rules", "create", "--file", file, "--account", "acct-uuid")
	if code != 1 || message != "Rule was not saved: This path is used by another rule.\n  path_regex: This path is used by another rule." {
		t.Errorf("store refusal: exit %d, %q", code, message)
	}

	// A viewer: the dry run answers 403 before any verdict.
	fake.on("POST", cdnRulesBase+"/validate", cdnAnswer(403, cdnReadOnly403))
	_, _, code, message = cdnRun(t, "cdn", "advanced-rules", "create", "--file", file, "--account", "acct-uuid")
	if code != 1 || message != "The rule could not be checked: Your role is read-only; this action is not permitted." {
		t.Errorf("403: exit %d, %q", code, message)
	}

	// Stored, but its publish did not start (HTTP 500 with saved: true): exit 1, and it says the rule is saved.
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/71/update", cdnAnswer(500, `{"status":"error","message":"The deploy could not be started.","saved":true,"error_code":"deploy_not_started","saved_at":"x","deploy":{"queued":false,"reason":"pipeline_unreachable"}}`))
	stdout, _, code, message := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid")
	if code != 1 || !strings.Contains(stdout, "Rule saved.") || !strings.Contains(message, "It is saved, but publishing could not start.") {
		t.Errorf("saved, not published: exit %d, stdout %q, %q", code, stdout, message)
	}

	// A file that is not JSON: exit 2, nothing sent.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "advanced-rules", "create", "--file", cdnRuleFile(t, "{not json"), "--account", "acct-uuid")
	if code != 2 || fake.log() != "" {
		t.Errorf("bad JSON: exit %d, calls %q", code, fake.log())
	}
}

func TestCdnRulesCreateSavesWithTheReceiptAndWaits(t *testing.T) {
	fake := newCdnFake(t)
	file := cdnRuleFile(t, cdnRuleFileBody)
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/store", `{"status":"success","advanced_management":{"id":72},`+cdnReceipt+`}`)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"live","covers":true}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "create", "--file", file, "--wait", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Rule 72 saved.") || !strings.Contains(stdout, "Live at the edge.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if body := fake.body("POST", cdnRulesBase+"/validate"); body["id"] != nil {
		t.Errorf("a create's dry run names no rule: %v", body)
	}

	// validate alone writes nothing.
	fake.reset()
	_, stderr, code, _ := cdnRun(t, "cdn", "advanced-rules", "validate", "--file", file, "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stderr, "Rule is valid") || fake.log() != "POST "+cdnRulesBase+"/validate" {
		t.Errorf("validate: exit %d, %q, calls %s", code, stderr, fake.log())
	}
}

func TestCdnRulesDeleteNeedsYesAndConfirmsTheLastRuleOfADomain(t *testing.T) {
	code, hit := runArgsExpectExit(t, []string{"cdn", "advanced-rules", "delete", "--id", "70", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnFake(t)
	const route = cdnRulesBase + "/70/destroy"
	fake.on("GET", route, `{"status":"success","message":"Rule deleted.",`+cdnReceipt+`}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "delete", "--id", "70", "--yes", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Rule 70 deleted.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if calls := fake.sent("GET", route); len(calls) != 1 || calls[0].Query != "" {
		t.Errorf("calls: %+v", calls)
	}

	// The last rule of a domain: refused with the names, sent again with the token only with the flag.
	fake.reset()
	fake.on("GET", route, cdnRuleAsks)
	_, _, code, message := cdnRun(t, "cdn", "advanced-rules", "delete", "--id", "70", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Not deleted: this is the last rule that serves these domains.") || !strings.Contains(message, "www.example.com") || len(fake.sent("GET", route)) != 1 {
		t.Errorf("asks: exit %d, %q", code, message)
	}
	fake.reset()
	fake.on("GET", route, cdnRuleAsks, `{"status":"success",`+cdnReceipt+`}`)
	_, _, code, _ = cdnRun(t, "cdn", "advanced-rules", "delete", "--id", "70", "--yes", "--confirm-uncovered", "--account", "acct-uuid")
	if calls := fake.sent("GET", route); code != 0 || len(calls) != 2 || calls[0].Query != "" || calls[1].Query != "confirm_uncovered=cov-1" {
		t.Errorf("confirmed: exit %d, %+v", code, calls)
	}

	fake.on("GET", route, `{"status":"error","message":"Rule not found."}`)
	_, _, code, message = cdnRun(t, "cdn", "advanced-rules", "delete", "--id", "70", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The rule was not deleted: Rule not found." {
		t.Errorf("not found: exit %d, %q", code, message)
	}
}

func TestCdnRulesOptions(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase+"/get_server_domain_names", `{"status":"success","cnames":[{"id":11,"domain":"example.com"},{"id":12,"domain":"img.example.com"}]}`)
	fake.on("GET", cdnRulesBase+"/get_container_apps_for_origin", `{"status":"success","apps":[{"uuid":"app-1","name":"shop","slug":"shop","status":"running"}]}`)
	fake.on("GET", cdnRulesBase+"/get_presets", `{"status":"success","presets":["Static files","WordPress"]}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "advanced-rules", "options", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"server_domain_names:        example.com, img.example.com", "origin_container_app_uuid:  app-1 (shop)", "cache_presets:              Static files, WordPress"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	queries := ""
	for _, call := range fake.sent("GET", cdnRulesBase+"/get_presets") {
		queries += call.Query + " "
	}
	if queries != "type=cache type=security " {
		t.Errorf("preset queries: %q", queries)
	}

	stdout, _, _, _ = cdnRun(t, "cdn", "advanced-rules", "options", "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, stdout)
	if names, _ := got["server_domain_names"].([]any); len(names) != 2 || names[0] != "example.com" {
		t.Errorf("json: %v", got)
	}
}

func TestCdnRulesMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase+"/71/edit", `{"status":"success","id":71,"rule_type":"default","rule":`+cdnRuleFileBody+`,"masked":[]}`)
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/71/update", `{"status":"success","advanced_management":{"id":71},`+cdnReceipt+`}`)
	fake.on("GET", cdnRulesBase+"/71/destroy", `{"status":"success",`+cdnReceipt+`}`)
	const rule = `{"type":["http2"],"path_regex":"/static/","server_domain_names":["img.example.com"]}`

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "rule_show", `{"account":"acct-uuid","id":71}`),
		mcpCallLine(3, "rule_save", `{"account":"acct-uuid","id":71,"rule":`+rule+`}`),
		mcpCallLine(4, "rule_delete", `{"account":"acct-uuid","id":"71"}`),
		mcpCallLine(5, "rule_validate", `{"account":"acct-uuid","id":71,"rule":`+rule+`}`),
		mcpCallLine(6, "rule_save", `{"account":"acct-uuid","id":71,"rule":`+rule+`,"confirm":true}`),
		mcpCallLine(7, "rule_delete", `{"account":"acct-uuid","id":"71","confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"rules_list", "rule_show", "rule_options", "rule_validate", "rule_save", "rule_delete"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"path_regex": "/static/"`) {
		t.Errorf("rule_show: isError %v, %s", isError, text)
	}
	for _, i := range []int{2, 3} {
		if text, isError := mcpText(t, answers[i]); !isError || !strings.Contains(text, "confirm") {
			t.Errorf("answer %d without confirm: isError %v, %s", i+1, isError, text)
		}
	}
	if text, isError := mcpText(t, answers[4]); isError || !strings.Contains(text, "Rule is valid") {
		t.Errorf("rule_validate: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[5]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("rule_save: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[6]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("rule_delete: isError %v, %s", isError, text)
	}
	if got := fake.log(); got != "GET "+cdnRulesBase+"/71/edit, POST "+cdnRulesBase+"/validate, POST "+cdnRulesBase+"/validate, POST "+cdnRulesBase+"/71/update, GET "+cdnRulesBase+"/71/destroy" {
		t.Errorf("calls: %s", got)
	}
	if body := fake.body("POST", cdnRulesBase+"/71/update"); body["path_regex"] != "/static/" {
		t.Errorf("update body: %v", body)
	}
}
