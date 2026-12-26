package main

import (
	"strings"
	"testing"
)

const (
	cdnDestPath    = "/api/accounts/acct-uuid/hostname_destinations"
	cdnDestState   = `"source":{"kind":"origin","detail":"origin.example.com"},"hostnames":[{"host":"shop.example.com","to":"app-1","now":{"kind":"app","detail":"shop"},"waits_for":"ssl","has_rule":true,"is_origin":false},{"host":"www.example.com","to":"source","now":{"kind":"origin","detail":"origin.example.com"},"waits_for":null,"has_rule":true,"is_origin":false}],"apps":[{"uuid":"app-1","name":"shop","status":"running","public_subdomain":"shop-1"}]`
	cdnDestPreview = `{"status":"success","preview":{"changes":[{"host":"www.example.com","to":"app-1","now":{"kind":"origin","detail":"origin.example.com"},"after":{"kind":"app","detail":"shop"},"waits_for":null,"rules_out_of_use":2,"needs_rule":false,"blocked":null}],"rules":[],"blocked":false,"token":"dest-tok"}}`
)

func TestCdnDomainsDestinations(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnDestPath, `{"status":"success","enabled":true,`+cdnDestState+`}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "destinations", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	for _, want := range []string{"SERVED FROM", "shop.example.com", "app (shop)", "its certificate", "origin server (origin.example.com)", "Apps a domain can be routed to:", "app-1  shop  running"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "domains", "destinations", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); got["enabled"] != true {
		t.Errorf("json: %s", stdout)
	}
	// Routing per domain is switched off on the installation.
	fake.on("GET", cdnDestPath, `{"status":"success","enabled":false}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "destinations", "--account", "acct-uuid")
	if code != 1 || message != "This feature is not available on this installation." {
		t.Errorf("switched off: exit %d, %q", code, message)
	}
}

func TestCdnDomainsRoute(t *testing.T) {
	// No --yes: exit 2 before any request.
	code, hit := runArgsExpectExit(t, []string{"cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}
	fake := newCdnFake(t)
	fake.on("POST", cdnDestPath+"/preview", cdnDestPreview)
	fake.on("POST", cdnDestPath, `{"status":"success","message":"Saved.","saved_at":"2026-12-25T10:00:00+00:00","deploy":{"queued":true},`+cdnDestState+`}`)

	// --dry-run: the preview and nothing else.
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--dry-run", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "www.example.com: now origin server (origin.example.com), after the change app (shop).") ||
		!strings.Contains(stdout, "2 delivery rules of this domain stop being used") || !strings.Contains(stdout, "Dry run: nothing was changed.") {
		t.Fatalf("dry run: exit %d\n%s", code, stdout)
	}
	if len(fake.sent("POST", cdnDestPath)) != 0 {
		t.Errorf("a dry run saved: %s", fake.log())
	}

	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "route", "WWW.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "www.example.com is now routed to app (shop).") || !strings.Contains(stdout, "It is being published") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if body := fake.body("POST", cdnDestPath+"/preview"); len(anySlice(body["changes"])) != 1 {
		t.Errorf("preview body: %v", body)
	}
	body := fake.body("POST", cdnDestPath)
	change, _ := anySlice(body["changes"])[0].(map[string]any)
	if body["confirm_token"] != "dest-tok" || change["host"] != "www.example.com" || change["to"] != "app-1" || body["rules"] != nil {
		t.Errorf("body: %v", body)
	}
	// --json: one object, without the whole state repeated.
	jsonOut, _, _, _ := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, jsonOut); got["to"] != "app-1" || got["hostnames"] != nil {
		t.Errorf("json: %s", jsonOut)
	}

	// Saved but waiting for DNS or the certificate: the API's sentence, no receipt.
	fake.on("POST", cdnDestPath, `{"status":"success","message":"Saved. It goes live when the certificate is ready.","saved_at":null,"deploy":{"queued":false}}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "It goes live when the certificate is ready.") || strings.Contains(stdout, "publishing could not start") {
		t.Errorf("waiting: exit %d, %q", code, stdout)
	}
	// The account changed since the preview, and a busy account.
	fake.on("POST", cdnDestPath, `{"status":"confirm","message":"Check again.","preview":{}}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "something changed on the account since the preview") {
		t.Errorf("confirm: exit %d, %q", code, message)
	}
	fake.on("POST", cdnDestPath, cdnAnswer(409, `{"status":"error","message":"Another change is running. Try again shortly."}`))
	_, _, code, message = cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The domain was not routed: Another change is running. Try again shortly." {
		t.Errorf("busy: exit %d, %q", code, message)
	}
	for _, to := range []string{"", "app:", "shop", "source"} {
		if _, _, code, _ := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", to, "--yes", "--account", "acct-uuid"); code != 2 {
			t.Errorf("--to %q: exit %d, want 2", to, code)
		}
	}
}

func TestCdnDomainsRouteBackNeedsARule(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("POST", cdnDestPath+"/preview", `{"status":"success","preview":{"changes":[{"host":"shop.example.com","to":"source","now":{"kind":"app","detail":"shop"},"after":{"kind":"origin","detail":"origin.example.com"},"waits_for":null,"rules_out_of_use":0,"needs_rule":true,"blocked":null}],"rules":[{"id":7,"domains":["www.example.com","example.com"]}],"blocked":false,"token":"back-tok"}}`)
	fake.on("POST", cdnDestPath, `{"status":"success","message":"Saved.","saved_at":"2026-12-25T10:00:00+00:00","deploy":{"queued":true}}`)

	_, _, code, message := cdnRun(t, "cdn", "domains", "route", "shop.example.com", "--to", "cdn", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Name the rule that takes it with --rule <id>:") || !strings.Contains(message, "7  www.example.com, example.com") {
		t.Errorf("exit %d, %q", code, message)
	}
	if len(fake.sent("POST", cdnDestPath)) != 0 {
		t.Errorf("saved without a rule: %s", fake.log())
	}
	_, _, code, _ = cdnRun(t, "cdn", "domains", "route", "shop.example.com", "--to", "cdn", "--rule", "7", "--yes", "--account", "acct-uuid")
	body := fake.body("POST", cdnDestPath)
	rules, _ := body["rules"].(map[string]any)
	change, _ := anySlice(body["changes"])[0].(map[string]any)
	if code != 0 || change["to"] != "source" || cdnID(rules["shop.example.com"]) != "7" || body["confirm_token"] != "back-tok" {
		t.Errorf("exit %d, body %v", code, body)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "domains", "route", "shop.example.com", "--to", "cdn", "--rule", "seven", "--yes", "--account", "acct-uuid"); code != 2 {
		t.Errorf("--rule seven: exit %d, want 2", code)
	}

	// The app is stopped: nothing is saved.
	fake.reset()
	fake.on("POST", cdnDestPath+"/preview", `{"status":"success","preview":{"changes":[{"host":"www.example.com","to":"app-1","now":{"kind":"origin","detail":"o"},"after":{"kind":"app","detail":"shop"},"needs_rule":false,"blocked":"app_not_running"}],"rules":[],"blocked":true,"token":null}}`)
	_, _, code, message = cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "the app is not running") || len(fake.sent("POST", cdnDestPath)) != 0 {
		t.Errorf("blocked: exit %d, %q, %s", code, message, fake.log())
	}
	// Nothing to change.
	fake.on("POST", cdnDestPath+"/preview", `{"status":"success","preview":{"changes":[],"rules":[],"blocked":false,"token":null}}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "cdn", "--yes", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "www.example.com is already served from there: nothing to change.") {
		t.Errorf("no change: exit %d, %q", code, stdout)
	}
}

func TestCdnDomainsVerifyRoute(t *testing.T) {
	fake := newCdnFake(t)
	const route = cdnDestPath + "/verify"
	fake.on("POST", route, `{"status":"success","results":{"www.example.com":{"state":"verified","status":200,"expected":null,"reason":null},"shop.example.com":{"state":"skipped","status":null,"expected":null,"reason":null}}}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "verify-route", "WWW.example.com", "shop.example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "the edge answers with the destination's content") || !strings.Contains(stdout, "not checked yet: DNS or the certificate is not ready") {
		t.Errorf("exit %d: %s", code, stdout)
	}
	if hosts := anySlice(fake.body("POST", route)["hosts"]); len(hosts) != 2 || hosts[0] != "www.example.com" {
		t.Errorf("hosts: %v", hosts)
	}
	fake.on("POST", route, `{"status":"success","results":{"www.example.com":{"state":"differs","status":200,"expected":404,"reason":null}}}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "verify-route", "www.example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(stdout, "the edge answers differently from the destination") {
		t.Errorf("differs: exit %d, %q", code, stdout)
	}
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "verify-route", "www.example.com", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["results"] == nil {
		t.Errorf("json: exit %d, %s", code, stdout)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "domains", "verify-route", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no domain: exit %d, want 2", code)
	}
}

func TestCdnDomainDestinationsMcpTool(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnDestPath, `{"status":"success","enabled":true,`+cdnDestState+`}`)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "domain_destinations", `{"account":"acct-uuid"}`),
	)
	names := cdnMcpNames(answers[0])
	if !strings.Contains(names, " domain_destinations ") || strings.Contains(names, " domain_route ") {
		t.Errorf("tools: %s", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"public_subdomain": "shop-1"`) {
		t.Errorf("domain_destinations: isError %v, %s", isError, text)
	}
	if got := fake.log(); got != "GET "+cdnDestPath {
		t.Errorf("calls: %s", got)
	}
}
