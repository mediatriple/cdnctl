package main

import (
	"strings"
	"testing"
)

const (
	cdnRedirectsBase = "/api/advanced_managements/acct-uuid"
	cdnRedirectsRows = `{"status":"success","redirects":[
 {"id":5,"requests":["old.example.com","legacy.example.com"],"requests_types":["http","https"],"target":"https://www.example.com","maintain_protocol":false,"include_subpaths":false},
 {"id":6,"requests":["example.org"],"requests_types":["http"],"target":"www.example.org","maintain_protocol":true,"include_subpaths":true}
]}`
)

func TestCdnRedirectsList(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRedirectsBase+"/get_redirects", cdnRedirectsRows)

	stdout, _, code, _ := cdnRun(t, "cdn", "redirects", "list", "--account", "acct-uuid")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != 0 || len(lines) != 3 {
		t.Fatalf("exit %d:\n%s", code, stdout)
	}
	for i, want := range [][]string{
		{"ID", "FROM", "PROTOCOLS", "TO"},
		{"5", "old.example.com,legacy.example.com", "http,https", "https://www.example.com"},
		{"6", "example.org", "http", "www.example.org (same protocol)"},
	} {
		for _, cell := range want {
			if !strings.Contains(lines[i], cell) {
				t.Errorf("line %d lacks %q: %s", i, cell, lines[i])
			}
		}
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "redirects", "list", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); len(arrayMap(got["redirects"])) != 2 {
		t.Errorf("json: %v", got)
	}

	fake.on("GET", cdnRedirectsBase+"/get_redirects", `{"status":"success","redirects":[]}`)
	stdout, _, _, _ = cdnRun(t, "cdn", "redirects", "list", "--account", "acct-uuid")
	if !strings.Contains(stdout, "This account has no redirects.") {
		t.Errorf("empty: %q", stdout)
	}
}

func TestCdnRedirectsAddSendsTheBodyTheAPIStores(t *testing.T) {
	fake := newCdnFake(t)
	const route = cdnRedirectsBase + "/add_redirect"
	fake.on("POST", route, `{"status":"success","message":"Rule added.",`+cdnReceipt+`}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "redirects", "add", "--host", "Old.example.com", "--host", "legacy.example.com,old.example.com", "--to", "https://WWW.example.com/", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Redirect saved: old.example.com, legacy.example.com now goes to https://www.example.com.") || !strings.Contains(stdout, "It is being published") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("POST", route)
	if got := strings.Join(toStringSlice(body["requests"].([]any)), " "); got != "old.example.com legacy.example.com" {
		t.Errorf("requests: %q", got)
	}
	if got := strings.Join(toStringSlice(body["requests_types"].([]any)), " "); got != "http https" {
		t.Errorf("requests_types default to both: %q", got)
	}
	if body["target"] != "https://www.example.com" || body["maintain_protocol"] != false || body["include_subpaths"] != true {
		t.Errorf("body: %v", body)
	}

	// A bare domain keeps the visitor's protocol; --protocol narrows the requests.
	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cdn", "redirects", "add", "--host", "example.org", "--to", "www.example.org", "--protocol", "http", "--account", "acct-uuid")
	body = fake.body("POST", route)
	if code != 0 || body["target"] != "www.example.org" || body["maintain_protocol"] != true || len(body["requests_types"].([]any)) != 1 {
		t.Errorf("bare target: exit %d, %v", code, body)
	}
	if !strings.Contains(stdout, "over the protocol the visitor used") {
		t.Errorf("stdout: %q", stdout)
	}

	// What the edge cannot use is refused here, before any request.
	fake.reset()
	for _, argv := range [][]string{
		{"cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com/new", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com:8443", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com", "--keep-protocol", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "example.org", "--to", "example.com", "--no-keep-protocol", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com", "--protocol", "ftp", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "not a host", "--to", "https://example.com", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--to", "https://example.com", "--account", "acct-uuid"},
		{"cdn", "redirects", "add", "--host", "example.org", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
	_, _, _, message := cdnRun(t, "cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com/new", "--account", "acct-uuid")
	if !strings.Contains(message, "--to takes a domain") {
		t.Errorf("a path in --to: %q", message)
	}

	// HTTP 200 with status error and errors{}: field by field, exit 1.
	fake.on("POST", route, `{"status":"error","message":"shop.example.net is not a domain of this account.","errors":{"requests":["shop.example.net is not a domain of this account."],"target":["The target sends example.org back to itself."]}}`)
	_, _, code, message = cdnRun(t, "cdn", "redirects", "add", "--host", "shop.example.net", "--to", "https://example.com", "--account", "acct-uuid")
	if code != 1 || message != "The redirect was not added: shop.example.net is not a domain of this account.\n  requests: shop.example.net is not a domain of this account.\n  target: The target sends example.org back to itself." {
		t.Errorf("errors: exit %d, %q", code, message)
	}
	fake.on("POST", route, cdnAnswer(403, cdnReadOnly403))
	_, _, code, message = cdnRun(t, "cdn", "redirects", "add", "--host", "example.org", "--to", "https://example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Your role is read-only") {
		t.Errorf("403: exit %d, %q", code, message)
	}
}

func TestCdnRedirectsUpdateSendsTheStoredRedirectWithWhatTheFlagsChange(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRedirectsBase+"/get_redirects", cdnRedirectsRows)
	fake.on("POST", cdnRedirectsBase+"/update_redirect/5", `{"status":"success",`+cdnReceipt+`}`)
	fake.on("POST", cdnRedirectsBase+"/update_redirect/6", `{"status":"success",`+cdnReceipt+`}`)

	// Only --to: hosts, protocols and include_subpaths go back as stored.
	_, _, code, _ := cdnRun(t, "cdn", "redirects", "update", "--id", "5", "--to", "https://shop.example.com", "--account", "acct-uuid")
	body := fake.body("POST", cdnRedirectsBase+"/update_redirect/5")
	if code != 0 || body["target"] != "https://shop.example.com" || body["maintain_protocol"] != false || body["include_subpaths"] != false {
		t.Fatalf("exit %d, body %v", code, body)
	}
	if got := strings.Join(toStringSlice(body["requests"].([]any)), " "); got != "old.example.com legacy.example.com" {
		t.Errorf("stored hosts were not kept: %q", got)
	}
	if got := strings.Join(toStringSlice(body["requests_types"].([]any)), " "); got != "http https" {
		t.Errorf("stored protocols were not kept: %q", got)
	}

	// Only --protocol: the target and "same protocol" go back as stored.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "redirects", "update", "--id", "6", "--protocol", "http", "--protocol", "https", "--account", "acct-uuid")
	body = fake.body("POST", cdnRedirectsBase+"/update_redirect/6")
	if code != 0 || body["target"] != "www.example.org" || body["maintain_protocol"] != true || body["include_subpaths"] != true || len(body["requests_types"].([]any)) != 2 {
		t.Errorf("--protocol: exit %d, body %v", code, body)
	}

	// --keep-protocol on a target that names one: the protocol is dropped.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "redirects", "update", "--id", "5", "--keep-protocol", "--account", "acct-uuid")
	body = fake.body("POST", cdnRedirectsBase+"/update_redirect/5")
	if code != 0 || body["target"] != "www.example.com" || body["maintain_protocol"] != true {
		t.Errorf("--keep-protocol: exit %d, body %v", code, body)
	}

	// --no-keep-protocol needs a --to that names the protocol.
	fake.reset()
	_, _, code, message := cdnRun(t, "cdn", "redirects", "update", "--id", "6", "--no-keep-protocol", "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "give --to with https:// or http:// in front") || len(fake.sent("POST", cdnRedirectsBase+"/update_redirect/6")) != 0 {
		t.Errorf("--no-keep-protocol: exit %d, %q", code, message)
	}

	// No such redirect, no flag, no id.
	_, _, code, message = cdnRun(t, "cdn", "redirects", "update", "--id", "99", "--to", "https://example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No redirect with ID 99 on this account.") {
		t.Errorf("no such redirect: exit %d, %q", code, message)
	}
	fake.reset()
	_, _, code, message = cdnRun(t, "cdn", "redirects", "update", "--id", "5", "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "Nothing to change") || fake.log() != "" {
		t.Errorf("no flag: exit %d, %q, calls %q", code, message, fake.log())
	}
	if _, _, code, _ := cdnRun(t, "cdn", "redirects", "update", "--to", "https://example.com", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no --id: exit %d, want 2", code)
	}
}

func TestCdnRedirectsRemoveNeedsYes(t *testing.T) {
	code, hit := runArgsExpectExit(t, []string{"cdn", "redirects", "rm", "--id", "5", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnFake(t)
	const route = cdnRedirectsBase + "/delete_redirect/5"
	fake.on("DELETE", route, `{"status":"success","message":"Rule deleted.",`+cdnReceipt+`}`)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"live","covers":true}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "redirects", "rm", "--id", "5", "--yes", "--wait", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Redirect 5 deleted.") || !strings.Contains(stdout, "Live at the edge.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if len(fake.sent("DELETE", route)) != 1 {
		t.Errorf("calls: %s", fake.log())
	}

	fake.on("DELETE", route, `{"status":"error","message":"Rule not found."}`)
	_, _, code, message := cdnRun(t, "cdn", "redirects", "rm", "--id", "5", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The redirect was not deleted: Rule not found." {
		t.Errorf("not found: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "redirects", "rm", "--yes", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no --id: exit %d, want 2", code)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "redirects", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no verb: exit %d, want 2", code)
	}
}

func TestCdnRedirectsMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnRedirectsBase+"/get_redirects", cdnRedirectsRows)
	fake.on("POST", cdnRedirectsBase+"/add_redirect", `{"status":"success",`+cdnReceipt+`}`)
	fake.on("DELETE", cdnRedirectsBase+"/delete_redirect/5", `{"status":"success",`+cdnReceipt+`}`)

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "redirects_list", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "redirect_add", `{"account":"acct-uuid","hosts":["old.example.com"],"to":"https://www.example.com"}`),
		mcpCallLine(4, "redirect_delete", `{"account":"acct-uuid","id":5}`),
		mcpCallLine(5, "redirect_add", `{"account":"acct-uuid","hosts":["old.example.com"],"to":"https://www.example.com","protocols":["https"],"confirm":true}`),
		mcpCallLine(6, "redirect_delete", `{"account":"acct-uuid","id":5,"confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"redirects_list", "redirect_add", "redirect_delete"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"target": "www.example.org"`) {
		t.Errorf("redirects_list: isError %v, %s", isError, text)
	}
	for _, i := range []int{2, 3} {
		if text, isError := mcpText(t, answers[i]); !isError || !strings.Contains(text, "confirm") {
			t.Errorf("answer %d without confirm: isError %v, %s", i+1, isError, text)
		}
	}
	for _, i := range []int{4, 5} {
		if text, isError := mcpText(t, answers[i]); isError || !strings.Contains(text, `"succeeded": true`) {
			t.Errorf("answer %d: isError %v, %s", i+1, isError, text)
		}
	}
	if got := fake.log(); got != "GET "+cdnRedirectsBase+"/get_redirects, POST "+cdnRedirectsBase+"/add_redirect, DELETE "+cdnRedirectsBase+"/delete_redirect/5" {
		t.Errorf("calls: %s", got)
	}
	body := fake.body("POST", cdnRedirectsBase+"/add_redirect")
	if body["target"] != "https://www.example.com" || len(body["requests_types"].([]any)) != 1 {
		t.Errorf("add body: %v", body)
	}
}
