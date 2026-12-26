package main

import (
	"strings"
	"testing"
)

const (
	cdnOriginShowPath   = "/api/accounts/pull-cdn/acct-uuid/show"
	cdnOriginUpdatePath = "/api/accounts/pull-cdn/acct-uuid/update"
	cdnOriginCheckPath  = "/api/accounts/origin_check"
	// The show answer is the whole account row: fields that are not the
	// origin's must never be printed.
	cdnOriginStored = `{"status":"success","account":{"id":3,"uuid":"acct-uuid","server_name":"internal-name.example.net","ftp_password":"hunter2-internal",
 "cache_origin_address":"origin.example.com","cache_origin_http_port":8080,"cache_origin_https_port":8443,"cache_origin_host_header":"www.example.com",
 "cache_origin_file_path":"/site/","only_protocol":"https","timeout":45,"cdn_method_type":"pull-cdn"},
 "origin_dns":[{"host":"origin.example.com","source":"origin","status":"ok","confirmed":false,"message":null}]}`
	cdnOriginSaved = `{"status":"success","saved":true,"message":"Update successful.","warnings":[],"origin_dns":{"status":"ok","host":"origin.example.com"}}`
	cdnOriginOK    = `{"status":"success","valid":true,"dns":{"status":"ok","host":"new.example.com","addresses":["203.0.113.10","203.0.113.11"]},"warnings":[]}`
	cdnOriginLoop  = `{"status":"warning","valid":true,"dns":{"status":"points_to_cdn","host":"www.example.com","addresses":["198.51.100.7"]},"warnings":[{"key":"origin.dns.points_to_cdn","status":"points_to_cdn","message":"The origin name www.example.com points to the CDN itself (198.51.100.7), so the CDN would fetch your content from itself in a loop."}]}`
)

func TestCdnOriginShowPrintsOnlyTheOriginFields(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, cdnOriginStored)

	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "show", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"origin.example.com", "8080", "8443", "www.example.com", "/site/", "always HTTPS", "45 seconds"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	jsonOut, _, _, _ := cdnRun(t, "cdn", "origin", "show", "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, jsonOut)
	if origin := childMap(got, "origin"); origin["cache_origin_address"] != "origin.example.com" || origin["timeout"] != float64(45) || len(origin) != len(cdnOriginFields) {
		t.Errorf("json origin: %v", got)
	}
	for name, out := range map[string]string{"table": stdout, "json": jsonOut} {
		if strings.Contains(out, "hunter2") || strings.Contains(out, "internal-name") {
			t.Errorf("%s prints account fields that are not the origin's:\n%s", name, out)
		}
	}

	// Stored defaults read as sentences; a DNS problem is a warning line.
	fake.on("GET", cdnOriginShowPath, `{"status":"success","account":{"cache_origin_address":"origin.example.com","cache_origin_http_port":80,"cache_origin_https_port":443,"cache_origin_host_header":null,"cache_origin_file_path":"/","only_protocol":null,"timeout":60},
 "origin_dns":[{"host":"origin.example.com","status":"nxdomain","message":"The origin name origin.example.com does not exist in DNS."}]}`)
	stdout, _, _, _ = cdnRun(t, "cdn", "origin", "show", "--account", "acct-uuid")
	for _, want := range []string{"the visitor's (the domain that was asked for)", "the visitor's (HTTP to the HTTP port", "Warning: The origin name origin.example.com does not exist in DNS."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// The API answers an account it cannot find with status warning.
	fake.on("GET", cdnOriginShowPath, `{"status":"warning","message":"Account not found."}`)
	_, _, code, message := cdnRun(t, "cdn", "origin", "show", "--account", "acct-uuid")
	if code != 1 || message != "The origin could not be read: Account not found." {
		t.Errorf("not found: exit %d, %q", code, message)
	}
}

func TestCdnOriginSetKeepsTheFieldsNoFlagNamed(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, cdnOriginStored)
	fake.on("POST", cdnOriginUpdatePath, cdnOriginSaved)

	// Only the timeout: everything else goes back as stored, and an unchanged address is not checked again.
	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "set", "--timeout", "90", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Origin saved: origin.example.com (HTTP port 8080, HTTPS port 8443).") || !strings.Contains(stdout, "It is being published") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("POST", cdnOriginUpdatePath)
	want := map[string]any{
		"cache_origin_address": "origin.example.com", "cache_origin_http_port": float64(8080), "cache_origin_https_port": float64(8443),
		"cache_origin_host_header": "www.example.com", "cache_origin_file_path": "/site/", "only_https": true, "only_http": false, "timeout": float64(90),
	}
	for key, value := range want {
		if body[key] != value {
			t.Errorf("%s = %v, want %v", key, body[key], value)
		}
	}
	if len(body) != len(want) {
		t.Errorf("body has other fields: %v", body)
	}
	if len(fake.sent("GET", cdnOriginCheckPath)) != 0 {
		t.Errorf("an unchanged address was checked")
	}

	// Each flag changes its own field.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "origin", "set", "--keep-host-header", "--both-protocols", "--http-port", "80", "--path", "/", "--account", "acct-uuid")
	body = fake.body("POST", cdnOriginUpdatePath)
	if _, sent := body["cache_origin_host_header"]; code != 0 || !sent || body["cache_origin_host_header"] != nil {
		t.Errorf("--keep-host-header must send null: exit %d, %v", code, body)
	}
	if body["only_https"] != false || body["only_http"] != false || body["cache_origin_http_port"] != float64(80) || body["cache_origin_https_port"] != float64(8443) || body["cache_origin_file_path"] != "/" || body["timeout"] != float64(45) {
		t.Errorf("body: %v", body)
	}

	// What cannot be read is exit 2 before any request.
	fake.reset()
	for _, argv := range [][]string{
		{"cdn", "origin", "set", "--account", "acct-uuid"},
		{"cdn", "origin", "set", "--path", "site", "--account", "acct-uuid"},
		{"cdn", "origin", "set", "--https-only", "--http-only", "--account", "acct-uuid"},
		{"cdn", "origin", "set", "--host-header", "a.example.com", "--keep-host-header", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
	if _, _, code, _ := cdnRun(t, "cdn", "origin", "set", "--http-port", "70000", "--account", "acct-uuid"); code != 2 || len(fake.sent("POST", cdnOriginUpdatePath)) != 0 {
		t.Errorf("a bad port: exit %d", code)
	}
}

func TestCdnOriginSetChecksANewAddressBeforeItSaves(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, cdnOriginStored)
	fake.on("POST", cdnOriginUpdatePath, cdnOriginSaved)
	fake.on("GET", cdnOriginCheckPath, cdnOriginOK)

	_, _, code, _ := cdnRun(t, "cdn", "origin", "set", "--address", "new.example.com", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if checks := fake.sent("GET", cdnOriginCheckPath); len(checks) != 1 || checks[0].Query != "origin=new.example.com" {
		t.Errorf("check: %+v", checks)
	}
	if log := fake.log(); log != "GET "+cdnOriginShowPath+", GET "+cdnOriginCheckPath+", POST "+cdnOriginUpdatePath {
		t.Errorf("order: %s", log)
	}
	if body := fake.body("POST", cdnOriginUpdatePath); body["cache_origin_address"] != "new.example.com" || body["cache_origin_http_port"] != float64(8080) {
		t.Errorf("body: %v", body)
	}

	// An address the API will not take (422): its sentence, exit 1, no save.
	fake.reset()
	fake.on("GET", cdnOriginCheckPath, cdnAnswer(422, `{"status":"error","valid":false,"message":"The origin must be a host name or an IP address.","errors":{"origin":["The origin must be a host name or an IP address."]}}`))
	_, _, code, message := cdnRun(t, "cdn", "origin", "set", "--address", "http://bad", "--account", "acct-uuid")
	if code != 1 || message != "http://bad cannot be used as an origin: The origin must be a host name or an IP address." || len(fake.sent("POST", cdnOriginUpdatePath)) != 0 {
		t.Errorf("422: exit %d, %q, calls %s", code, message, fake.log())
	}

	// An address that points back to the CDN: not saved without --force.
	fake.reset()
	fake.on("GET", cdnOriginCheckPath, cdnOriginLoop)
	_, _, code, message = cdnRun(t, "cdn", "origin", "set", "--address", "www.example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Not saved: The origin name www.example.com points to the CDN itself") || !strings.Contains(message, "--force") || len(fake.sent("POST", cdnOriginUpdatePath)) != 0 {
		t.Errorf("loop: exit %d, %q, calls %s", code, message, fake.log())
	}

	// With --force it is saved; the save's own warning is printed and the exit is 0.
	fake.reset()
	fake.on("POST", cdnOriginUpdatePath, `{"status":"warning","saved":true,"message":"Update successful. The origin name www.example.com points to the CDN itself.","warnings":[{"status":"points_to_cdn","message":"The origin name www.example.com points to the CDN itself."}],"origin_dns":{"status":"points_to_cdn","host":"www.example.com"}}`)
	stdout, stderr, code, _ := cdnRun(t, "cdn", "origin", "set", "--address", "www.example.com", "--force", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Origin saved: www.example.com") || !strings.Contains(stderr, "Warning: The origin name www.example.com points to the CDN itself.") {
		t.Errorf("--force: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestCdnOriginSetRefusalsAndWait(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, cdnOriginStored)

	// HTTP 200, status error, errors{}: field by field, exit 1.
	fake.on("POST", cdnOriginUpdatePath, `{"status":"error","message":"The host header is not valid.","errors":{"cache_origin_host_header":["The host header is not valid."]}}`)
	_, _, code, message := cdnRun(t, "cdn", "origin", "set", "--host-header", "bad;header", "--account", "acct-uuid")
	if code != 1 || message != "The origin was not changed: The host header is not valid.\n  cache_origin_host_header: The host header is not valid." {
		t.Errorf("errors: exit %d, %q", code, message)
	}
	// status warning without saved (the account is not found) is a refusal too.
	fake.on("POST", cdnOriginUpdatePath, `{"status":"warning","message":"Account not found."}`)
	if _, _, code, _ := cdnRun(t, "cdn", "origin", "set", "--timeout", "30", "--account", "acct-uuid"); code != 1 {
		t.Errorf("warning without saved: exit %d, want 1", code)
	}
	fake.on("POST", cdnOriginUpdatePath, cdnAnswer(403, cdnReadOnly403))
	_, _, code, message = cdnRun(t, "cdn", "origin", "set", "--timeout", "30", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Your role is read-only") {
		t.Errorf("403: exit %d, %q", code, message)
	}

	// --wait: the save has no receipt, so the mark is read before it and the
	// deploy that read the account after it is the one that counts.
	fake.reset()
	fake.on("POST", cdnOriginUpdatePath, cdnOriginSaved)
	fake.on("GET", cdnStatusPath,
		`{"status":"success","state":"live","covers":true,"config_read_at":"2026-12-25T09:00:00+03:00"}`,
		`{"status":"success","state":"live","covers":true,"config_read_at":"2026-12-25T10:00:00+03:00"}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "set", "--https-port", "443", "--wait", "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["saved"] != true || childMap(got, "edge")["state"] != "live" {
		t.Fatalf("exit %d, %v", code, got)
	}
	if log := fake.log(); log != "GET "+cdnOriginShowPath+", GET "+cdnStatusPath+", POST "+cdnOriginUpdatePath+", GET "+cdnStatusPath {
		t.Errorf("order: %s", log)
	}
}

func TestCdnOriginSetOnAnAccountWithoutAnOrigin(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, `{"status":"success","account":{"cache_origin_address":null,"cache_origin_http_port":null,"cache_origin_https_port":null,"cache_origin_host_header":null,"cache_origin_file_path":null,"only_protocol":null,"timeout":null},"origin_dns":[]}`)
	fake.on("GET", cdnOriginCheckPath, cdnOriginOK)
	fake.on("POST", cdnOriginUpdatePath, cdnOriginSaved)

	stdout, _, _, _ := cdnRun(t, "cdn", "origin", "show", "--account", "acct-uuid")
	if !strings.Contains(stdout, "This account has no origin yet.") {
		t.Errorf("show: %q", stdout)
	}
	_, _, code, message := cdnRun(t, "cdn", "origin", "set", "--timeout", "30", "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "--address is required") {
		t.Errorf("no address: exit %d, %q", code, message)
	}
	// The first origin gets the usual defaults for what no flag named.
	_, _, code, _ = cdnRun(t, "cdn", "origin", "set", "--address", "new.example.com", "--account", "acct-uuid")
	body := fake.body("POST", cdnOriginUpdatePath)
	if code != 0 || body["cache_origin_http_port"] != float64(80) || body["cache_origin_https_port"] != float64(443) || body["cache_origin_file_path"] != "/" || body["timeout"] != float64(60) || body["cache_origin_host_header"] != nil {
		t.Errorf("defaults: exit %d, %v", code, body)
	}
}

func TestCdnOriginCheck(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginCheckPath, cdnOriginOK)
	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "check", "--address", "new.example.com")
	if code != 0 || !strings.Contains(stdout, "new.example.com can be used as an origin: it resolves to 203.0.113.10, 203.0.113.11.") {
		t.Errorf("ok: exit %d, %q", code, stdout)
	}

	fake.on("GET", cdnOriginCheckPath, cdnOriginLoop)
	_, _, code, message := cdnRun(t, "cdn", "origin", "check", "--address", "www.example.com")
	if code != 1 || !strings.Contains(message, "points to the CDN itself") {
		t.Errorf("loop: exit %d, %q", code, message)
	}
	stdout, _, code, _ = cdnRun(t, "cdn", "origin", "check", "--address", "www.example.com", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["valid"] != true || len(arrayMap(got["warnings"])) != 1 {
		t.Errorf("loop json: exit %d, %v", code, got)
	}

	fake.on("GET", cdnOriginCheckPath, cdnAnswer(429, `{"message":"Too Many Attempts."}`))
	_, _, code, message = cdnRun(t, "cdn", "origin", "check", "--address", "new.example.com")
	if code != 1 || message != "The origin could not be checked: Too Many Attempts." {
		t.Errorf("429: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "origin", "check"); code != 2 {
		t.Errorf("no --address: exit %d, want 2", code)
	}
}

func TestCdnOriginMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginShowPath, cdnOriginStored)
	fake.on("GET", cdnOriginCheckPath, cdnOriginOK)
	fake.on("POST", cdnOriginUpdatePath, cdnOriginSaved)

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "origin_show", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "origin_check", `{"address":"new.example.com"}`),
		mcpCallLine(4, "origin_set", `{"account":"acct-uuid","timeout":90}`),
		mcpCallLine(5, "origin_set", `{"account":"acct-uuid","timeout":90,"protocol":"both","confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"origin_show", "origin_check", "origin_set"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"cache_origin_address": "origin.example.com"`) || strings.Contains(text, "hunter2") {
		t.Errorf("origin_show: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, `"valid": true`) {
		t.Errorf("origin_check: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("origin_set without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[4]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("origin_set: isError %v, %s", isError, text)
	}
	if body := fake.body("POST", cdnOriginUpdatePath); body["timeout"] != float64(90) || body["only_https"] != false || body["cache_origin_address"] != "origin.example.com" {
		t.Errorf("body: %v", body)
	}
}
