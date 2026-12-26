package main

import (
	"strings"
	"testing"
)

// `cdnctl cert show|renew|delete` against /api/accounts/{uuid}/origin-certs.

const (
	certExtraBase = "/api/accounts/acct-uuid/origin-certs"
	certExtraList = `{"status":"success","certificates":[
 {"id":7,"names":["example.com","*.example.com"],"status":"active","not_after":"2027-03-01T12:00:00+00:00","days_left":66},
 {"id":9,"names":["shop.example.net"],"status":"renewal_failed","not_after":"2027-01-10T00:00:00+00:00","days_left":16}]}`
	certExtraOne = `{"status":"success","certificate":{"id":7,"names":["example.com","*.example.com"],"status":"active","not_after":"2027-03-01T12:00:00+00:00","days_left":66,
 "fingerprint_sha256":"ab12cd","renews_from":"2027-01-30T12:00:00+00:00","next_attempt_at":null,"last_downloaded_at":"2026-12-24T03:10:00+00:00",
 "last_error":{"code":"dns_not_delegated","message":"The nameservers of the domain do not point here."}}}`
)

func TestCertShowPrintsOneCertificate(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", certExtraBase, certExtraList)
	fake.on("GET", certExtraBase+"/7", certExtraOne)

	// By domain: the id comes from the list.
	stdout, _, code, _ := cdnRun(t, "cert", "show", "--domain", "Example.com", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	for _, want := range []string{"example.com, *.example.com", "active", "2027-03-01 12:00", "66", "2027-01-30", "ab12cd", "Certificate 7: The nameservers of the domain do not point here. (dns_not_delegated)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if log := fake.log(); log != "GET "+certExtraBase+", GET "+certExtraBase+"/7" {
		t.Errorf("calls: %s", log)
	}

	// By id: no list call; --json is the API's answer as one object.
	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cert", "show", "--id", "7", "--account", "acct-uuid", "--json")
	got := oneJSONObject(t, stdout)
	if code != 0 || childMap(got, "certificate")["fingerprint_sha256"] != "ab12cd" || got["_http_status"] != nil || fake.log() != "GET "+certExtraBase+"/7" {
		t.Errorf("--id --json: exit %d, %v, calls %s", code, got, fake.log())
	}

	fake.on("GET", certExtraBase+"/8", cdnAnswer(404, `{"status":"error","code":"certificate_not_found","message":"Certificate not found."}`))
	_, _, code, message := cdnRun(t, "cert", "show", "--id", "8", "--account", "acct-uuid")
	if code != 1 || message != "Could not read certificate 8: Certificate not found. (certificate_not_found)" {
		t.Errorf("404: exit %d, %q", code, message)
	}
	_, _, code, message = cdnRun(t, "cert", "show", "--domain", "nope.example.org", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "This account has no certificate for nope.example.org.") {
		t.Errorf("no match: exit %d, %q", code, message)
	}
	for _, argv := range [][]string{
		{"cert", "show", "--account", "acct-uuid"},
		{"cert", "show", "--id", "7", "--domain", "example.com", "--account", "acct-uuid"},
		{"cert", "show", "--id", "x", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
}

func TestCertRenewSaysWhenItIsNotDue(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", certExtraBase, certExtraList)
	fake.on("POST", certExtraBase+"/9/renew", cdnAnswer(202, `{"status":"success","certificate":{"id":9,"names":["shop.example.net"],"status":"renewing"}}`))

	stdout, _, code, _ := cdnRun(t, "cert", "renew", "--domain", "shop.example.net", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate 9 is being issued again.") || !strings.Contains(stdout, "`cdnctl cert pull`") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if len(fake.sent("POST", certExtraBase+"/9/renew")) != 1 {
		t.Errorf("calls: %s", fake.log())
	}

	fake.on("POST", certExtraBase+"/7/renew", cdnAnswer(409, `{"status":"error","code":"renewal_not_due","message":"This certificate is renewed automatically 30 days before it expires.","days":30}`))
	_, _, code, message := cdnRun(t, "cert", "renew", "--id", "7", "--account", "acct-uuid")
	if code != 1 || message != "Certificate 7 was not renewed: This certificate is renewed automatically 30 days before it expires. (renewal_not_due)" {
		t.Errorf("not due: exit %d, %q", code, message)
	}
	fake.on("POST", certExtraBase+"/7/renew", cdnAnswer(403, `{"status":"error","code":"role_forbidden","message":"Your role cannot do this."}`))
	if _, _, code, _ := cdnRun(t, "cert", "renew", "--id", "7", "--account", "acct-uuid"); code != 1 {
		t.Errorf("403: exit %d, want 1", code)
	}
}

func TestCertShowAndRenewWorkWithACertificateToken(t *testing.T) {
	fake := newCdnFake(t)
	fake.token = "cdnctl_acme_abcdef"
	t.Setenv("CDN_ACCESS_TOKEN", fake.token)
	// The certificate token reaches these routes on its own surface.
	const base = "/api/acme-token/accounts/acct-uuid/origin-certs"
	fake.on("GET", base+"/7", certExtraOne)
	fake.on("POST", base+"/7/renew", cdnAnswer(202, `{"status":"success","certificate":{"id":7}}`))

	if _, _, code, message := cdnRun(t, "cert", "show", "--id", "7", "--account", "acct-uuid"); code != 0 {
		t.Errorf("show: exit %d, %q", code, message)
	}
	if _, _, code, message := cdnRun(t, "cert", "renew", "--id", "7", "--account", "acct-uuid"); code != 0 {
		t.Errorf("renew: exit %d, %q", code, message)
	}

	// delete is not on that surface: a sentence, exit 2, nothing sent.
	fake.reset()
	_, _, code, message := cdnRun(t, "cert", "delete", "--id", "7", "--yes", "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "Deleting a certificate needs a login session") || !strings.Contains(message, "`cdnctl login`") || fake.log() != "" {
		t.Errorf("delete with a certificate token: exit %d, %q, calls %q", code, message, fake.log())
	}
}

func TestCertDeleteNeedsYes(t *testing.T) {
	code, hit := runArgsExpectExit(t, []string{"cert", "delete", "--id", "7", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnFake(t)
	fake.on("GET", certExtraBase, certExtraList)
	fake.on("DELETE", certExtraBase+"/7", `{"status":"success","id":7,"deleted":true}`)
	// --yes before the domain: it is a switch and does not swallow the next word.
	stdout, _, code, _ := cdnRun(t, "cert", "delete", "--yes", "--domain", "example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate 7 deleted.") || len(fake.sent("DELETE", certExtraBase+"/7")) != 1 {
		t.Fatalf("exit %d: %s (calls %s)", code, stdout, fake.log())
	}
	stdout, _, _, _ = cdnRun(t, "cert", "delete", "--id", "7", "--yes", "--account", "acct-uuid", "--json")
	if got := oneJSONObject(t, stdout); got["deleted"] != true {
		t.Errorf("json: %v", got)
	}

	fake.on("DELETE", certExtraBase+"/7", cdnAnswer(403, `{"status":"error","code":"role_forbidden","message":"Your role cannot do this."}`))
	_, _, code, message := cdnRun(t, "cert", "delete", "--id", "7", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "Certificate 7 was not deleted: Your role cannot do this. (role_forbidden)" {
		t.Errorf("403: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cert", "nope"); code != 2 {
		t.Errorf("unknown verb: exit %d, want 2", code)
	}
}

func TestCertRenewMcpTool(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("POST", certExtraBase+"/9/renew", cdnAnswer(202, `{"status":"success","certificate":{"id":9,"status":"renewing"}}`))
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "cert_renew", `{"account":"acct-uuid","id":"9"}`),
		mcpCallLine(3, "cert_renew", `{"account":"acct-uuid","id":"9","confirm":true}`),
		mcpCallLine(4, "cert_renew", `{"account":"acct-uuid","confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	if !strings.Contains(names, " cert_renew ") {
		t.Errorf("tools/list lacks cert_renew")
	}
	// Deleting an origin certificate is not offered to an assistant.
	if strings.Contains(names, " cert_delete ") {
		t.Errorf("cert_delete is listed")
	}
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("cert_renew: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, "id or domain") {
		t.Errorf("neither id nor domain must be an error: isError %v, %s", isError, text)
	}
	if got := fake.log(); got != "POST "+certExtraBase+"/9/renew" {
		t.Errorf("calls: %s", got)
	}
}
