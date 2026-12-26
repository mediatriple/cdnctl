package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	cdnSslBase = "/api/certificates/acct-uuid"
	// The list as the API sends it, with a key that must never come out (the
	// API hides it today; the scrub is what the CLI itself promises).
	cdnSslRowsAnswer = `{"status":"success","certificates":[
 {"id":7,"subdomain":"www.example.com","name":"2026","ssl_crt":"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----","ssl_key":"-----BEGIN PRIVATE KEY-----\nSECRETKEY\n-----END PRIVATE KEY-----","record_type":"wildcard","actual_record_type":"wildcard","dns_names":["*.example.com","example.com"],"expire_time":"2027-03-01 12:00:00","uuid":"cert-uuid-7","create_type":"manual","mapped_domains":[{"id":11,"domain":"example.com"},{"id":12,"domain":"img.example.com"}]},
 {"id":8,"subdomain":"shop.example.net","name":null,"record_type":"standard","dns_names":["shop.example.net"],"expire_time":"2027-01-15 00:00:00","uuid":"cert-uuid-8","create_type":"auto","mapped_domains":[]}
],"auto_ssl_requests":[]}`
	cdnTestCert = "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n"
	cdnTestKey  = "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYMATERIAL\n-----END PRIVATE KEY-----\n"
)

// cdnPemFiles writes a certificate file and a key file and returns their paths.
func cdnPemFiles(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if err := os.WriteFile(cert, []byte(cdnTestCert), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte(cdnTestKey), 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestCdnSslListAndShowNeverPrintAKey(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnSslBase, cdnSslRowsAnswer)

	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "list", "--account", "acct-uuid")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != 0 || len(lines) != 3 {
		t.Fatalf("exit %d:\n%s", code, stdout)
	}
	for i, want := range [][]string{
		{"ID", "NAME", "HOST", "TYPE", "EXPIRES", "USED BY"},
		{"7", "2026", "www.example.com", "uploaded", "2027-03-01", "example.com,img.example.com"},
		{"8", "shop.example.net", "automatic", "2027-01-15"},
	} {
		for _, cell := range want {
			if !strings.Contains(lines[i], cell) {
				t.Errorf("line %d lacks %q: %s", i, cell, lines[i])
			}
		}
	}

	shown, _, code, _ := cdnRun(t, "cdn", "ssl", "show", "--id", "7", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(shown, "*.example.com, example.com") || !strings.Contains(shown, "2027-03-01 12:00:00") || !strings.Contains(shown, "wildcard") {
		t.Errorf("show: exit %d\n%s", code, shown)
	}
	listJSON, _, _, _ := cdnRun(t, "cdn", "ssl", "list", "--account", "acct-uuid", "--format", "json")
	showJSON, _, _, _ := cdnRun(t, "cdn", "ssl", "show", "--id", "7", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, showJSON); childMap(got, "certificate")["uuid"] != "cert-uuid-7" {
		t.Errorf("show json: %v", got)
	}
	oneJSONObject(t, listJSON)
	for name, out := range map[string]string{"list": stdout, "show": shown, "list json": listJSON, "show json": showJSON} {
		if strings.Contains(out, "SECRETKEY") || strings.Contains(out, "ssl_key") || strings.Contains(out, "PRIVATE KEY") {
			t.Errorf("%s printed a private key:\n%s", name, out)
		}
	}

	_, _, code, message := cdnRun(t, "cdn", "ssl", "show", "--id", "99", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No certificate with ID 99 on this account.") {
		t.Errorf("no such certificate: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "ssl", "show", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no --id: exit %d, want 2", code)
	}
}

func TestCdnSslUploadSendsTheFilesAndNeverPrintsTheKey(t *testing.T) {
	fake := newCdnFake(t)
	cert, key := cdnPemFiles(t)
	const route = cdnSslBase + "/store"
	// The API's model hides ssl_key; this answer carries one anyway.
	fake.on("POST", route, `{"status":"success","message":"Certificate added.","certificate":{"id":9,"subdomain":"www.example.com","ssl_crt":"-----BEGIN CERTIFICATE-----\nLEAF","ssl_key":"-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYMATERIAL","uuid":"new-uuid"},"mapped_hostnames":["www.example.com","example.com"]}`)

	stdout, stderr, code, _ := cdnRun(t, "cdn", "ssl", "upload", "--host", "WWW.example.com", "--cert", cert, "--key", key, "--name", "2027", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate 9 uploaded for www.example.com.") || !strings.Contains(stdout, "It now serves: www.example.com, example.com.") || !strings.Contains(stdout, "It is being published") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("POST", route)
	if body["subdomain"] != "www.example.com" || body["name"] != "2027" || body["record_type"] != "standard" ||
		body["ssl_crt"] != strings.TrimSpace(cdnTestCert) || body["ssl_key"] != strings.TrimSpace(cdnTestKey) {
		t.Errorf("body: %v", body)
	}

	jsonOut, jsonErr, code, _ := cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", key, "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, jsonOut); code != 0 || childMap(got, "certificate")["id"] != float64(9) {
		t.Errorf("json: exit %d, %v", code, got)
	}
	for name, out := range map[string]string{"stdout": stdout, "stderr": stderr, "json": jsonOut, "json stderr": jsonErr} {
		if strings.Contains(out, "TOPSECRETKEYMATERIAL") || strings.Contains(out, "ssl_key") {
			t.Errorf("%s carries the private key:\n%s", name, out)
		}
	}

	// No domain took it: the next command is named.
	fake.on("POST", route, `{"status":"success","certificate":{"id":10},"mapped_hostnames":[]}`)
	stdout, _, _, _ = cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", key, "--account", "acct-uuid")
	if !strings.Contains(stdout, "cdnctl cdn domains set-cert <domain> --certificate 10") {
		t.Errorf("stdout: %q", stdout)
	}

	// The API's reason (a code and a sentence), exit 1; the key is not in the message either.
	fake.on("POST", route, `{"status":"error","code":"key","message":"The private key does not belong to this certificate."}`)
	_, _, code, message := cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", key, "--account", "acct-uuid")
	if code != 1 || message != "The certificate was not uploaded: The private key does not belong to this certificate." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
	fake.on("POST", route, `{"status":"error","message":"The given data was invalid.","errors":{"subdomain":["The domain is not valid."]}}`)
	_, _, code, message = cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", key, "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "\n  subdomain: The domain is not valid.") {
		t.Errorf("errors: exit %d, %q", code, message)
	}

	// The two files swapped, or a flag missing: exit 2 and nothing is sent.
	fake.reset()
	_, _, code, message = cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", key, "--key", cert, "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "is not a certificate in PEM form") || strings.Contains(message, "TOPSECRET") {
		t.Errorf("swapped: exit %d, %q", code, message)
	}
	_, _, code, message = cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", cert, "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "is not a private key in PEM form") {
		t.Errorf("a certificate as the key: exit %d, %q", code, message)
	}
	for _, argv := range [][]string{
		{"cdn", "ssl", "upload", "--cert", cert, "--key", key, "--account", "acct-uuid"},
		{"cdn", "ssl", "upload", "--host", "www.example.com", "--key", key, "--account", "acct-uuid"},
		{"cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
}

func TestCdnSslReplaceSendsBackWhatIsStored(t *testing.T) {
	fake := newCdnFake(t)
	cert, key := cdnPemFiles(t)
	fake.on("GET", cdnSslBase, cdnSslRowsAnswer)
	fake.on("POST", cdnSslBase+"/7/update", `{"status":"success","message":"Certificate updated.","certificate":{"id":7,"ssl_crt":"x"}}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "replace", "--id", "7", "--cert", cert, "--key", key, "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate 7 replaced.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	// The update route writes subdomain, name, record_type and uuid from the
	// request: each goes back as stored, or the stored value is lost.
	body := fake.body("POST", cdnSslBase+"/7/update")
	if body["subdomain"] != "www.example.com" || body["name"] != "2026" || body["record_type"] != "wildcard" || body["uuid"] != "cert-uuid-7" {
		t.Errorf("stored fields were not sent back: %v", body)
	}
	if body["ssl_crt"] != strings.TrimSpace(cdnTestCert) || body["ssl_key"] != strings.TrimSpace(cdnTestKey) {
		t.Errorf("the new files were not sent: %v", body)
	}

	_, _, code, message := cdnRun(t, "cdn", "ssl", "replace", "--id", "99", "--cert", cert, "--key", key, "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No certificate with ID 99") {
		t.Errorf("no such certificate: exit %d, %q", code, message)
	}
}

func TestCdnSslUploadWaitFollowsTheDeployThatReadTheSave(t *testing.T) {
	fake := newCdnFake(t)
	cert, key := cdnPemFiles(t)
	fake.on("POST", cdnSslBase+"/store", `{"status":"success","certificate":{"id":9},"mapped_hostnames":["www.example.com"]}`)
	// Before the save the last deploy read the account at 09:00; the save's own deploy reads it at 10:00.
	fake.on("GET", cdnStatusPath,
		`{"status":"success","state":"live","covers":true,"config_read_at":"2026-12-25T09:00:00+03:00"}`,
		`{"status":"success","state":"live","covers":true,"config_read_at":"2026-12-25T09:00:00+03:00"}`,
		`{"status":"success","state":"publishing","covers":true,"config_read_at":"2026-12-25T10:00:00+03:00"}`,
		`{"status":"success","state":"live","covers":true,"config_read_at":"2026-12-25T10:00:00+03:00"}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "upload", "--host", "www.example.com", "--cert", cert, "--key", key, "--wait", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Live at the edge.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	log := fake.log()
	if !strings.HasPrefix(log, "GET "+cdnStatusPath+", POST "+cdnSslBase+"/store, GET "+cdnStatusPath) {
		t.Errorf("the mark must be read before the save: %s", log)
	}
	if got := len(fake.sent("GET", cdnStatusPath)); got != 4 {
		t.Errorf("an earlier deploy that is live must not end the wait: %d status reads", got)
	}
}

func TestCdnSslRecreate(t *testing.T) {
	fake := newCdnFake(t)
	const route = cdnSslBase + "/8/recreate-auto-ssl"
	fake.on("POST", route, `{"status":"success","message":"Auto SSL certificate creation queued.","domain":"shop.example.net","type":"standard"}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "recreate", "--id", "8", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "A new automatic certificate was requested for shop.example.net.") {
		t.Errorf("queued: exit %d, %q", code, stdout)
	}

	// Already waiting: the API's sentence, exit 0.
	fake.on("POST", route, `{"status":"info","message":"Auto SSL is already queued for shop.example.net.","domain":"shop.example.net"}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "ssl", "recreate", "--id", "8", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Auto SSL is already queued for shop.example.net.") {
		t.Errorf("info: exit %d, %q", code, stdout)
	}

	// DNS does not point here: nothing was requested, exit 1.
	fake.on("POST", route, `{"status":"warning","message":"Auto SSL cannot be queued until this hostname is redirected to cdn.com.tr.","domain":"shop.example.net"}`)
	_, _, code, message := cdnRun(t, "cdn", "ssl", "recreate", "--id", "8", "--account", "acct-uuid")
	if code != 1 || !strings.HasPrefix(message, "A new certificate was not requested: Auto SSL cannot be queued") {
		t.Errorf("warning: exit %d, %q", code, message)
	}
	fake.on("POST", route, cdnAnswer(403, cdnReadOnly403))
	if _, _, code, _ := cdnRun(t, "cdn", "ssl", "recreate", "--id", "8", "--account", "acct-uuid"); code != 1 {
		t.Errorf("403: exit %d, want 1", code)
	}
}

func TestCdnSslRemoveNeedsYesAndNamesTheDomainsThatUsedIt(t *testing.T) {
	code, hit := runArgsExpectExit(t, []string{"cdn", "ssl", "rm", "--id", "7", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnFake(t)
	fake.on("GET", cdnSslBase, cdnSslRowsAnswer)
	fake.on("GET", cdnSslBase+"/7/destroy", `{"status":"success","message":"Certificate deleted."}`)
	// Domains use it: named, and nothing is deleted without --in-use.
	_, _, code, message := cdnRun(t, "cdn", "ssl", "rm", "--id", "7", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "example.com, img.example.com") || !strings.Contains(message, "--in-use") || len(fake.sent("GET", cdnSslBase+"/7/destroy")) != 0 {
		t.Fatalf("in use: exit %d, %q, calls %s", code, message, fake.log())
	}
	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "rm", "--id", "7", "--yes", "--in-use", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate 7 deleted.") || !strings.Contains(stdout, "It was the certificate of: example.com, img.example.com.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if len(fake.sent("GET", cdnSslBase+"/7/destroy")) != 1 {
		t.Errorf("calls: %s", fake.log())
	}

	stdout, _, _, _ = cdnRun(t, "cdn", "ssl", "rm", "--id", "7", "--yes", "--in-use", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); len(got["was_used_by"].([]any)) != 2 {
		t.Errorf("json: %v", got)
	}

	// A certificate that is not this account's is never asked to be deleted.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "ssl", "rm", "--id", "99", "--yes", "--account", "acct-uuid")
	if code != 1 || fake.log() != "GET "+cdnSslBase {
		t.Errorf("unknown id: exit %d, calls %s", code, fake.log())
	}

	fake.on("GET", cdnSslBase+"/7/destroy", `{"status":"error","message":"Certificate not found."}`)
	_, _, code, message = cdnRun(t, "cdn", "ssl", "rm", "--id", "7", "--yes", "--in-use", "--account", "acct-uuid")
	if code != 1 || message != "The certificate was not deleted: Certificate not found." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
}

func TestCdnSslMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	cert, key := cdnPemFiles(t)
	fake.on("GET", cdnSslBase, cdnSslRowsAnswer)
	fake.on("POST", cdnSslBase+"/store", `{"status":"success","certificate":{"id":9,"ssl_key":"TOPSECRETKEYMATERIAL"},"mapped_hostnames":[]}`)
	fake.on("POST", cdnSslBase+"/8/recreate-auto-ssl", `{"status":"success","domain":"shop.example.net"}`)
	upload := `{"account":"acct-uuid","host":"www.example.com","cert_file":"` + cert + `","key_file":"` + key + `"`

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "ssl_list", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "ssl_upload", upload+`}`),
		mcpCallLine(4, "ssl_recreate", `{"account":"acct-uuid","id":"8"}`),
		mcpCallLine(5, "ssl_upload", upload+`,"confirm":true}`),
		mcpCallLine(6, "ssl_recreate", `{"account":"acct-uuid","id":"8","confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"ssl_list", "ssl_upload", "ssl_recreate"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	// Deleting a certificate is not offered to an assistant.
	if strings.Contains(names, " ssl_delete ") || strings.Contains(names, " ssl_rm ") {
		t.Errorf("a certificate delete tool is listed: %s", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"subdomain": "shop.example.net"`) {
		t.Errorf("ssl_list: isError %v, %s", isError, text)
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
	for i, answer := range answers[1:] {
		if text, _ := mcpText(t, answer); strings.Contains(text, "SECRETKEY") || strings.Contains(text, "ssl_key") {
			t.Errorf("answer %d carries a private key: %s", i+2, text)
		}
	}
	if got := fake.log(); got != "GET "+cdnSslBase+", POST "+cdnSslBase+"/store, POST "+cdnSslBase+"/8/recreate-auto-ssl" {
		t.Errorf("calls: %s", got)
	}
}
