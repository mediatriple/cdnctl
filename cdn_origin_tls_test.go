package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cdnOriginTlsPath = "/api/accounts/acct-uuid/origin-tls"

// cdnOriginTlsState is the answer of show with the fields the commands read.
func cdnOriginTlsState(clientCert string, verify bool, extra string) string {
	v := "false"
	if verify {
		v = "true"
	}
	return `{"status":"success","account_uuid":"acct-uuid","origin_tls":{"available":true,"reasons":[],"client_cert":"` + clientCert + `","verify":` + v + `,"verify_ca":"system","verify_name":null,
 "edge":{"client_cert":"off","verify":false,"verify_ca":null},"pending":{"cert":false,"ca":false},"pin_cn":"edge-pull.example.net","ca_bundle_url":"https://www.example.net/origin-pull-ca.pem"}` + extra + `}`
}

func TestCdnOriginTlsShow(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginTlsPath, cdnOriginTlsState("shared", true, ""))
	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "tls", "show", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"shared (at the edge now: off)", "on (at the edge now: off)", "system", "edge-pull.example.net", "https://www.example.net/origin-pull-ca.pem"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "origin", "tls", "show", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); childMap(got, "origin_tls")["client_cert"] != "shared" {
		t.Errorf("json: %v", got)
	}

	// The feature is switched off: the panel's 404 page, not JSON.
	fake.on("GET", cdnOriginTlsPath, cdnAnswer(404, `<!DOCTYPE html><html><body>Not Found</body></html>`))
	for _, argv := range [][]string{
		{"cdn", "origin", "tls", "show", "--account", "acct-uuid"},
		{"cdn", "origin", "tls", "set", "--verify", "on", "--account", "acct-uuid"},
	} {
		_, _, code, message := cdnRun(t, argv...)
		if code != 1 || message != "This feature is not available on this installation." {
			t.Errorf("%v with the feature off: exit %d, %q", argv, code, message)
		}
	}
	// A 404 the controller wrote is the account's, not the feature's.
	fake.on("GET", cdnOriginTlsPath, cdnAnswer(404, `{"status":"error","error_code":"account_not_found","message":"Account not found."}`))
	_, _, code, message := cdnRun(t, "cdn", "origin", "tls", "show", "--account", "acct-uuid")
	if code != 1 || message != "The origin TLS settings could not be read: Account not found." {
		t.Errorf("account 404: exit %d, %q", code, message)
	}
}

func TestCdnOriginTlsSetKeepsWhatNoFlagNamed(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnOriginTlsPath, cdnOriginTlsState("shared", false, ""))
	fake.on("PUT", cdnOriginTlsPath, cdnOriginTlsState("shared", true, `,"deployed":true`))

	// Only --verify: the client certificate stays shared (the PUT reads a missing field as off).
	stdout, _, code, _ := cdnRun(t, "cdn", "origin", "tls", "set", "--verify", "on", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Origin TLS saved: client certificate shared, origin certificate check on.") || !strings.Contains(stdout, "It is being published") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("PUT", cdnOriginTlsPath)
	if body["client_cert"] != "shared" || body["verify"] != true || body["verify_ca"] != "system" {
		t.Errorf("body: %v", body)
	}
	if _, sent := body["custom_ca_pem"]; sent {
		t.Errorf("custom_ca_pem sent without --ca-file: the stored CA would be replaced")
	}

	// --ca-file sends the bundle and means a custom CA.
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "origin", "tls", "set", "--verify", "on", "--ca-file", ca, "--verify-name", "Origin.Example.com", "--account", "acct-uuid")
	body = fake.body("PUT", cdnOriginTlsPath)
	if code != 0 || body["verify_ca"] != "custom" || body["verify_name"] != "origin.example.com" || !strings.Contains(strval(body["custom_ca_pem"]), "BEGIN CERTIFICATE") {
		t.Errorf("--ca-file: exit %d, %v", code, body)
	}

	// Nothing changed at the edge / waiting for the certificate on the edges.
	fake.on("PUT", cdnOriginTlsPath, cdnOriginTlsState("shared", false, `,"deployed":false`))
	stdout, _, code, _ = cdnRun(t, "cdn", "origin", "tls", "set", "--verify", "off", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Nothing changed at the edge") {
		t.Errorf("unchanged: exit %d, %q", code, stdout)
	}
	fake.on("PUT", cdnOriginTlsPath, `{"status":"success","deployed":false,"origin_tls":{"client_cert":"account","verify":false,"pending":{"cert":true,"ca":false}}}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "origin", "tls", "set", "--client-cert", "account", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "It takes effect when the certificate is ready on every edge") {
		t.Errorf("pending: exit %d, %q", code, stdout)
	}

	// The API's refusal (422 with a code and a sentence).
	fake.on("PUT", cdnOriginTlsPath, cdnAnswer(422, `{"status":"error","error_code":"origin_tls_needs_paid_plan","message":"The shared client certificate needs a paid plan."}`))
	_, _, code, message := cdnRun(t, "cdn", "origin", "tls", "set", "--client-cert", "shared", "--account", "acct-uuid")
	if code != 1 || message != "The origin TLS settings were not changed: The shared client certificate needs a paid plan." {
		t.Errorf("422: exit %d, %q", code, message)
	}

	// What cannot be read is exit 2 before any request.
	fake.reset()
	for _, argv := range [][]string{
		{"cdn", "origin", "tls", "set", "--account", "acct-uuid"},
		{"cdn", "origin", "tls", "set", "--client-cert", "on", "--account", "acct-uuid"},
		{"cdn", "origin", "tls", "set", "--verify", "yes", "--account", "acct-uuid"},
		{"cdn", "origin", "tls", "set", "--verify-ca", "mine", "--account", "acct-uuid"},
		{"cdn", "origin", "tls", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
}
