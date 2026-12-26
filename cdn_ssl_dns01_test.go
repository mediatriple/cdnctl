package main

import (
	"strings"
	"testing"
)

const cdnDns01Base = "/api/certificates/acct-uuid/dns01"

// cdnDns01Challenge is one request in the given state, as format() sends it.
func cdnDns01Answer(status string) string {
	return `{"challenge":{"id":4,"domain":"example.com","sans":["example.com","www.example.com"],"txt_record_name":"_acme-challenge.example.com","txt_record_value":"tok-1",
 "txt_records":[{"name":"_acme-challenge.example.com","value":"tok-1"},{"name":"_acme-challenge.www.example.com","value":"tok-2"}],
 "status":"` + status + `","error_message":null,"cert_expires_at":"2027-03-25 10:00:00"}}`
}

func TestCdnSslDns01StartPrintsTheRecords(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnDns01Base+"/status", `{"challenge":null}`)
	// init answers the request itself, not wrapped.
	fake.on("POST", cdnDns01Base+"/init", `{"id":4,"domain":"example.com","sans":["example.com","www.example.com"],"txt_records":[{"name":"_acme-challenge.example.com","value":"tok-1"},{"name":"_acme-challenge.www.example.com","value":"tok-2"}],"status":"PENDING"}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "Example.com", "--san", "www.example.com", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	for _, want := range []string{"A certificate request for example.com, www.example.com is open.", "_acme-challenge.example.com", "tok-1", "_acme-challenge.www.example.com", "tok-2", "cdnctl cdn ssl dns01 finish --domain example.com"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	body := fake.body("POST", cdnDns01Base+"/init")
	if body["domain"] != "example.com" || strings.Join(toStringSlice(body["sans"].([]any)), " ") != "example.com www.example.com" {
		t.Errorf("init body: %v", body)
	}
	if calls := fake.sent("GET", cdnDns01Base+"/status"); len(calls) != 1 || calls[0].Query != "domain=example.com" {
		t.Errorf("status call: %+v", calls)
	}

	// Without --san the API picks the names: no sans in the body.
	fake.reset()
	cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "example.com", "--account", "acct-uuid")
	if _, sent := fake.body("POST", cdnDns01Base+"/init")["sans"]; sent {
		t.Errorf("sans sent without --san")
	}

	// An open request is not replaced (its TXT values would change) unless --force.
	fake.reset()
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("PENDING"))
	stdout, _, code, _ = cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "is already open (PENDING)") || !strings.Contains(stdout, "tok-2") || len(fake.sent("POST", cdnDns01Base+"/init")) != 0 {
		t.Errorf("open request: exit %d, calls %s\n%s", code, fake.log(), stdout)
	}
	cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "example.com", "--force", "--account", "acct-uuid")
	if len(fake.sent("POST", cdnDns01Base+"/init")) != 1 {
		t.Errorf("--force did not start a new request: %s", fake.log())
	}

	// These routes refuse with {error} and an HTTP status.
	fake.on("GET", cdnDns01Base+"/status", `{"challenge":null}`)
	fake.on("POST", cdnDns01Base+"/init", cdnAnswer(500, `{"error":"The certificate authority refused the order: too many certificates."}`))
	_, _, code, message := cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || message != "The certificate request was not started: The certificate authority refused the order: too many certificates." {
		t.Errorf("500: exit %d, %q", code, message)
	}
	fake.on("POST", cdnDns01Base+"/init", cdnAnswer(403, cdnReadOnly403))
	_, _, code, message = cdnRun(t, "cdn", "ssl", "dns01", "start", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Your role is read-only") {
		t.Errorf("403: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "ssl", "dns01", "start", "--account", "acct-uuid"); code != 2 {
		t.Errorf("no --domain: exit %d, want 2", code)
	}
}

func TestCdnSslDns01Status(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("VALIDATING"))
	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "dns01", "status", "--domain", "example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Certificate request for example.com, www.example.com: the certificate authority is checking the records") {
		t.Errorf("exit %d: %q", code, stdout)
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "ssl", "dns01", "status", "--domain", "example.com", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); childMap(got, "challenge")["status"] != "VALIDATING" {
		t.Errorf("json: %v", got)
	}
	fake.on("GET", cdnDns01Base+"/status", `{"challenge":null}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "ssl", "dns01", "status", "--domain", "example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "No certificate request is open for example.com.") {
		t.Errorf("none: exit %d, %q", code, stdout)
	}
}

func TestCdnSslDns01FinishDoesTheStepsThatAreLeft(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("PENDING"))
	fake.on("POST", cdnDns01Base+"/check-propagation", `{"propagated":true,"challenge":`+cdnDns01Answer("DNS_READY")[13:])
	fake.on("POST", cdnDns01Base+"/validate", `{"status":"VALIDATING","challenge":`+cdnDns01Answer("VALIDATING")[13:])
	fake.on("GET", cdnDns01Base+"/poll",
		`{"validation_status":"pending","challenge":`+cdnDns01Answer("VALIDATING")[13:],
		`{"validation_status":"validated","challenge":`+cdnDns01Answer("VALIDATED")[13:])
	fake.on("POST", cdnDns01Base+"/finalize", cdnDns01Answer("ISSUED"))
	fake.on("POST", cdnDns01Base+"/deploy", cdnDns01Answer("DEPLOYED"))

	stdout, _, code, _ := cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "The certificate for example.com, www.example.com is installed") || !strings.Contains(stdout, "2027-03-25 10:00:00") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	want := "GET " + cdnDns01Base + "/status, POST " + cdnDns01Base + "/check-propagation, POST " + cdnDns01Base + "/validate, GET " + cdnDns01Base + "/poll, GET " + cdnDns01Base + "/poll, POST " + cdnDns01Base + "/finalize, POST " + cdnDns01Base + "/deploy"
	if got := fake.log(); got != want {
		t.Errorf("steps:\n got %s\nwant %s", got, want)
	}
	if body := fake.body("POST", cdnDns01Base+"/validate"); body["domain"] != "example.com" {
		t.Errorf("validate body: %v", body)
	}
	if polls := fake.sent("GET", cdnDns01Base+"/poll"); polls[0].Query != "domain=example.com" {
		t.Errorf("poll query: %+v", polls)
	}

	// Run again on a request that is already issued: only the step that is left.
	fake.reset()
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("ISSUED"))
	stdout, _, code, _ = cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["finished"] != true || fake.log() != "GET "+cdnDns01Base+"/status, POST "+cdnDns01Base+"/deploy" {
		t.Errorf("re-run: exit %d, %v, calls %s", code, got, fake.log())
	}
}

func TestCdnSslDns01FinishStopsWithTheStepThatFailed(t *testing.T) {
	fake := newCdnFake(t)

	// The records are not in DNS yet: they are printed again, exit 1, nothing else is asked.
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("PENDING"))
	fake.on("POST", cdnDns01Base+"/check-propagation", `{"propagated":false,"challenge":`+cdnDns01Answer("PENDING")[13:])
	stdout, _, code, message := cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "These TXT records are not visible in DNS yet.") || !strings.Contains(stdout, "tok-1") || len(fake.sent("POST", cdnDns01Base+"/validate")) != 0 {
		t.Errorf("not propagated: exit %d, %q\n%s", code, message, stdout)
	}

	// A step the API refuses is named.
	fake.reset()
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("VALIDATED"))
	fake.on("POST", cdnDns01Base+"/finalize", cdnAnswer(500, `{"error":"Order is not ready."}`))
	_, _, code, message = cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || message != "The certificate request stopped at step finalize: Order is not ready." {
		t.Errorf("finalize: exit %d, %q", code, message)
	}

	// The certificate authority said no.
	fake.reset()
	fake.on("GET", cdnDns01Base+"/status", cdnDns01Answer("VALIDATING"))
	fake.on("GET", cdnDns01Base+"/poll", `{"validation_status":"failed","challenge":{"status":"FAILED","error_message":"Incorrect TXT record found","sans":["example.com"]}}`)
	_, _, code, message = cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "The certificate request failed: Incorrect TXT record found.") {
		t.Errorf("failed: exit %d, %q", code, message)
	}

	// It keeps answering "pending": the wait ends at --timeout (the fake clock moves 10 s a look).
	fake.reset()
	fake.on("GET", cdnDns01Base+"/poll", `{"validation_status":"pending","challenge":`+cdnDns01Answer("VALIDATING")[13:])
	_, _, code, message = cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--timeout", "30", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "did not answer within 30 seconds") {
		t.Errorf("timeout: exit %d, %q", code, message)
	}
	if polls := len(fake.sent("GET", cdnDns01Base+"/poll")); polls < 2 || polls > 6 {
		t.Errorf("polls: %d", polls)
	}

	// Nothing open.
	fake.reset()
	fake.on("GET", cdnDns01Base+"/status", `{"challenge":null}`)
	_, _, code, message = cdnRun(t, "cdn", "ssl", "dns01", "finish", "--domain", "example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No certificate request is open for example.com.") {
		t.Errorf("none: exit %d, %q", code, message)
	}
}
