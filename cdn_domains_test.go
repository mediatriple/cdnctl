package main

import (
	"strings"
	"testing"
)

// cdnDomainList is GET /api/cname/{uuid} with the keys the commands read:
// a verified domain with a subdomain no rule serves, and an unverified one.
const cdnDomainList = `{"status":"success","unserved":[12],"can_create_default_rule":true,"account_server_name":"acct-uuid.cdn.example.net","dns_mode":"live","domains":[
 {"id":11,"domain":"example.com","is_verification_required":false,"dns":{"state":"pointed","verdict":"pointed"},
  "certificate_state":{"https":"working","valid_until":"2027-03-01T00:00:00+03:00","automation":"renewing"},"http3":{"https":true,"off":false},
  "subdomains":[{"id":12,"domain":"img.example.com","dns":{"state":"not_pointed","verdict":"not_pointed"},
   "certificate_state":{"https":"not_working","https_reason":"no_certificate","automation":"waiting_dns"},"http3":{"https":false,"off":false}}]},
 {"id":20,"domain":"new.example.org","is_verification_required":true,
  "verification":{"host":"new.example.org","txt":"cdn-site-verification=abc123","meta":"<meta name='cdn-site-verification' content='abc123'>"},
  "dns":{"state":"unknown","verdict":"unknown"},"http3":null,"certificate_creation_status":"PENDING","subdomains":[]}
]}`

const (
	cdnCnameBase   = "/api/cname/acct-uuid"
	cdnReceipt     = `"saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":true}`
	cdnUnchanged   = `"saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":false,"reason":"unchanged"}`
	cdnReadOnly403 = `{"status":"error","error_code":"read_only_role","message":"Your role is read-only; this action is not permitted."}`
)

func newCdnDomainsFake(t *testing.T) *cdnFake {
	t.Helper()
	fake := newCdnFake(t)
	fake.on("GET", cdnCnameBase, cdnDomainList)
	return fake
}

func TestCdnDomainsListIsATableAndOneJSONObject(t *testing.T) {
	fake := newCdnDomainsFake(t)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "list", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 6 {
		t.Fatalf("want a header, three rows and two notes, got:\n%s", stdout)
	}
	for i, want := range [][]string{
		{"ID", "DOMAIN", "DNS", "CERTIFICATE", "HTTP/3", "CNAME TARGET"},
		{"11", "example.com", "pointed to the CDN", "valid until 2027-03-01", "on", "acct-uuid.cdn.example.net"},
		{"12", "img.example.com", "not pointed", "none, waiting for DNS", "-", "acct-uuid.cdn.example.net"},
		{"20", "new.example.org", "not verified", "PENDING", "-", "acct-uuid.cdn.example.net"},
	} {
		for _, cell := range want {
			if !strings.Contains(lines[i], cell) {
				t.Errorf("line %d lacks %q: %s", i, cell, lines[i])
			}
		}
	}
	if !strings.Contains(lines[4], "Not verified: new.example.org.") || !strings.Contains(lines[4], "`cdnctl cdn domains verify <domain>`") {
		t.Errorf("verification note: %s", lines[4])
	}
	if !strings.Contains(lines[5], "No delivery rule serves: img.example.com.") {
		t.Errorf("default rule note: %s", lines[5])
	}
	// list is the live read: no ?dns=stored.
	if calls := fake.sent("GET", cdnCnameBase); len(calls) != 1 || calls[0].Query != "" {
		t.Errorf("list calls: %+v", calls)
	}

	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "list", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || got["account_server_name"] != "acct-uuid.cdn.example.net" || got["_http_status"] != nil {
		t.Errorf("json: exit %d, %v", code, got)
	}

	fake.on("GET", cdnCnameBase, `{"status":"success","domains":[]}`)
	stdout, _, _, _ = cdnRun(t, "cdn", "domains", "list", "--account", "acct-uuid")
	if !strings.Contains(stdout, "This account has no domains yet.") {
		t.Errorf("empty list: %q", stdout)
	}
}

func TestCdnDomainsAddSendsTheDomainAndSaysWhatIsNext(t *testing.T) {
	fake := newCdnDomainsFake(t)
	fake.on("POST", cdnCnameBase+"/domainStore", `{"status":"success","message":"shop.example.net was added.","saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":false,"reason":"awaiting_verification"}}`)
	fake.on("GET", cdnCnameBase+"/getServiceDomain", `{"status":"success","service_domain":"acct-uuid.cdn.example.net"}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "add", "Shop.Example.net.", "--account", "acct-uuid")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("POST", cdnCnameBase+"/domainStore")
	if body["domain"] != "shop.example.net" || body["certificate_creation_status"] != true {
		t.Errorf("body: %v", body)
	}
	for _, want := range []string{
		"Added shop.example.net.",
		"point shop.example.net to acct-uuid.cdn.example.net with a CNAME record",
		"Nothing is published for this domain until it is verified",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "domains", "add", "shop.example.net", "--no-auto-cert", "--account", "acct-uuid")
	if body := fake.body("POST", cdnCnameBase+"/domainStore"); code != 0 || body["certificate_creation_status"] != false {
		t.Errorf("--no-auto-cert: exit %d, body %v", code, body)
	}

	// Not a hostname: exit 2 before any request.
	fake.reset()
	_, _, code, message := cdnRun(t, "cdn", "domains", "add", "not a domain", "--account", "acct-uuid")
	if code != 2 || !strings.Contains(message, "is not a valid domain name") || fake.log() != "" {
		t.Errorf("bad name: exit %d, %q, calls %q", code, message, fake.log())
	}
}

func TestCdnDomainsAddWaitFollowsTheSave(t *testing.T) {
	fake := newCdnDomainsFake(t)
	fake.on("POST", cdnCnameBase+"/domainStore", `{"status":"success",`+cdnReceipt+`}`)
	fake.on("GET", cdnCnameBase+"/getServiceDomain", `{"status":"success","service_domain":"acct-uuid.cdn.example.net"}`)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"publishing","covers":false}`, `{"status":"success","state":"live","covers":true}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "add", "shop.example.net", "--wait", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Live at the edge.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	polls := fake.sent("GET", cdnStatusPath)
	if len(polls) != 2 || polls[0].Query != "since=2026-12-25T10%3A00%3A00.125%2B03%3A00" {
		t.Errorf("polls: %+v", polls)
	}
}

func TestCdnDomainsResolveTheNameToItsID(t *testing.T) {
	fake := newCdnDomainsFake(t)
	fake.on("POST", cdnCnameBase+"/http3", `{"status":"success","host":"example.com","http3":{"off":true},`+cdnReceipt+`}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "http3", "EXAMPLE.com", "off", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "HTTP/3 is off for example.com.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if body := fake.body("POST", cdnCnameBase+"/http3"); body["id"] != float64(11) || body["enabled"] != false {
		t.Errorf("body: %v", body)
	}
	// The id is read from what the API already holds, not from a live DNS check.
	if calls := fake.sent("GET", cdnCnameBase); len(calls) != 1 || calls[0].Query != "dns=stored" {
		t.Errorf("resolution: %+v", calls)
	}

	// A subdomain, and an ID in place of the name.
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "domains", "http3", "img.example.com", "on", "--account", "acct-uuid")
	if body := fake.body("POST", cdnCnameBase+"/http3"); code != 0 || body["id"] != float64(12) || body["enabled"] != true {
		t.Errorf("subdomain: exit %d, body %v", code, body)
	}
	fake.reset()
	_, _, code, _ = cdnRun(t, "cdn", "domains", "http3", "20", "on", "--account", "acct-uuid")
	if body := fake.body("POST", cdnCnameBase+"/http3"); code != 0 || body["id"] != float64(20) {
		t.Errorf("by id: exit %d, body %v", code, body)
	}

	// No such domain: a sentence, exit 1, and no write.
	fake.reset()
	_, _, code, message := cdnRun(t, "cdn", "domains", "http3", "nope.example.com", "off", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "No domain named nope.example.com on this account.") || len(fake.sent("POST", cdnCnameBase+"/http3")) != 0 {
		t.Errorf("no match: exit %d, %q, calls %s", code, message, fake.log())
	}

	// Two rows with one name: the IDs are named, nothing is written.
	fake.on("GET", cdnCnameBase, `{"status":"success","domains":[{"id":1,"domain":"twice.example.com","subdomains":[]},{"id":2,"domain":"twice.example.com","subdomains":[]}]}`)
	fake.reset()
	_, _, code, message = cdnRun(t, "cdn", "domains", "http3", "twice.example.com", "off", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Several domains match twice.example.com (IDs: 1, 2).") || len(fake.sent("POST", cdnCnameBase+"/http3")) != 0 {
		t.Errorf("several: exit %d, %q", code, message)
	}

	// on|off is required and is one of the two.
	for _, argv := range [][]string{
		{"cdn", "domains", "http3", "example.com", "--account", "acct-uuid"},
		{"cdn", "domains", "http3", "example.com", "maybe", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
}

func TestCdnDomainsHTTP3SaysWhenTheFeatureIsOff(t *testing.T) {
	fake := newCdnDomainsFake(t)
	fake.on("POST", cdnCnameBase+"/http3", cdnAnswer(404, `{"status":"error","message":"The HTTP/3 setting is not available yet."}`))
	_, _, code, message := cdnRun(t, "cdn", "domains", "http3", "example.com", "off", "--account", "acct-uuid")
	if code != 1 || message != "This feature is not available on this installation." {
		t.Errorf("feature off: exit %d, %q", code, message)
	}

	// A refusal with fields (HTTP 422) is printed field by field.
	fake.on("POST", cdnCnameBase+"/http3", cdnAnswer(422, `{"status":"error","message":"HTTP/3 can be turned off only for a hostname a rule serves over HTTPS.","errors":{"id":["HTTP/3 can be turned off only for a hostname a rule serves over HTTPS."]}}`))
	_, _, code, message = cdnRun(t, "cdn", "domains", "http3", "example.com", "off", "--account", "acct-uuid")
	if code != 1 || !strings.HasPrefix(message, "The HTTP/3 setting was not changed: HTTP/3 can be turned off only") || !strings.Contains(message, "\n  id: HTTP/3 can be turned off only") {
		t.Errorf("422: exit %d, %q", code, message)
	}
}

func TestCdnDomainsVerifyPrintsTheProofUntilItIsFound(t *testing.T) {
	fake := newCdnDomainsFake(t)
	const route = cdnCnameBase + "/check_verify_domain"
	fake.on("POST", route, `{"status":"error","code":"not_verified","message":"Verification failed","domain":"new.example.org"}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "verify", "new.example.org", "--account", "acct-uuid")
	if code != 1 {
		t.Fatalf("exit %d, want 1 until verified", code)
	}
	if body := fake.body("POST", route); body["cname_id"] != float64(20) {
		t.Errorf("body: %v", body)
	}
	for _, want := range []string{
		"new.example.org is not verified yet.",
		"add a TXT record on new.example.org with the value cdn-site-verification=abc123",
		"<meta name='cdn-site-verification' content='abc123'>",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// The same in JSON: one object that carries the values, still exit 1.
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "verify", "new.example.org", "--account", "acct-uuid", "--format", "json")
	got := oneJSONObject(t, stdout)
	if values, _ := got["verification"].(map[string]any); code != 1 || values["txt"] != "cdn-site-verification=abc123" {
		t.Errorf("json: exit %d, %v", code, got)
	}

	// Found: exit 0, and the receipt says the hostnames are being published.
	fake.on("POST", route, `{"status":"success","code":"verified","message":"Verification successful","domain":"new.example.org","served":1,`+cdnReceipt+`}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "verify", "new.example.org", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "new.example.org is verified.") || !strings.Contains(stdout, "It is being published") {
		t.Errorf("verified: exit %d, %q", code, stdout)
	}

	// Another refusal (the hostname is gone meanwhile) is not "not verified".
	fake.on("POST", route, `{"status":"error","message":"Delivery hostname not found."}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "verify", "new.example.org", "--account", "acct-uuid")
	if code != 1 || message != "The domain could not be checked: Delivery hostname not found." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
}

func TestCdnDomainsVerifyReadsTheValuesWhenTheListHasNone(t *testing.T) {
	fake := newCdnFake(t)
	// A subdomain follows its domain; here the list carries no verification block at all.
	fake.on("GET", cdnCnameBase, `{"status":"success","domains":[{"id":30,"domain":"example.net","is_verification_required":true,"subdomains":[{"id":31,"domain":"a.example.net"}]}]}`)
	fake.on("POST", cdnCnameBase+"/check_verify_domain", `{"status":"error","code":"not_verified","message":"Verification failed","domain":"example.net"}`)
	fake.on("POST", "/api/domain_verification/getVerificationData", `{"status":"success","domain":"example.net","data":{"txt_verification":"cdn-site-verification=zzz","meta_verification":"<meta name='cdn-site-verification' content='zzz'>"}}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "verify", "a.example.net", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(stdout, "add a TXT record on example.net with the value cdn-site-verification=zzz") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if body := fake.body("POST", cdnCnameBase+"/check_verify_domain"); body["cname_id"] != float64(31) {
		t.Errorf("check body: %v", body)
	}
	if body := fake.body("POST", "/api/domain_verification/getVerificationData"); body["account_uuid"] != "acct-uuid" || body["domain"] != "example.net" {
		t.Errorf("values body: %v", body)
	}
}

func TestCdnDomainsRemoveNeedsYesAndNamesTheAppsBeforeItDeletes(t *testing.T) {
	// No --yes: exit 2 before any request.
	code, hit := runArgsExpectExit(t, []string{"cdn", "domains", "rm", "example.com", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnDomainsFake(t)
	const route = cdnCnameBase + "/cnameDelete"
	const asks = `{"status":"confirm","message":"These domains are served by an app right now. Check the list and confirm.","on_apps":[{"host":"example.com","app":"shop"},{"host":"img.example.com","app":"shop"}],"confirm_token":"tok-123"}`
	fake.on("POST", route, asks)

	// The API asks: a refusal that names the apps and the flag.
	_, _, code, message := cdnRun(t, "cdn", "domains", "rm", "example.com", "--yes", "--account", "acct-uuid")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{"Not deleted: an app serves these names right now.", "  example.com -> shop", "  img.example.com -> shop", "--confirm-on-apps"} {
		if !strings.Contains(message, want) {
			t.Errorf("message lacks %q:\n%s", want, message)
		}
	}
	if body := fake.body("POST", route); body["id"] != float64(11) || body["confirm_on_apps"] != nil {
		t.Errorf("first body: %v", body)
	}

	// With the flag the second request carries the token of that list.
	fake.reset()
	fake.on("POST", route, asks, `{"status":"success","message":"Deleted.","cleanup":{"example.com":{},"img.example.com":{}},`+cdnReceipt+`}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "rm", "--yes", "example.com", "--confirm-on-apps", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Deleted example.com.") || !strings.Contains(stdout, "Deleted with it: img.example.com.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	calls := fake.sent("POST", route)
	if len(calls) != 2 || calls[1].Body["confirm_on_apps"] != "tok-123" || calls[1].Body["id"] != float64(11) {
		t.Errorf("calls: %+v", calls)
	}

	// A viewer.
	fake.on("POST", route, cdnAnswer(403, cdnReadOnly403))
	_, _, code, message = cdnRun(t, "cdn", "domains", "rm", "example.com", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The domain was not deleted: Your role is read-only; this action is not permitted." {
		t.Errorf("403: exit %d, %q", code, message)
	}
}

func TestCdnDomainsAddSubdomainSendsTheParentID(t *testing.T) {
	fake := newCdnDomainsFake(t)
	const route = cdnCnameBase + "/addSubdomain"
	fake.on("POST", route, `{"status":"success","message":"Subdomain added.",`+cdnReceipt+`}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "add-subdomain", "--parent", "example.com", "--name", "CDN", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Added cdn.example.com.") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	if body := fake.body("POST", route); body["parent_id"] != float64(11) || body["sub"] != "cdn" || body["certificate_creation_status"] != true {
		t.Errorf("body: %v", body)
	}

	// HTTP 200 with status error and errors{}: field by field, exit 1.
	fake.on("POST", route, `{"status":"error","message":"The given data was invalid.","errors":{"sub":["The sub format is invalid."],"parent_id":["The selected parent id is invalid."]}}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "add-subdomain", "--parent", "example.com", "--name", "x", "--account", "acct-uuid")
	if code != 1 || message != "The subdomain was not added: The given data was invalid.\n  parent_id: The selected parent id is invalid.\n  sub: The sub format is invalid." {
		t.Errorf("errors: exit %d, %q", code, message)
	}

	// A dotted label, or a missing flag: exit 2.
	for _, argv := range [][]string{
		{"cdn", "domains", "add-subdomain", "--parent", "example.com", "--name", "a.b", "--account", "acct-uuid"},
		{"cdn", "domains", "add-subdomain", "--parent", "example.com", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
}

func TestCdnDomainsSetCertSendsOneOfTheTwoChoices(t *testing.T) {
	fake := newCdnDomainsFake(t)
	const route = cdnCnameBase + "/setCertificate"
	fake.on("POST", route, `{"status":"success","message":"Saved.",`+cdnReceipt+`}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "set-cert", "example.com", "--auto", "--account", "acct-uuid")
	if body := fake.body("POST", route); code != 0 || body["cname_id"] != float64(11) || body["auto_cert_create"] != true || body["certificate_id"] != nil {
		t.Errorf("--auto: exit %d, body %v", code, body)
	}
	if !strings.Contains(stdout, "Automatic certificates are on for example.com.") {
		t.Errorf("stdout: %q", stdout)
	}

	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "set-cert", "example.com", "--certificate", "7", "--account", "acct-uuid")
	if body := fake.body("POST", route); code != 0 || body["certificate_id"] != float64(7) || body["auto_cert_create"] != false {
		t.Errorf("--certificate: exit %d, body %v", code, body)
	}
	if !strings.Contains(stdout, "example.com now uses certificate 7.") {
		t.Errorf("stdout: %q", stdout)
	}

	// Neither, both, or an ID that is not a number: exit 2, nothing sent.
	fake.reset()
	for _, argv := range [][]string{
		{"cdn", "domains", "set-cert", "example.com", "--account", "acct-uuid"},
		{"cdn", "domains", "set-cert", "example.com", "--auto", "--certificate", "7", "--account", "acct-uuid"},
		{"cdn", "domains", "set-cert", "example.com", "--certificate", "mine", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}

	// The domain's DNS is not hosted here yet: the refusal says which command comes first.
	fake.on("POST", route, `{"status":"warning","message":"This hostname is not managed on CDN DNS.","requires_on_cloud":true}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "set-cert", "example.com", "--auto", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "This hostname is not managed on CDN DNS.") || !strings.Contains(message, "`cdnctl cdn domains connect-dns <domain>`") {
		t.Errorf("requires_on_cloud: exit %d, %q", code, message)
	}
}

func TestCdnDomainsRetryCertAndTheRoutesWithAReceipt(t *testing.T) {
	fake := newCdnDomainsFake(t)
	const try = cdnCnameBase + "/tryCertificateNow"

	fake.on("POST", try, `{"status":"success","code":"started","message":"Started.","certificate_creation_status":"IN_QUEUE"}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "retry-cert", "img.example.com", "--account", "acct-uuid")
	if body := fake.body("POST", try); code != 0 || body["cname_id"] != float64(12) || !strings.Contains(stdout, "A certificate attempt for img.example.com has started.") {
		t.Errorf("started: exit %d, body %v, %q", code, body, stdout)
	}

	// status info is an answer (an attempt runs already): its message, exit 0.
	fake.on("POST", try, `{"status":"info","code":"already_running","message":"An attempt is already running."}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "retry-cert", "img.example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "An attempt is already running.") {
		t.Errorf("info: exit %d, %q", code, stdout)
	}

	// status warning: nothing was started, exit 1.
	fake.on("POST", try, `{"status":"warning","code":"dns_unknown","message":"DNS could not be checked."}`)
	_, _, code, message := cdnRun(t, "cdn", "domains", "retry-cert", "img.example.com", "--account", "acct-uuid")
	if code != 1 || message != "No certificate attempt was started: DNS could not be checked." {
		t.Errorf("warning: exit %d, %q", code, message)
	}

	fake.reset()
	fake.on("POST", cdnCnameBase+"/restartCertificateAfterDnsFix", `{"status":"success","message":"Resumed.",`+cdnUnchanged+`}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "retry-cert", "img.example.com", "--after-dns-fix", "--account", "acct-uuid")
	if body := fake.body("POST", cdnCnameBase+"/restartCertificateAfterDnsFix"); code != 0 || body["cname_id"] != float64(12) {
		t.Errorf("--after-dns-fix: exit %d, body %v", code, body)
	}
	if !strings.Contains(stdout, "The certificate attempts for img.example.com were restarted.") || !strings.Contains(stdout, "Nothing changed at the edge") {
		t.Errorf("stdout: %q", stdout)
	}

	fake.reset()
	fake.on("POST", cdnCnameBase+"/connectHostnameDns", `{"status":"success",`+cdnReceipt+`}`)
	_, _, code, _ = cdnRun(t, "cdn", "domains", "connect-dns", "img.example.com", "--account", "acct-uuid")
	if body := fake.body("POST", cdnCnameBase+"/connectHostnameDns"); code != 0 || body["cname_id"] != float64(12) {
		t.Errorf("connect-dns: exit %d, body %v", code, body)
	}

	fake.reset()
	fake.on("POST", cdnCnameBase+"/serve", `{"status":"success",`+cdnReceipt+`}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "domains", "serve", "img.example.com", "--account", "acct-uuid", "--format", "json")
	if body := fake.body("POST", cdnCnameBase+"/serve"); code != 0 || body["id"] != float64(12) {
		t.Errorf("serve: exit %d, body %v", code, body)
	}
	if got := oneJSONObject(t, stdout); got["saved_at"] == nil {
		t.Errorf("serve json: %v", got)
	}

	// The deploy for a save could not start: the save stands, the exit is 1.
	fake.on("POST", cdnCnameBase+"/serve", `{"status":"success","saved_at":"x","deploy":{"queued":false,"reason":"pipeline_unreachable"}}`)
	_, _, code, message = cdnRun(t, "cdn", "domains", "serve", "img.example.com", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "publishing could not start") {
		t.Errorf("not queued: exit %d, %q", code, message)
	}
}

func TestCdnDomainsTarget(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnCnameBase+"/getServiceDomain", `{"status":"success","service_domain":"acct-uuid.cdn.example.net"}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "target", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "with a CNAME record: acct-uuid.cdn.example.net") {
		t.Errorf("exit %d: %q", code, stdout)
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "domains", "target", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); got["service_domain"] != "acct-uuid.cdn.example.net" {
		t.Errorf("json: %v", got)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "domains", "nope"); code != 2 {
		t.Errorf("unknown verb: exit %d, want 2", code)
	}
}

func TestCdnDomainsMcpTools(t *testing.T) {
	fake := newCdnDomainsFake(t)
	fake.on("POST", cdnCnameBase+"/http3", `{"status":"success",`+cdnReceipt+`}`)
	fake.on("POST", cdnCnameBase+"/cnameDelete", `{"status":"success","cleanup":{"example.com":{}},`+cdnReceipt+`}`)

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "domains_list", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "domain_add", `{"account":"acct-uuid","domain":"shop.example.net"}`),
		mcpCallLine(4, "domain_verify", `{"account":"acct-uuid","domain":"new.example.org"}`),
		mcpCallLine(5, "domain_http3", `{"account":"acct-uuid","domain":"example.com","enabled":false}`),
		mcpCallLine(6, "domain_delete", `{"account":"acct-uuid","domain":"example.com"}`),
		mcpCallLine(7, "domain_http3", `{"account":"acct-uuid","domain":"example.com","enabled":false,"confirm":true}`),
		mcpCallLine(8, "domain_delete", `{"account":"acct-uuid","domain":"example.com","confirm":true}`),
		mcpCallLine(9, "domain_delete", `{"account":"acct-uuid","domain":"--yes","confirm":true}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"domains_list", "domain_add", "domain_verify", "domain_http3", "domain_delete"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"domain": "img.example.com"`) {
		t.Errorf("domains_list: isError %v, %s", isError, text)
	}
	// Every write refuses without confirm: true and sends nothing.
	for i := 2; i <= 5; i++ {
		if text, isError := mcpText(t, answers[i]); !isError || !strings.Contains(text, "confirm") {
			t.Errorf("answer %d without confirm: isError %v, %s", i+1, isError, text)
		}
	}
	if text, isError := mcpText(t, answers[6]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("domain_http3: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[7]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("domain_delete: isError %v, %s", isError, text)
	}
	if _, isError := mcpText(t, answers[8]); !isError {
		t.Errorf("a domain that looks like a flag must be refused")
	}
	if got := fake.log(); got != "GET /api/cname/acct-uuid, GET /api/cname/acct-uuid, POST /api/cname/acct-uuid/http3, GET /api/cname/acct-uuid, POST /api/cname/acct-uuid/cnameDelete" {
		t.Errorf("calls: %s", got)
	}
	if body := fake.sent("POST", cdnCnameBase+"/http3")[0].Body; body["id"] != float64(11) || body["enabled"] != false {
		t.Errorf("http3 body: %v", body)
	}
}
