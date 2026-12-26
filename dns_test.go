package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dnsFlat(text string) string { return strings.Join(strings.Fields(text), " ") }

func TestDnsZonesListOnGeoDnsShowsBothLayers(t *testing.T) {
	fake := dnsGeoFake(t)
	stdout, stderr, code, _ := protectRun(t, "dns", "zones", "list", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	flat := dnsFlat(stdout)
	if !strings.Contains(flat, "geo.example geo 4 active yes") || !strings.Contains(flat, "example.com classic - - -") {
		t.Errorf("stdout:\n%s", stdout)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/dns/zones" {
		t.Errorf("requests: %s", got)
	}
}

func TestDnsZonesListOfAClassicAccountNamesTheAccount(t *testing.T) {
	fake := dnsClassicFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "zones", "list", "--account", protectAccount)
	flat := dnsFlat(stdout)
	if code != 0 || !strings.Contains(flat, "example.com classic 3") || !strings.Contains(flat, "example.org classic 0") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	// The list is asked for the named account, and its first zone is checked against that account.
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/dns/zones, GET /api/dns_settings?account_uuid=acct-uuid, GET /api/domain/acct-uuid/example.com" {
		t.Errorf("requests: %s", got)
	}

	// An installation that answers for the panel's selected account instead: its
	// zones are another account's, and they are not shown.
	fake.on("GET /api/domain/acct-uuid/example.com", 200, `{"status":"warning","message":"DNS records could not be queried."}`)
	stdout, _, code, message := protectRun(t, "dns", "zones", "list", "--account", protectAccount)
	if code != 1 || strings.Contains(stdout, "example.com") || !strings.Contains(message, "cannot list the zones of this account yet") {
		t.Fatalf("exit %d, %q\n%s", code, message, stdout)
	}
}

func TestDnsRecordsListOfAClassicZone(t *testing.T) {
	fake := dnsClassicFake(t)
	stdout, stderr, code, _ := protectRun(t, "dns", "records", "list", "--zone", "Example.com.", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	flat := dnsFlat(stdout)
	for _, want := range []string{
		"11 example.com A 203.0.113.10 300 - -",
		"12 www.example.com CNAME acct.edge.example.net 60 - yes",
		"13 example.com MX mail.example.com 3600 10 -",
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	// The SOA and a record the panel hides are not the customer's to see or change.
	if strings.Contains(stdout, "SOA") || strings.Contains(stdout, "hidden.example.com") {
		t.Errorf("stdout shows a record it must not:\n%s", stdout)
	}
	if !strings.Contains(stderr, "CONTENT") {
		t.Errorf("the header goes to stderr: %q", stderr)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/dns/zones, GET /api/domain/acct-uuid/example.com" {
		t.Errorf("requests: %s", got)
	}

	stdout, _, _, _ = protectRun(t, "dns", "records", "list", "--zone", "example.com", "--type", "a", "--search", "API", "--account", protectAccount, "--format", "json")
	got := oneJSONObject(t, stdout)
	if records := arrayMap(got["records"]); len(records) != 2 || records[0]["content"] != "203.0.113.20" || childMap(got, "zone")["layer"] != "classic" {
		t.Errorf("json: %v", got)
	}
}

func TestDnsRecordsListOfAGeoZoneReadsEveryPage(t *testing.T) {
	fake := dnsGeoFake(t)
	fake.handle("GET /api/accounts/acct-uuid/dns/zones/42/records", func(call protectCall) (int, string) {
		if strings.Contains(call.Path, "&page=2") {
			return 200, `{"status":"success","zone":{"id":42,"name":"geo.example","version":8},"records":[{"id":201,"name":"zz","fqdn":"zz.geo.example","type":"TXT","ttl":300,"kind":"literal","data":{"text":"hello"},"content":"\"hello\""}],"meta":{"current_page":2,"last_page":2}}`
		}
		return 200, strings.Replace(dnsGeoRecordsBody, `"last_page":1`, `"last_page":2`, 1)
	})
	stdout, _, code, _ := protectRun(t, "dns", "records", "list", "--zone", "geo.example", "--type", "txt", "--search", "hello world", "--account", protectAccount)
	flat := dnsFlat(stdout)
	if code != 0 || !strings.Contains(flat, `201 zz.geo.example TXT "hello" 300 - -`) || !strings.Contains(flat, "102 www.geo.example CNAME acct.edge.example.net. 60 - yes") || !strings.Contains(flat, "103 geo.example MX 10 mail.geo.example. 3600 10 -") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if got := fake.count("GET", "/api/accounts/acct-uuid/dns/zones/42/records"); got != 2 {
		t.Errorf("%d record requests, want 2 (requests: %s)", got, fake.seen())
	}
	if first := fake.calls[1].Path; !strings.Contains(first, "type=TXT") || !strings.Contains(first, "q=hello+world") || !strings.Contains(first, "per_page=200") {
		t.Errorf("first page request: %s", first)
	}
}

func TestDnsAZoneTheAccountDoesNotHave(t *testing.T) {
	fake := dnsGeoFake(t)
	_, _, code, message := protectRun(t, "dns", "records", "list", "--zone", "other.example", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "No DNS zone named other.example on this account") || len(fake.calls) != 1 {
		t.Fatalf("geo: exit %d, %q, requests %s", code, message, fake.seen())
	}
	fake = dnsClassicFake(t)
	_, _, code, message = protectRun(t, "dns", "records", "add", "--zone", "nope.example", "--name", "www", "--type", "A", "--content", "203.0.113.5", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "No DNS zone named nope.example") || fake.count("POST", "/api/") != 0 {
		t.Fatalf("classic: exit %d, %q, requests %s", code, message, fake.seen())
	}
}

func TestDnsClassicAddSendsTheFullNameAndTheZoneId(t *testing.T) {
	fake := dnsClassicFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "shop", "--type", "a", "--content", "203.0.113.30", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("POST", "/api/dns_settings/record_add")
	record := childMap(call.Body, "record")
	if call.Body["account_uuid"] != protectAccount || call.Body["domain_id"] != float64(5) || record["name"] != "shop.example.com" || record["type"] != "A" ||
		record["content"] != "203.0.113.30" || record["ttl"] != float64(300) || record["prio"] != float64(0) || record["on_cloud"] != float64(0) {
		t.Errorf("body: %s", call.Raw)
	}
	for _, want := range []string{"Added: shop.example.com A 203.0.113.30", "Its id is 21.", "The change is on the nameservers."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// @ is the zone itself; an MX content may carry its priority.
	fake.calls = nil
	protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "@", "--type", "MX", "--content", "20 backup.example.com", "--ttl", "600", "--account", protectAccount)
	record = childMap(fake.only("POST", "/api/dns_settings/record_add").Body, "record")
	if record["name"] != "example.com" || record["content"] != "backup.example.com" || record["prio"] != float64(20) || record["ttl"] != float64(600) {
		t.Errorf("MX record: %v", record)
	}
}

func TestDnsClassicAddThroughTheCdn(t *testing.T) {
	fake := dnsClassicFake(t)
	fake.on("POST /api/dns_settings/record_add", 200, `{"status":"success","message":"Done.","record":{"id":22,"name":"cdn.example.com","type":"CNAME","content":"acct.edge.example.net","ttl":60,"prio":0,"on_cloud":1},"reused":false}`)
	stdout, _, code, _ := protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "cdn", "--cdn", "--account", protectAccount)
	record := childMap(fake.only("POST", "/api/dns_settings/record_add").Body, "record")
	if _, sent := record["content"]; code != 0 || sent || record["on_cloud"] != float64(1) || record["type"] != "A" || record["name"] != "cdn.example.com" {
		t.Fatalf("exit %d, record %v", code, record)
	}
	if !strings.Contains(stdout, "Added: cdn.example.com CNAME acct.edge.example.net (CDN)") || !strings.Contains(stdout, "The edges start serving the name within 1-2 minutes.") {
		t.Errorf("stdout:\n%s", stdout)
	}
}

func TestDnsClassicAnswersThatAreNotASuccess(t *testing.T) {
	fake := dnsClassicFake(t)
	add := []string{"dns", "records", "add", "--zone", "example.com", "--name", "shop", "--type", "A", "--content", "203.0.113.30", "--account", protectAccount}

	// HTTP 200 with status error and the validator's messages as an object.
	fake.on("POST /api/dns_settings/record_add", 200, `{"status":"error","message":{"content":["Content is required when not on cloud"]}}`)
	_, _, code, message := protectRun(t, add...)
	if code != 1 || message != "The record was not added: Content is required when not on cloud" {
		t.Fatalf("status error: exit %d, %q", code, message)
	}
	stdout, _, code, _ := protectRun(t, append(add, "--format", "json")...)
	if got := oneJSONObject(t, stdout); code != 1 || got["status"] != "error" {
		t.Fatalf("status error json: exit %d, %v", code, got)
	}

	// More than one app can take the name: a choice is needed first (exit 2), then --app names it.
	fake.on("POST /api/dns_settings/record_add", 200, `{"status":"choose_app","message":"Choose an app.","apps":[{"uuid":"app-1","name":"shop"},{"uuid":"app-2","name":"blog"}]}`)
	_, _, code, message = protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "cdn", "--cdn", "--account", protectAccount)
	if code != 2 || !strings.Contains(message, "--app <uuid>") || !strings.Contains(message, "app-2  blog") {
		t.Fatalf("choose_app: exit %d, %q", code, message)
	}
	fake.calls = nil
	fake.on("POST /api/dns_settings/record_add", 200, `{"status":"success","message":"cdn.example.com now goes to shop.","record":{"id":23,"name":"cdn.example.com","type":"CNAME","content":"acct.edge.example.net"},"routed_to":{"uuid":"app-1","name":"shop"}}`)
	stdout, _, code, _ = protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "cdn", "--cdn", "--app", "app-1", "--account", protectAccount)
	if call := fake.only("POST", "/api/dns_settings/record_add"); code != 0 || call.Body["app_uuid"] != "app-1" || !strings.Contains(stdout, "cdn.example.com now goes to shop.") {
		t.Fatalf("--app: exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	// The record is in, sending the name to the app failed: said as such, exit 1.
	fake.on("POST /api/dns_settings/record_add", 200, `{"status":"warning","message":"cdn.example.com could not be sent to shop.","record":{"id":23}}`)
	_, _, code, message = protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "cdn", "--cdn", "--account", protectAccount)
	if code != 1 || message != "The DNS record is saved, but: cdn.example.com could not be sent to shop." {
		t.Fatalf("warning: exit %d, %q", code, message)
	}
}

func TestDnsClassicUpdateSendsAllFiveFields(t *testing.T) {
	fake := dnsClassicFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "13", "--prio", "5", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	call := fake.only("POST", "/api/dns_settings/record_update")
	record := childMap(call.Body, "record")
	if record["id"] != float64(13) || record["name"] != "example.com" || record["type"] != "MX" || record["content"] != "mail.example.com" || record["ttl"] != float64(3600) || record["prio"] != float64(5) {
		t.Errorf("body: %s", call.Raw)
	}
	if !strings.Contains(stdout, "Changed: example.com MX 5 mail.example.com") {
		t.Errorf("stdout:\n%s", stdout)
	}

	// By name and type, when that names one record.
	fake.calls = nil
	protectRun(t, "dns", "records", "update", "--zone", "example.com", "--name", "@", "--type", "A", "--content", "203.0.113.99", "--account", protectAccount)
	record = childMap(fake.only("POST", "/api/dns_settings/record_update").Body, "record")
	if record["id"] != float64(11) || record["content"] != "203.0.113.99" || record["ttl"] != float64(300) {
		t.Errorf("by name: %v", record)
	}

	// Two records share the name and type: none is touched, both ids are shown.
	fake.calls = nil
	_, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--name", "api", "--type", "A", "--ttl", "60", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "Several records match") || !strings.Contains(message, "14  api.example.com A 203.0.113.20") || !strings.Contains(message, "15  api.example.com A 203.0.113.21") || fake.count("POST", "/api/") != 0 {
		t.Fatalf("several: exit %d, %q, requests %s", code, message, fake.seen())
	}
	_, _, code, message = protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "999", "--ttl", "60", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "No such record in example.com") || fake.count("POST", "/api/") != 0 {
		t.Fatalf("no match: exit %d, %q", code, message)
	}
}

func TestDnsClassicCdnOnAndOff(t *testing.T) {
	fake := dnsClassicFake(t)
	// Off: the route flips the value it gets, so it gets the current one (1).
	stdout, _, code, _ := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "12", "--no-cdn", "--account", protectAccount)
	call := fake.only("POST", "/api/dns_settings/set_on_cloud")
	record := childMap(call.Body, "record")
	if code != 0 || record["id"] != float64(12) || record["domain_id"] != float64(5) || record["on_cloud"] != float64(1) || call.Body["account_uuid"] != protectAccount {
		t.Fatalf("exit %d, body %s", code, call.Raw)
	}
	if !strings.Contains(stdout, "www.example.com is no longer served through the CDN.") || !strings.Contains(stdout, "still holds the CDN's address") || fake.count("POST", "/api/dns_settings/record_update") != 0 {
		t.Errorf("stdout:\n%s", stdout)
	}

	// Off and pointed somewhere: the switch first, then the record.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "12", "--no-cdn", "--content", "origin.example.net", "--account", protectAccount)
	if code != 0 || !strings.HasSuffix(fake.seen(), "POST /api/dns_settings/set_on_cloud, POST /api/dns_settings/record_update") {
		t.Fatalf("exit %d, requests %s", code, fake.seen())
	}
	record = childMap(fake.only("POST", "/api/dns_settings/record_update").Body, "record")
	if record["content"] != "origin.example.net" || record["type"] != "CNAME" || record["name"] != "www.example.com" || !strings.Contains(stdout, "Changed: www.example.com CNAME origin.example.net") {
		t.Errorf("record %v\n%s", record, stdout)
	}

	// On: the current value is 0.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "11", "--cdn", "--account", protectAccount)
	record = childMap(fake.only("POST", "/api/dns_settings/set_on_cloud").Body, "record")
	if code != 0 || record["on_cloud"] != float64(0) || !strings.Contains(stdout, "example.com is now served through the CDN.") {
		t.Fatalf("exit %d, record %v\n%s", code, record, stdout)
	}

	// Already that way, or a CDN record edited without taking it off: nothing is sent.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "12", "--cdn", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "already served through the CDN") {
		t.Errorf("already on: exit %d\n%s", code, stdout)
	}
	_, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "12", "--content", "203.0.113.9", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "--no-cdn") || fake.count("POST", "/api/") != 0 {
		t.Errorf("CDN record edit: exit %d, %q, requests %s", code, message, fake.seen())
	}
}

func TestDnsRmNeedsYesBeforeAnyRequest(t *testing.T) {
	fake := dnsClassicFake(t)
	_, stderr, code, _ := protectRun(t, "dns", "records", "rm", "--zone", "example.com", "--id", "14", "--account", protectAccount)
	if code != 2 || len(fake.calls) != 0 || !strings.Contains(stderr, "--yes") {
		t.Fatalf("without --yes: exit %d, requests %s", code, fake.seen())
	}
	stdout, _, code, _ := protectRun(t, "dns", "records", "rm", "--zone", "example.com", "--id", "14", "--yes", "--account", protectAccount)
	call := fake.only("POST", "/api/dns_settings/record_delete")
	if code != 0 || childMap(call.Body, "record")["id"] != float64(14) || call.Body["account_uuid"] != protectAccount || !strings.Contains(stdout, "Deleted: api.example.com A 203.0.113.20") {
		t.Fatalf("exit %d, body %s\n%s", code, call.Raw, stdout)
	}

	// A dry run deletes nothing, so it asks for no --yes.
	fake.calls = nil
	stdout, _, code, _ = protectRun(t, "dns", "records", "rm", "--zone", "example.com", "--id", "14", "--dry-run", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/") != 0 || !strings.Contains(stdout, "Would delete: api.example.com A 203.0.113.20") || !strings.Contains(stdout, "nothing was sent") {
		t.Fatalf("dry run: exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestDnsClassicDryRunSendsNothing(t *testing.T) {
	fake := dnsClassicFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "shop", "--type", "A", "--content", "203.0.113.30", "--dry-run", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/") != 0 || !strings.Contains(stdout, "Would add: shop.example.com A 203.0.113.30") || !strings.Contains(stdout, "the API has not checked the change") {
		t.Fatalf("add: exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
	stdout, _, code, _ = protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "11", "--ttl", "60", "--dry-run", "--account", protectAccount, "--format", "json")
	got := oneJSONObject(t, stdout)
	sent := childMap(childMap(childMap(got, "would_send"), "body"), "record")
	if code != 0 || fake.count("POST", "/api/") != 0 || got["dry_run"] != true || sent["ttl"] != float64(60) || sent["content"] != "203.0.113.10" {
		t.Fatalf("update json: exit %d, %v", code, got)
	}
}

func TestDnsGeoAddPreviewsThenApplies(t *testing.T) {
	fake := dnsGeoFake(t)
	stdout, stderr, code, _ := protectRun(t, "dns", "records", "add", "--zone", "geo.example", "--name", "shop.geo.example", "--type", "A", "--content", "203.0.113.30", "--comment", "new shop", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/dns/zones, POST /api/accounts/acct-uuid/dns/zones/42/changes/preview, POST /api/accounts/acct-uuid/dns/zones/42/changes" {
		t.Fatalf("requests: %s", got)
	}
	preview, apply := fake.calls[1], fake.calls[2]
	op := dnsOp(t, preview, 0)
	if preview.Body["base_version"] != float64(7) || op["op"] != "create" || op["name"] != "shop" || op["type"] != "A" || op["ttl"] != float64(300) || childMap(op, "data")["address"] != "203.0.113.30" {
		t.Errorf("preview body: %s", preview.Raw)
	}
	if _, has := preview.Body["idempotency_key"]; has {
		t.Errorf("a preview carries no key: %s", preview.Raw)
	}
	if apply.Body["base_version"] != float64(7) || apply.Body["idempotency_key"] != "cdnctl-test-key" || apply.Body["source"] != "api" || apply.Body["comment"] != "new shop" || dnsOp(t, apply, 0)["name"] != "shop" {
		t.Errorf("apply body: %s", apply.Raw)
	}
	if !strings.Contains(stdout, "+ shop.geo.example A 203.0.113.30 TTL 300") || !strings.Contains(stdout, "Applied: the zone is at version 9 now.") {
		t.Errorf("stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, "Warning: A TTL under 300 makes more queries.") {
		t.Errorf("stderr: %q", stderr)
	}
}

func TestDnsGeoDryRunStopsAfterThePreview(t *testing.T) {
	fake := dnsGeoFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "records", "add", "--zone", "geo.example", "--name", "shop", "--type", "A", "--content", "203.0.113.30", "--dry-run", "--account", protectAccount)
	if code != 0 || fake.count("POST", "/api/accounts/acct-uuid/dns/zones/42/changes") != 1 || !strings.Contains(stdout, "+ shop.geo.example A 203.0.113.30") || !strings.Contains(stdout, "Dry run: the API checked the change and nothing was changed.") {
		t.Fatalf("exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
	if last := fake.calls[len(fake.calls)-1].Path; !strings.HasSuffix(last, "/changes/preview") {
		t.Errorf("the last request was %s", last)
	}

	// Every op asks for what already is: said, and nothing is applied.
	fake.calls = nil
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes/preview", 200, `{"status":"success","base_version":7,"current_version":7,"ok":true,"changed":false,"summary":"+0 -0 ~0","diff":[{"op":0,"action":"noop","before":null,"after":null}],"errors":[],"warnings":[],"effects":[]}`)
	stdout, _, code, _ = protectRun(t, "dns", "records", "add", "--zone", "geo.example", "--name", "shop", "--type", "A", "--content", "203.0.113.30", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Nothing to change: the zone already is this way.") || fake.count("POST", "/api/") != 1 {
		t.Fatalf("noop: exit %d, requests %s\n%s", code, fake.seen(), stdout)
	}
}

func TestDnsGeoRefusals(t *testing.T) {
	fake := dnsGeoFake(t)
	add := []string{"dns", "records", "add", "--zone", "geo.example", "--name", "www", "--type", "A", "--content", "203.0.113.30", "--account", protectAccount}

	// The preview says it cannot be applied: its reasons, exit 1, no apply.
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes/preview", 200, `{"status":"success","base_version":7,"current_version":7,"ok":false,"changed":true,"summary":"+1 -0 ~0","diff":[],"errors":[{"path":"ops.0","code":"cname_conflict","params":{},"message":"www already has a CNAME; a name with a CNAME holds nothing else."}],"warnings":[],"effects":[]}`)
	_, _, code, message := protectRun(t, add...)
	if code != 1 || message != "The change was refused, nothing was changed: www already has a CNAME; a name with a CNAME holds nothing else." || fake.count("POST", "/api/") != 1 {
		t.Fatalf("preview not ok: exit %d, %q, requests %s", code, message, fake.seen())
	}
	// Also in a dry run: a change that would be refused is exit 1.
	if _, _, code, _ := protectRun(t, append(add, "--dry-run")...); code != 1 {
		t.Errorf("dry run of a refused change: exit %d, want 1", code)
	}

	// A 422 of the preview route itself.
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes/preview", 422, `{"status":"error","error_code":"validation_failed","message":"The request is not valid.","errors":[{"path":"ops.0.data","code":"field_invalid","params":{},"message":"The address is not an IPv4 address."}],"warnings":[]}`)
	_, _, code, message = protectRun(t, add...)
	if code != 1 || !strings.Contains(message, "ops.0.data: The address is not an IPv4 address.") {
		t.Fatalf("422: exit %d, %q", code, message)
	}

	// The zone moved on between the preview and the apply.
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes/preview", 200, dnsGeoPreviewBody)
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes", 409, `{"status":"error","error_code":"version_conflict","message":"The zone changed.","current_version":9,"errors":[],"warnings":[]}`)
	stdout, _, code, message := protectRun(t, add...)
	if code != 1 || message != "The zone changed while this ran, so nothing was applied. Run the command again." || strings.Contains(stdout, "Applied") {
		t.Fatalf("409: exit %d, %q\n%s", code, message, stdout)
	}
	stdout, _, code, _ = protectRun(t, append(add, "--format", "json")...)
	if got := oneJSONObject(t, stdout); code != 1 || got["error_code"] != "version_conflict" {
		t.Fatalf("409 json: exit %d, %v", code, got)
	}
}

func TestDnsGeoUpdateAndRemove(t *testing.T) {
	fake := dnsGeoFake(t)
	// A changed MX priority keeps the exchange; the version is the one the records were read at.
	if _, _, code, _ := protectRun(t, "dns", "records", "update", "--zone", "geo.example", "--id", "103", "--prio", "20", "--ttl", "600", "--account", protectAccount); code != 0 {
		t.Fatalf("update: exit %d", code)
	}
	preview := fake.only("POST", "/api/accounts/acct-uuid/dns/zones/42/changes/preview")
	op := dnsOp(t, preview, 0)
	data := childMap(op, "data")
	if preview.Body["base_version"] != float64(8) || op["op"] != "update" || op["id"] != float64(103) || op["ttl"] != float64(600) || data["priority"] != float64(20) || data["exchange"] != "mail.geo.example" {
		t.Errorf("update op: %s", preview.Raw)
	}

	cases := []struct {
		args []string
		want func(op map[string]any) bool
	}{
		{[]string{"update", "--id", "101", "--cdn"}, func(op map[string]any) bool {
			return op["op"] == "set_target" && op["name"] == "@" && childMap(op, "target")["kind"] == "cdn"
		}},
		{[]string{"update", "--name", "www", "--no-cdn"}, func(op map[string]any) bool {
			target := childMap(op, "target")
			return op["op"] == "set_target" && op["name"] == "www" && target["kind"] == "literal" && target["restore"] == "prior"
		}},
		{[]string{"update", "--id", "102", "--no-cdn", "--content", "203.0.113.9"}, func(op map[string]any) bool {
			records := arrayMap(childMap(op, "target")["records"])
			return len(records) == 1 && records[0]["type"] == "A" && childMap(records[0], "data")["address"] == "203.0.113.9"
		}},
		{[]string{"update", "--id", "102", "--no-cdn", "--content", "origin.example.net"}, func(op map[string]any) bool {
			records := arrayMap(childMap(op, "target")["records"])
			return len(records) == 1 && records[0]["type"] == "CNAME" && childMap(records[0], "data")["host"] == "origin.example.net"
		}},
		{[]string{"rm", "--id", "101", "--yes"}, func(op map[string]any) bool {
			return op["op"] == "delete" && op["id"] == float64(101)
		}},
		{[]string{"add", "--name", "app", "--cdn"}, func(op map[string]any) bool {
			return op["op"] == "set_target" && op["name"] == "app" && childMap(op, "target")["kind"] == "cdn"
		}},
	}
	for _, c := range cases {
		fake.calls = nil
		args := append(append([]string{"dns", "records"}, c.args...), "--zone", "geo.example", "--account", protectAccount)
		if _, _, code, message := protectRun(t, args...); code != 0 {
			t.Errorf("%v: exit %d, %q", c.args, code, message)
			continue
		}
		call := fake.calls[len(fake.calls)-2] // the preview, then the apply
		if !strings.HasSuffix(call.Path, "/changes/preview") || !c.want(dnsOp(t, call, 0)) {
			t.Errorf("%v: preview %s %s", c.args, call.Path, call.Raw)
		}
	}

	// rm without --yes: nothing is read or sent. A CDN record's content is the platform's.
	fake.calls = nil
	if _, _, code, _ := protectRun(t, "dns", "records", "rm", "--zone", "geo.example", "--id", "101", "--account", protectAccount); code != 2 || len(fake.calls) != 0 {
		t.Errorf("rm without --yes: exit %d, requests %s", code, fake.seen())
	}
	_, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "geo.example", "--id", "102", "--content", "203.0.113.9", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "--no-cdn") || fake.count("POST", "/api/") != 0 {
		t.Errorf("CDN record edit: exit %d, %q, requests %s", code, message, fake.seen())
	}
}

func TestDnsGeoContentBecomesTypedData(t *testing.T) {
	fake := dnsGeoFake(t)
	cases := []struct {
		recordType, content, prio string
		want                      map[string]any
	}{
		{"AAAA", "2001:db8::1", "", map[string]any{"address": "2001:db8::1"}},
		{"CNAME", "target.example.net", "", map[string]any{"host": "target.example.net"}},
		{"TXT", `"v=spf1 -all"`, "", map[string]any{"text": "v=spf1 -all"}},
		{"MX", "mail.example.net", "10", map[string]any{"priority": float64(10), "exchange": "mail.example.net"}},
		{"MX", "20 backup.example.net", "", map[string]any{"priority": float64(20), "exchange": "backup.example.net"}},
		{"SRV", "5 5060 sip.example.net", "10", map[string]any{"priority": float64(10), "weight": float64(5), "port": float64(5060), "target": "sip.example.net"}},
		{"SRV", "10 5 5060 sip.example.net", "", map[string]any{"priority": float64(10), "weight": float64(5), "port": float64(5060), "target": "sip.example.net"}},
		{"CAA", `0 issue "letsencrypt.org"`, "", map[string]any{"flags": float64(0), "tag": "issue", "value": "letsencrypt.org"}},
	}
	for _, c := range cases {
		fake.calls = nil
		args := []string{"dns", "records", "add", "--zone", "geo.example", "--name", "x", "--type", c.recordType, "--content", c.content, "--dry-run", "--account", protectAccount}
		if c.prio != "" {
			args = append(args, "--prio", c.prio)
		}
		if _, _, code, message := protectRun(t, args...); code != 0 {
			t.Errorf("%s %q: exit %d, %q", c.recordType, c.content, code, message)
			continue
		}
		data := childMap(dnsOp(t, fake.only("POST", "/api/accounts/acct-uuid/dns/zones/42/changes/preview"), 0), "data")
		if len(data) != len(c.want) {
			t.Errorf("%s %q: data %v, want %v", c.recordType, c.content, data, c.want)
		}
		for key, want := range c.want {
			if data[key] != want {
				t.Errorf("%s %q: data[%s] = %v, want %v", c.recordType, c.content, key, data[key], want)
			}
		}
	}
	fake.calls = nil
	_, _, code, message := protectRun(t, "dns", "records", "add", "--zone", "geo.example", "--name", "x", "--type", "SRV", "--content", "sip.example.net", "--prio", "10", "--account", protectAccount)
	if code != 2 || !strings.Contains(message, "5 5060 sip.example.com") || fake.count("POST", "/api/") != 0 {
		t.Errorf("bad SRV: exit %d, %q", code, message)
	}
}

func TestDnsApplySendsAFileOfChangesToAGeoZone(t *testing.T) {
	fake := dnsGeoFake(t)
	file := filepath.Join(t.TempDir(), "ops.json")
	if err := os.WriteFile(file, []byte(`[{"op":"create","name":"a","type":"A","ttl":300,"data":{"address":"203.0.113.1"}},{"op":"delete","id":101}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, code, _ := protectRun(t, "dns", "records", "apply", "--zone", "geo.example", "--file", file, "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Applied") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	apply := fake.calls[len(fake.calls)-1]
	if ops := arrayMap(apply.Body["ops"]); len(ops) != 2 || ops[1]["op"] != "delete" || ops[1]["id"] != float64(101) || apply.Body["idempotency_key"] != "cdnctl-test-key" {
		t.Errorf("apply body: %s", apply.Raw)
	}

	// A classic zone has no such list; a file that is not one is refused before any request.
	fake.calls = nil
	_, _, code, message := protectRun(t, "dns", "records", "apply", "--zone", "example.com", "--file", file, "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "example.com is a classic zone") || fake.count("POST", "/api/") != 0 {
		t.Errorf("classic: exit %d, %q", code, message)
	}
	fake.calls = nil
	if err := os.WriteFile(file, []byte(`{"name":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"dns", "records", "apply", "--zone", "geo.example", "--file", file},
		{"dns", "records", "apply", "--zone", "geo.example", "--file", filepath.Join(t.TempDir(), "missing.json")},
		{"dns", "records", "apply", "--zone", "geo.example"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestDnsMalformedCallsNeverReachTheAPI(t *testing.T) {
	fake := dnsClassicFake(t)
	for _, args := range [][]string{
		{"dns"},
		{"dns", "zones"},
		{"dns", "records", "upsert", "--zone", "example.com"},
		{"dns", "records", "list"},
		{"dns", "records", "add", "--zone", "example.com", "--type", "A", "--content", "203.0.113.1"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--content", "203.0.113.1"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--type", "A"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--type", "PTR", "--content", "x"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "@", "--type", "MX", "--content", "mail.example.com"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--cdn", "--content", "203.0.113.1"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--cdn", "--type", "TXT"},
		{"dns", "records", "add", "--zone", "example.com", "--name", "www", "--type", "A", "--content", "203.0.113.1", "--ttl", "soon"},
		{"dns", "records", "update", "--zone", "example.com", "--id", "11"},
		{"dns", "records", "update", "--zone", "example.com", "--ttl", "60"},
		{"dns", "records", "update", "--zone", "example.com", "--id", "12", "--cdn", "--no-cdn"},
		{"dns", "records", "rm", "--zone", "example.com", "--yes"},
		{"dns", "records", "list", "--zone", "example.com", "--format", "yaml"},
	} {
		if _, _, code, _ := protectRun(t, append(args, "--account", protectAccount)...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestDnsTextsInTurkishAndTheApiIsAskedInTurkish(t *testing.T) {
	fake := dnsClassicFake(t)
	t.Setenv("CDNCTL_LANG", "tr")
	stdout, _, code, _ := protectRun(t, "dns", "records", "add", "--zone", "example.com", "--name", "shop", "--type", "A", "--content", "203.0.113.30", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Eklendi: shop.example.com A 203.0.113.30") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	for _, call := range fake.calls {
		if call.Lang != "tr" {
			t.Errorf("%s %s: Accept-Language %q, want tr", call.Method, call.Path, call.Lang)
		}
	}
}

func TestDnsMcpTools(t *testing.T) {
	fake := dnsGeoFake(t)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "dns_zones_list", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "dns_records_list", `{"account":"acct-uuid","zone":"geo.example","type":"MX"}`),
		// No dry_run: a preview, and no confirm is needed for it.
		mcpCallLine(4, "dns_record_add", `{"account":"acct-uuid","zone":"geo.example","name":"shop","type":"A","content":"203.0.113.30"}`),
		// A real write without confirm is refused before any request.
		mcpCallLine(5, "dns_record_add", `{"account":"acct-uuid","zone":"geo.example","name":"shop","type":"A","content":"203.0.113.30","dry_run":false}`),
		mcpCallLine(6, "dns_record_add", `{"account":"acct-uuid","zone":"geo.example","name":"shop","type":"A","content":"203.0.113.30","dry_run":false,"confirm":true}`),
		// An id given as a number is the same id.
		mcpCallLine(7, "dns_record_update", `{"account":"acct-uuid","zone":"geo.example","id":103,"prio":20,"dry_run":false,"confirm":true}`),
		mcpCallLine(8, "dns_record_delete", `{"account":"acct-uuid","zone":"geo.example","id":"101"}`),
		mcpCallLine(9, "dns_record_delete", `{"account":"acct-uuid","zone":"geo.example","id":"101","dry_run":false,"confirm":true}`),
		mcpCallLine(10, "dns_record_delete", `{"account":"acct-uuid","zone":"geo.example"}`),
	)
	names := protectToolNames(t, answers[0])
	for _, want := range []string{"dns_zones_list", "dns_records_list", "dns_record_add", "dns_record_update", "dns_record_delete"} {
		if !containsString(names, want) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, "geo.example") {
		t.Errorf("dns_zones_list: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, "mail.geo.example") {
		t.Errorf("dns_records_list: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); isError || !strings.Contains(text, `"changed": true`) {
		t.Errorf("dns_record_add preview: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[4]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("dns_record_add without confirm: isError %v, %s", isError, text)
	}
	for i, tool := range map[int]string{5: "dns_record_add", 6: "dns_record_update", 8: "dns_record_delete"} {
		if text, isError := mcpText(t, answers[i]); isError || !strings.Contains(text, `"version": 9`) {
			t.Errorf("%s: isError %v, %s", tool, isError, text)
		}
	}
	if text, isError := mcpText(t, answers[7]); isError || !strings.Contains(text, `"changed": true`) {
		t.Errorf("dns_record_delete preview: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[9]); !isError || !strings.Contains(text, "id") {
		t.Errorf("dns_record_delete without a record: isError %v, %s", isError, text)
	}
	// Three applies: the add, the update and the delete that were confirmed.
	applies := 0
	for _, call := range fake.calls {
		if call.Method == "POST" && strings.HasSuffix(call.Path, "/changes") {
			applies++
		}
	}
	if applies != 3 {
		t.Errorf("%d applies, want 3 (requests: %s)", applies, fake.seen())
	}
}
