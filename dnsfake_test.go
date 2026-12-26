package main

import (
	"strings"
	"testing"
)

// The two DNS layers as the tests see them. Both sit on protectFake, so a
// request for any route they do not name fails the test: the commands never
// read or change the account selected in the panel.

const dnsGeoUnavailable = `{"status":"error","error_code":"geo_dns_unavailable","message":"Geo DNS is not on for this account.","errors":[],"warnings":[]}`

const dnsClassicRecordsBody = `{"domain":{"id":5,"name":"example.com","account_id":3},"records":[
 {"id":10,"domain_id":5,"name":"example.com","type":"SOA","content":"ns1.example.net hostmaster.example.net 1 2 3 4 5","ttl":3600,"prio":0,"on_cloud":0},
 {"id":11,"domain_id":5,"name":"example.com","type":"A","content":"203.0.113.10","ttl":300,"prio":0,"on_cloud":0},
 {"id":12,"domain_id":5,"name":"www.example.com","type":"CNAME","content":"acct.edge.example.net","ttl":60,"prio":0,"on_cloud":1,"cname_id":7},
 {"id":13,"domain_id":5,"name":"example.com","type":"MX","content":"mail.example.com","ttl":3600,"prio":10,"on_cloud":0},
 {"id":14,"domain_id":5,"name":"api.example.com","type":"A","content":"203.0.113.20","ttl":300,"prio":0,"on_cloud":0},
 {"id":15,"domain_id":5,"name":"api.example.com","type":"A","content":"203.0.113.21","ttl":300,"prio":0,"on_cloud":0},
 {"id":16,"domain_id":5,"name":"hidden.example.com","type":"TXT","content":"internal","ttl":300,"prio":0,"on_cloud":0,"visible":0}
]}`

// dnsClassicFake is an account that is not on Geo DNS, with the zone example.com.
func dnsClassicFake(t *testing.T) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/dns/zones", 404, dnsGeoUnavailable)
	fake.handle("GET /api/dns_settings", func(call protectCall) (int, string) {
		if !strings.Contains(call.Path, "account_uuid=acct-uuid") {
			t.Errorf("the classic zone list was asked without the account: %s", call.Path)
		}
		return 200, `{"nameservers":["ns1.example.net","ns2.example.net"],"domains":[{"id":5,"name":"example.com","records":[{"id":11},{"id":12},{"id":13}]},{"id":6,"name":"example.org","records":[]}],"consistency_status":"ok"}`
	})
	fake.on("GET /api/domain/acct-uuid/example.com", 200, dnsClassicRecordsBody)
	fake.on("GET /api/domain/acct-uuid/nope.example", 200, `{"status":"warning","message":"DNS records could not be queried."}`)
	for _, action := range []string{"record_add", "record_update", "record_delete", "set_on_cloud"} {
		fake.on("POST /api/dns_settings/"+action, 200, `{"status":"success","message":"Done.","record":{"id":21,"name":"shop.example.com","type":"A","content":"203.0.113.30","ttl":300,"prio":0,"on_cloud":0}}`)
	}
	return fake
}

const dnsGeoZonesBody = `{"status":"success","nameservers":["ns1.example.net"],"tr_only":false,"capabilities":{},
 "zones":[{"id":42,"name":"geo.example","status":"active","version":7,"serial":2026122501,"records":{"customer":3,"cdn":1,"acme":2},"publication":{"published":2,"required":2,"complete":true}}],
 "classic_zones":[{"name":"example.com"}]}`

const dnsGeoRecordsBody = `{"status":"success","zone":{"id":42,"name":"geo.example","version":8,"serial":2026122502},"platform":[
  {"id":null,"name":"@","fqdn":"geo.example","type":"SOA","ttl":3600,"kind":"literal","platform":true,"content":"ns1.example.net. hostmaster.example.net. 2026122502 1 1 1 1"},
  {"id":104,"name":"@","fqdn":"geo.example","type":"CNAME","ttl":60,"kind":"cdn","managed_by":"customer","read_only":false,"platform":true,"data":null,"content":null,"cdn":{"delivery_point":"geo.example"},"answer":{"mode":"tr","a":["198.51.100.20","198.51.100.21"],"aaaa":[]}}
 ],"automation":[],
 "records":[
  {"id":101,"name":"@","fqdn":"geo.example","type":"A","ttl":300,"kind":"literal","managed_by":"customer","read_only":false,"data":{"address":"203.0.113.10"},"content":"203.0.113.10"},
  {"id":102,"name":"www","fqdn":"www.geo.example","type":"CNAME","ttl":60,"kind":"cdn","managed_by":"customer","read_only":false,"data":null,"content":"acct.edge.example.net.","cdn":{"delivery_point":"www.geo.example"}},
  {"id":103,"name":"@","fqdn":"geo.example","type":"MX","ttl":3600,"kind":"literal","managed_by":"customer","read_only":false,"data":{"priority":10,"exchange":"mail.geo.example"},"content":"10 mail.geo.example."}
 ],"meta":{"current_page":1,"last_page":1,"per_page":200,"total_names":2,"total_records":3}}`

const dnsGeoPreviewBody = `{"status":"success","base_version":8,"current_version":8,"ok":true,"changed":true,"summary":"+1 -0 ~0",
 "diff":[{"op":0,"action":"create","before":null,"after":{"id":null,"name":"shop","fqdn":"shop.geo.example","type":"A","ttl":300,"kind":"literal","content":"203.0.113.30"}}],
 "errors":[],"warnings":[{"path":"ops.0","code":"ttl_low","params":{},"message":"A TTL under 300 makes more queries."}],"effects":[]}`

// dnsGeoFake is an account on Geo DNS: the zone geo.example there, and
// example.com still on the classic layer.
func dnsGeoFake(t *testing.T) *protectFake {
	t.Helper()
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/dns/zones", 200, dnsGeoZonesBody)
	fake.on("GET /api/accounts/acct-uuid/dns/zones/42/records", 200, dnsGeoRecordsBody)
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes/preview", 200, dnsGeoPreviewBody)
	fake.on("POST /api/accounts/acct-uuid/dns/zones/42/changes", 201, `{"status":"success","noop":false,"replayed":false,"change":{"id":900,"summary":"+1 -0 ~0"},"version":9,"serial":2026122503}`)
	fake.on("GET /api/domain/acct-uuid/example.com", 200, dnsClassicRecordsBody)
	previous := dnsNewKey
	dnsNewKey = func() string { return "cdnctl-test-key" }
	t.Cleanup(func() { dnsNewKey = previous })
	return fake
}

// dnsOp returns op number i of a preview or apply request.
func dnsOp(t *testing.T, call protectCall, i int) map[string]any {
	t.Helper()
	ops := arrayMap(call.Body["ops"])
	if i >= len(ops) {
		t.Fatalf("the request carries %d ops, want more than %d: %s", len(ops), i, call.Raw)
	}
	return ops[i]
}
