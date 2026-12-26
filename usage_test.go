package main

import (
	"strings"
	"testing"
)

const usageQuotaBody = `{"status":"success","quota":{"quota_gb":250,"package_quota_gb":200,"bonus_gb":50,
"traffic_gb":10.5,"storage_peak_gb":2,"used_gb":12.75,"remaining_gb":237.25,"percent":5,
"period_start":"2026-12-01","period_end":"2026-12-31","package_name":"Kurumsal 200 GB",
"components":{"traffic":{"pool_gb":10.5,"measure_only":false},"storage":{"pool_gb":2,"measure_only":false},
"purge":{"pool_gb":0,"measure_only":false},"db_backups":{"pool_gb":0.25,"measure_only":false},"new_meter":{"pool_gb":0.01}}}}`

func TestUsageQuotaPrintsThePoolAndWhatUsedIt(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 200, usageQuotaBody)

	stdout, stderr, code, _ := protectRun(t, "usage", "quota", "--account", protectAccount)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		"Package    Kurumsal 200 GB",
		"Period     2026-12-01 - 2026-12-31",
		"Quota      250.00 GB (package 200.00 GB + bonus 50.00 GB)",
		"Used       12.75 GB (5%)",
		"Remaining  237.25 GB",
		"Traffic                         10.50",
		"Storage (highest of the month)  2.00",
		"Database backups                0.25",
		"new meter                       0.01",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "Cache purges") {
		t.Errorf("a line that used nothing is printed:\n%s", stdout)
	}
	// Largest first.
	if strings.Index(stdout, "Traffic  ") > strings.Index(stdout, "Storage (highest") {
		t.Errorf("lines are not sorted by use:\n%s", stdout)
	}
	if call := fake.only("GET", "/api/accounts/acct-uuid/quota"); call.Lang != "en" || call.Auth != "Bearer test-token" {
		t.Errorf("headers: %+v", call)
	}
}

func TestUsageQuotaJSONIsTheAPIAnswer(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 200, usageQuotaBody)
	stdout, _, code, _ := protectRun(t, "usage", "quota", "--account", protectAccount, "--format", "json")
	got := oneJSONObject(t, stdout)
	if code != 0 || got["status"] != "success" || childMap(got, "quota")["package_name"] != "Kurumsal 200 GB" {
		t.Fatalf("exit %d, %v", code, got)
	}
}

func TestUsageQuotaWithoutAPackageQuota(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 200, `{"status":"success","quota":{"quota_gb":null,"used_gb":1.5,"remaining_gb":null,"percent":null,"period_start":"2026-12-01","period_end":"2026-12-31","components":[]}}`)
	stdout, _, code, _ := protectRun(t, "usage", "quota", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "this package has no monthly quota") || strings.Contains(stdout, "Remaining") || !strings.Contains(stdout, "Used    1.50 GB\n") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
}

func TestUsageQuotaRefusalsExitOne(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 404, `{"status":"error","message":"Account not found"}`)
	_, _, code, message := protectRun(t, "usage", "quota", "--account", protectAccount)
	if code != 1 || message != "The quota could not be read: Account not found" {
		t.Fatalf("exit %d, %q", code, message)
	}
	stdout, _, code, _ := protectRun(t, "usage", "quota", "--account", protectAccount, "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["message"] != "Account not found" {
		t.Fatalf("json: exit %d, %v", code, got)
	}
}

func TestUsagePlatformListsSnapshotsAndRefreshesFirst(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/accounts/acct-uuid/platform/usage/refresh", 200, `{"status":"success","message":"Platform usage snapshot refreshed."}`)
	fake.on("GET /api/accounts/acct-uuid/platform/usage", 200, `{"status":"success",
"current":{"platform_type":"container","period_start":"2026-12-25T10:00:00+00:00","period_end":"2026-12-25T11:00:00+00:00","object_storage_usage_bytes":1073741824,"persistent_storage_usage_bytes":2048,"database_usage_bytes":0,"edge_egress_bytes":5242880},
"snapshots":[{"period_end":"2026-12-25T11:00:00.000000Z","object_storage_usage_bytes":1073741824,"persistent_storage_usage_bytes":2048,"database_usage_bytes":0,"edge_egress_bytes":5242880}]}`)

	stdout, _, code, _ := protectRun(t, "usage", "platform", "--refresh", "--limit", "5", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Object storage  1.0 GiB") || !strings.Contains(strings.Join(strings.Fields(stdout), " "), "1.0 GiB 2.0 KiB 0 B 5.0 MiB") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if got := fake.seen(); got != "POST /api/accounts/acct-uuid/platform/usage/refresh, GET /api/accounts/acct-uuid/platform/usage?limit=5" {
		t.Errorf("requests: %s", got)
	}

	// Without --refresh nothing is written; the default limit is 30.
	fake.calls = nil
	if _, _, code, _ := protectRun(t, "usage", "platform", "--account", protectAccount); code != 0 || fake.seen() != "GET /api/accounts/acct-uuid/platform/usage?limit=30" {
		t.Errorf("exit %d, requests: %s", code, fake.seen())
	}
}

func TestUsagePlatformRefreshRefusedStopsBeforeTheRead(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/accounts/acct-uuid/platform/usage/refresh", 403, `{"status":"error","message":"Read-only role"}`)
	_, _, code, message := protectRun(t, "usage", "platform", "--refresh", "--account", protectAccount)
	if code != 1 || message != "A new usage snapshot could not be taken: Read-only role" || fake.count("GET", "/api/") != 0 {
		t.Fatalf("exit %d, %q, requests: %s", code, message, fake.seen())
	}
}

func TestUsageBadCallsExitTwoWithoutARequest(t *testing.T) {
	fake := newProtectFake(t)
	for _, args := range [][]string{
		{"usage"},
		{"usage", "bandwidth"},
		{"usage", "quota", "extra"},
		{"usage", "quota", "--format", "xml", "--account", protectAccount},
		{"usage", "platform", "--limit", "0", "--account", protectAccount},
		{"usage", "platform", "--limit", "many", "--account", protectAccount},
		{"usage", "quota", "--zone", "example.com"},
	} {
		if _, _, code, _ := protectRun(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
}

func TestUsageSpeaksTurkish(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 200, usageQuotaBody)
	t.Setenv("CDNCTL_LANG", "tr")
	stdout, _, code, _ := protectRun(t, "usage", "quota", "--account", protectAccount)
	if code != 0 || !strings.Contains(stdout, "Kalan") || !strings.Contains(stdout, "Veritabanı yedekleri") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if call := fake.only("GET", "/api/accounts/acct-uuid/quota"); call.Lang != "tr" {
		t.Errorf("Accept-Language %q, want tr", call.Lang)
	}
}

func TestUsageMcpTools(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/quota", 200, usageQuotaBody)
	fake.on("GET /api/accounts/acct-uuid/platform/usage", 200, `{"status":"success","current":null,"snapshots":[]}`)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "usage_quota", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "usage_platform", `{"account":"acct-uuid","limit":3}`),
		mcpCallLine(4, "usage_platform", `{"account":"acct-uuid","limit":500}`),
		mcpCallLine(5, "usage_quota", `{}`),
	)
	names := protectToolNames(t, answers[0])
	for _, want := range []string{"usage_quota", "usage_platform"} {
		if !containsString(names, want) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"succeeded": true`) || !strings.Contains(text, `"package_name": "Kurumsal 200 GB"`) {
		t.Errorf("usage_quota: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("usage_platform: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, "limit must be between") {
		t.Errorf("usage_platform with a bad limit: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[4]); !isError || !strings.Contains(text, "account is required") {
		t.Errorf("usage_quota without an account: isError %v, %s", isError, text)
	}
	if got := fake.seen(); got != "GET /api/accounts/acct-uuid/quota, GET /api/accounts/acct-uuid/platform/usage?limit=3" {
		t.Errorf("requests: %s", got)
	}
}
