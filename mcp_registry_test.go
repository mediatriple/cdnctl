package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// mcpToolNames is tools/list of a session, in the order the server answers.
func mcpToolNames(t *testing.T) []string {
	t.Helper()
	answers := mcpSession(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	listed, _ := answers[0]["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, item := range listed {
		names = append(names, strval(item.(map[string]any)["name"]))
	}
	return names
}

// mcpResult decodes the JSON text of a tools/call answer.
func mcpResult(t *testing.T, answer map[string]any) (map[string]any, bool) {
	t.Helper()
	text, isError := mcpText(t, answer)
	var result map[string]any
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		t.Fatalf("the answer is not JSON: %q", text)
	}
	return result, isError
}

func TestMcpListsTheOldToolsThenTheRegisteredOnesInAStableOrder(t *testing.T) {
	englishMessages(t)
	first := mcpToolNames(t)
	second := mcpToolNames(t)
	if strings.Join(first, ",") != strings.Join(second, ",") {
		t.Fatalf("tools/list changes between two calls:\n%v\n%v", first, second)
	}
	old := []string{"project_info", "check", "entitlement", "deploy", "apps_list", "app_show"}
	if strings.Join(first[:len(old)], ",") != strings.Join(old, ",") {
		t.Errorf("the six old tools must come first, in their order: %v", first[:len(old)])
	}
	registered := first[len(old):]
	if !sort.StringsAreSorted(registered) {
		t.Errorf("the registered tools must follow by name: %v", registered)
	}
	for _, want := range []string{
		"whoami", "accounts_list", "packages_list", "purge_paths", "purge_all", "purge_all_status",
		"waf_logs", "waf_event_show", "waf_insights", "waf_exempt", "waf_exclusions_list",
		"logs_status", "logs_grep", "rules_list", "rule_validate", "cert_list",
		"app_logs", "app_status", "app_diagnose", "app_operations", "app_restart", "app_scale", "app_rollback",
		"addons_list", "addon_enable", "jobs_list", "job_run", "buckets_list", "bucket_create",
		"files_list", "files_put", "files_get", "app_resources",
	} {
		if !containsString(registered, want) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
}

// The line this round drew: these are never tools, under any name.
func TestMcpNeverOffersWhatMustStayWithThePerson(t *testing.T) {
	englishMessages(t)
	for _, name := range mcpToolNames(t) {
		for _, banned := range []string{
			"account_delete", "accounts_delete", "account_pause", "account_resume", "account_create",
			"backup_restore", "backups_restore", "db_restore", "waf_off",
			"team_add", "team_update", "team_rm", "team_remove",
			"site_token_create", "deploy_token_create", "acme_token_create",
			"access_key_create", "access_key_rotate", "registry_credential_create", "login",
			"resources_upgrade", "app_resources_upgrade",
		} {
			if name == banned {
				t.Errorf("%s must not be an MCP tool", name)
			}
		}
	}
}

func TestMcpWriteToolsRefuseWithoutConfirmAndSendNothing(t *testing.T) {
	rec := newPlatformRecorder(t)
	dir := t.TempDir()
	local := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(local, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	writes := map[string]string{
		"purge_paths":   `{"account":"acct","paths":["/a.css"]}`,
		"purge_all":     `{"account":"acct"}`,
		"app_restart":   `{"account":"acct","app":"app-1"}`,
		"app_scale":     `{"account":"acct","app":"app-1","replicas":0}`,
		"app_rollback":  `{"account":"acct","app":"app-1","revision":"rev-1"}`,
		"addon_enable":  `{"account":"acct","app":"app-1","type":"redis"}`,
		"job_run":       `{"account":"acct","app":"app-1","job":"job-1"}`,
		"bucket_create": `{"account":"acct","name":"media"}`,
		"files_put":     fmt.Sprintf(`{"account":"acct","file":%q,"target_path":"/a.txt"}`, local),
	}
	var names []string
	for name := range writes {
		names = append(names, name)
	}
	sort.Strings(names)
	var lines []string
	for i, name := range names {
		lines = append(lines, mcpCallLine(i+1, name, writes[name]))
	}
	answers := mcpSession(t, lines...)
	for i, name := range names {
		text, isError := mcpText(t, answers[i])
		if !isError || !strings.Contains(text, `"confirm": true`) || !strings.Contains(text, "Nothing was sent") {
			t.Errorf("%s without confirm: isError %v, %q", name, isError, text)
		}
	}
	if len(rec.calls) != 0 {
		t.Fatalf("a refused write sent requests: %v", rec.calls)
	}

	// With confirm each one runs, and is one request.
	want := map[string]string{
		"purge_paths":   "POST purge_management/acct/purge",
		"purge_all":     "POST purge_management/acct/purge_all",
		"app_restart":   "POST accounts/acct/platform/container/apps/app-1/restart",
		"app_scale":     "POST accounts/acct/platform/container/apps/app-1/scale",
		"app_rollback":  "POST accounts/acct/platform/container/apps/app-1/rollback",
		"addon_enable":  "POST accounts/acct/platform/container/apps/app-1/addons/redis",
		"job_run":       "POST accounts/acct/platform/container/apps/app-1/scheduled-jobs/job-1/run",
		"bucket_create": "POST accounts/acct/platform/container/object-storage/buckets",
		"files_put":     "POST accounts/acct/files/put",
	}
	lines = nil
	for i, name := range names {
		lines = append(lines, mcpCallLine(i+1, name, strings.TrimSuffix(writes[name], "}")+`,"confirm":true}`))
	}
	answers = mcpSession(t, lines...)
	for i, name := range names {
		result, isError := mcpResult(t, answers[i])
		if isError || result["succeeded"] != true {
			t.Errorf("%s with confirm: isError %v, %v", name, isError, result)
		}
		if i >= len(rec.calls) || rec.calls[i] != want[name] {
			t.Errorf("%s: call %d is %v, want %s", name, i, rec.calls, want[name])
		}
	}
	if got := rec.bodyOf("POST purge_management/acct/purge"); fmt.Sprint(got["paths"]) != "[/a.css]" || got["type"] != "exact" {
		t.Errorf("purge_paths body: %v", got)
	}
	if got := rec.bodyOf("POST accounts/acct/platform/container/apps/app-1/scale"); got["replicas"] != float64(0) {
		t.Errorf("app_scale body: %v", got)
	}
}

// required() and resolveAccount() end the process. A tool must find a missing
// argument itself: every answer here is an error and the session goes on to
// its last line, which only a living server answers.
func TestMcpMissingArgumentsAreErrorsAndTheServerLives(t *testing.T) {
	rec := newPlatformRecorder(t)
	answers := mcpSession(t,
		mcpCallLine(1, "app_logs", `{"account":"acct"}`),
		mcpCallLine(2, "app_status", `{}`),
		mcpCallLine(3, "app_scale", `{"account":"acct","app":"app-1","confirm":true}`),
		mcpCallLine(4, "app_rollback", `{"account":"acct","app":"app-1","confirm":true}`),
		mcpCallLine(5, "job_run", `{"account":"acct","app":"app-1","confirm":true}`),
		mcpCallLine(6, "purge_paths", `{"account":"acct","paths":[],"confirm":true}`),
		mcpCallLine(7, "files_put", `{"account":"acct","file":"x","confirm":true}`),
		mcpCallLine(8, "files_get", `{"account":"acct"}`),
		mcpCallLine(9, "waf_event_show", `{"account":"acct"}`),
		mcpCallLine(10, "logs_grep", `{"account":"acct"}`),
		mcpCallLine(11, "rule_validate", `{"account":"acct"}`),
		mcpCallLine(12, "addon_enable", `{"account":"acct","app":"app-1","type":"oracle","confirm":true}`),
		mcpCallLine(13, "app_restart", `{"account":"acct","app":"--yes","confirm":true}`),
		mcpCallLine(14, "bucket_create", `{"account":"acct","confirm":true}`),
		mcpCallLine(15, "app_resources", `{"account":"acct"}`),
		mcpCallLine(16, "purge_all", `{"confirm":true}`),
		`{"jsonrpc":"2.0","id":99,"method":"ping"}`,
	)
	for i, answer := range answers[:16] {
		text, isError := mcpText(t, answer)
		if !isError || !(strings.Contains(text, "is required") || strings.Contains(text, "must")) {
			t.Errorf("call %d: isError %v, %q", i+1, isError, text)
		}
	}
	if answers[16]["result"] == nil {
		t.Errorf("the server did not answer the ping after the refused calls: %v", answers[16])
	}
	if len(rec.calls) != 0 {
		t.Errorf("a call with a missing argument sent requests: %v", rec.calls)
	}
}

func TestMcpReadToolsRunTheirCommandAndCarryItsAnswer(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/acct/platform/container/apps/app-1/logs", 200, `{"status":"success","logs":"line one\nline two"}`)
	rec.on("GET accounts/acct/platform/container/apps/app-1/status", 404, `{"status":"error","message":"Container app not found"}`)
	rec.on("GET accounts/acct/platform/container/apps/app-1/resources/options", 200, resourceOptionsAnswer)
	rec.on("GET purge_management/acct/purge_all_status", 200, `{"status":"success","state":"idle"}`)
	t.Setenv("CDN_ACCOUNT", "acct")

	answers := mcpSession(t,
		mcpCallLine(1, "app_logs", `{"app":"app-1","tail":5,"previous":true}`),
		mcpCallLine(2, "app_status", `{"app":"app-1"}`),
		mcpCallLine(3, "app_resources", `{"app":"app-1"}`),
		mcpCallLine(4, "purge_all_status", `{"account":"acct"}`),
		mcpCallLine(5, "files_list", `{"path":"/assets"}`),
	)

	result, isError := mcpResult(t, answers[0])
	output, _ := result["output"].(map[string]any)
	if isError || result["succeeded"] != true || output["logs"] != "line one\nline two" {
		t.Errorf("app_logs: isError %v, %v", isError, result)
	}
	if rec.queries[0] != "tail=5&previous=1" {
		t.Errorf("app_logs query: %q", rec.queries[0])
	}

	// A refusal is an error answer that still carries what the API said.
	result, isError = mcpResult(t, answers[1])
	output, _ = result["output"].(map[string]any)
	if !isError || result["succeeded"] != false || result["exit_code"] != float64(1) || output["message"] != "Container app not found" {
		t.Errorf("app_status on a missing app: isError %v, %v", isError, result)
	}

	result, isError = mcpResult(t, answers[2])
	output, _ = result["output"].(map[string]any)
	if isError || childMap(childMap(output, "options"), "current")["cpu_millicores"] != float64(500) {
		t.Errorf("app_resources: isError %v, %v", isError, result)
	}

	if result, isError = mcpResult(t, answers[3]); isError || result["succeeded"] != true {
		t.Errorf("purge_all_status: isError %v, %v", isError, result)
	}
	if got := rec.bodyOf("POST accounts/acct/files/list"); got["path"] != "/assets" {
		t.Errorf("files_list body: %v", got)
	}
}

// waf_exempt previews unless the call says dry_run false: the preview route is
// a POST that writes nothing, the real one is the exclusions route.
func TestMcpWafExemptPreviewsByDefault(t *testing.T) {
	rec := newPlatformRecorder(t)
	answers := mcpSession(t,
		mcpCallLine(1, "waf_exempt", `{"account":"acct","ref":"5c0f9a3b1d2e"}`),
		mcpCallLine(2, "waf_exempt", `{"account":"acct","ref":"--dry-run"}`),
	)
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "dash") {
		t.Errorf("a ref that looks like a flag must be refused: %v %q", isError, text)
	}
	for _, call := range rec.calls {
		if call == "POST accounts/acct/waf/exclusions" {
			t.Fatalf("waf_exempt without dry_run false wrote an exception: %v", rec.calls)
		}
	}
	if len(rec.calls) == 0 {
		t.Fatalf("the preview should have looked the block up")
	}
}
