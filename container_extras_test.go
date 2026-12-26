package main

import (
	"strings"
	"testing"
)

const appBase = "accounts/acct/platform/container/apps/app-1"

const healthyAnswer = `{"status":"success","health":{"app_uuid":"app-1","runtime_status":"running","desired_state":"running",
  "limits":{"cpu_millicores":500,"memory_mb":512,"replicas":2},
  "usage":{"measured":true,"cpu_millicores":120,"memory_mb":300,"cpu_percent":24,"memory_percent":59},
  "pods":[],"ready_replicas":2,"addons":[{"kind":"postgres","healthy":true,"ready":1,"replicas":1,"restarts":0,"reason":null}],
  "last_error":null,"conditions":[],"checked_at":"2026-12-25T10:00:00+00:00"}}`

const unhealthyAnswer = `{"status":"success","health":{"app_uuid":"app-1","runtime_status":"deploying","desired_state":"running",
  "limits":{"cpu_millicores":500,"memory_mb":512,"replicas":1},
  "usage":{"measured":false,"cpu_millicores":null,"memory_mb":null,"cpu_percent":null,"memory_percent":null},
  "pods":[{"name":"ca-x","phase":"Running","ready":false,"restarts":7,"waiting_reason":"CrashLoopBackOff","oom":null}],
  "ready_replicas":0,"addons":[{"kind":"redis","healthy":false,"ready":0,"replicas":1,"restarts":3,"reason":"CrashLoopBackOff"}],
  "last_error":{"reason":"CrashLoopBackOff","exit_code":1,"log_line":"ModuleNotFoundError: No module named 'flask'"},
  "conditions":[
    {"code":"addon_down","severity":"error","data":{"kind":"redis","reason":"CrashLoopBackOff"}},
    {"code":"not_running","severity":"error","ops_severity":"error","data":{"runtime_status":"deploying","ready":0,"replicas":1}},
    {"code":"crash_loop","severity":"error","data":{"reason":"CrashLoopBackOff","ready":0}},
    {"code":"high_restarts","severity":"warning","data":{"restarts":7,"stable_for_minutes":2}}],
  "checked_at":"2026-12-25T10:00:00+00:00"}}`

func TestAppsHealthExitsOneOnlyWhenSomethingIsAnError(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)

	rec.on("GET "+appBase+"/health", 200, healthyAnswer)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "health", "--account", "acct", "--app", "app-1"})
	})
	if err != nil {
		t.Fatalf("healthy app: %v", err)
	}
	for _, want := range []string{"State      running", "Copies     2 / 2", "CPU        120 / 500 m (24%)", "Memory     300 / 512 MB (59%)", "Add-on     postgres: healthy", "Healthy: nothing needs attention."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("healthy output lacks %q:\n%s", want, stdout)
		}
	}

	rec.on("GET "+appBase+"/health", 200, unhealthyAnswer)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "health", "--account", "acct", "--app", "app-1"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || exit.message != "The app is not healthy." {
		t.Fatalf("unhealthy app: %#v", err)
	}
	for _, want := range []string{
		"Usage      not measured yet",
		"Add-on     redis: NOT healthy (CrashLoopBackOff)",
		"[error] The redis add-on is down (CrashLoopBackOff).",
		"[error] The app is down: no copy is ready (state: deploying).",
		"[error] A copy cannot start: CrashLoopBackOff.",
		"[warning] The app restarted 7 times recently.",
		"Last error CrashLoopBackOff (exit 1): ModuleNotFoundError: No module named 'flask'",
		"`cdnctl container apps logs --app <app_uuid>`",
		"`cdnctl container apps resources options --app <app_uuid>`",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("unhealthy output lacks %q:\n%s", want, stdout)
		}
	}

	// --json: the snapshot, and still exit 1.
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "health", "--account", "acct", "--app", "app-1", "--json"})
	})
	if got := oneJSONObject(t, stdout); exitCodeOf(err) != 1 || childMap(got, "health")["runtime_status"] != "deploying" {
		t.Errorf("unhealthy --json: exit %d, %v", exitCodeOf(err), got)
	}

	// A warning alone is not a failure.
	rec.on("GET "+appBase+"/health", 200, `{"status":"success","health":{"runtime_status":"running","limits":{"replicas":1},"usage":{"measured":false},"ready_replicas":1,"addons":[],
	  "conditions":[{"code":"memory_high","severity":"warning","data":{"used_mb":480,"limit_mb":512}},{"code":"resources_starter","severity":"advice","data":{}}]}}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "health", "--account", "acct", "--app", "app-1"})
	})
	if err != nil || !strings.Contains(stdout, "[warning] Memory use is close to the limit: 480 of 512 MB.") || !strings.Contains(stdout, "[advice] Advice: the app runs on the smallest resources.") {
		t.Errorf("warnings only: err %v\n%s", err, stdout)
	}

	rec.on("GET "+appBase+"/health", 404, `{"status":"error","message":"Container app not found"}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "health", "--account", "acct", "--app", "app-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The health of the app could not be read: Container app not found" {
		t.Errorf("unknown app: %#v", err)
	}
}

func TestAppsDeleteSaysWhichConfirmationTheApiWants(t *testing.T) {
	rec := newPlatformRecorder(t)

	rec.on("DELETE "+appBase, 409, `{"status":"error","code":"hostnames_attached","hostnames":["a.example.com","b.example.com"],"without_rule":["b.example.com"],"message":"This app serves a.example.com, b.example.com."}`)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "delete", "--account", "acct", "--app", "app-1", "--yes"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "--release-hostnames a.example.com,b.example.com") || !strings.Contains(exit.message, "nowhere to go until they are pointed somewhere else: b.example.com") {
		t.Fatalf("hostnames_attached: %#v", err)
	}
	if got := oneJSONObject(t, stdout); got["code"] != "hostnames_attached" {
		t.Errorf("the API's answer is still printed: %v", got)
	}
	if body := rec.bodyOf("DELETE " + appBase); len(body) != 0 {
		t.Errorf("a plain delete sends no confirmation: %v", body)
	}

	rec.on("DELETE "+appBase, 409, `{"status":"error","code":"shared_data_dependency","peer":"shop-test","message":"This app holds the database/storage shared with \"shop-test\"."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "delete", "--account", "acct", "--app", "app-1", "--yes", "--release-hostnames", "b.example.com, a.example.com"})
	})
	exit, _ = isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "that shop-test uses too") || !strings.Contains(exit.message, "--confirm-shared-data-loss") {
		t.Fatalf("shared_data_dependency: %#v", err)
	}
	if body := rec.bodies[len(rec.bodies)-1]; body["release_hostnames"] != "b.example.com,a.example.com" {
		t.Errorf("--release-hostnames should be sent as a comma list: %v", body)
	}

	rec.on("DELETE "+appBase, 202, `{"status":"success","message":"Container app delete queued.","deleted":["app-1"],"cascade":false}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "delete", "--account", "acct", "--app", "app-1", "--yes", "--release-hostnames", "a.example.com,b.example.com", "--confirm-shared-data-loss"})
	})
	if got := oneJSONObject(t, stdout); err != nil || got["message"] != "Container app delete queued." {
		t.Fatalf("confirmed delete: %v, %v", err, got)
	}
	if body := rec.bodies[len(rec.bodies)-1]; body["confirm_shared_data_loss"] != true || body["release_hostnames"] != "a.example.com,b.example.com" {
		t.Errorf("confirmed delete body: %v", body)
	}

	// Any other refusal: the JSON and a bare exit 1, as every printed answer.
	rec.on("DELETE "+appBase, 404, `{"status":"error","message":"Container app not found"}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "delete", "--account", "acct", "--app", "app-1", "--yes"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "" {
		t.Errorf("plain refusal: %#v", err)
	}
}

func TestUnexposeAndSyncFromProdNeedYes(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	for _, command := range [][]string{
		{"container", "apps", "unexpose", "--account", "acct", "--app", "app-1"},
		{"container", "apps", "sync-from-prod", "--account", "acct", "--app", "app-1"},
		{"container", "apps", "unexpose", "--account", "acct", "--yes"},
		{"container", "apps", "health", "--account", "acct"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exitCodeOf(err), rec.calls)
		}
	}

	rec.on("DELETE "+appBase+"/expose", 202, `{"status":"success","message":"App public subdomain detached.","detached_subdomain":"demo.example-apps.net"}`)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "unexpose", "--yes", "--account", "acct", "--app", "app-1"})
	})
	if err != nil || !strings.Contains(stdout, "The public address demo.example-apps.net is being removed from the app.") {
		t.Errorf("unexpose: %v\n%s", err, stdout)
	}
	rec.on("DELETE "+appBase+"/expose", 200, `{"status":"success","message":"App has no public subdomain to detach.","public_subdomain":null}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "unexpose", "--yes", "--account", "acct", "--app", "app-1"})
	})
	if err != nil || !strings.Contains(stdout, "The app has no public address. Nothing was changed.") {
		t.Errorf("unexpose without an address: %v\n%s", err, stdout)
	}

	rec.on("POST "+appBase+"/env/sync-from-prod", 200, `{"status":"success","message":"Test copy synced to the production build.","result":{"status":"success","operation_uuid":"op-1","image":"registry.example.com/acct/shop:t9"}}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "sync-from-prod", "--yes", "--account", "acct", "--app", "app-1"})
	})
	if err != nil || !strings.Contains(stdout, "redeployed with production's build (registry.example.com/acct/shop:t9)") {
		t.Errorf("sync-from-prod: %v\n%s", err, stdout)
	}
	rec.on("POST "+appBase+"/env/sync-from-prod", 200, `{"status":"success","result":{"status":"success","already_in_sync":true,"image":"x"}}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "sync-from-prod", "--yes", "--account", "acct", "--app", "app-1"})
	})
	if err != nil || !strings.Contains(stdout, "already runs production's build") {
		t.Errorf("sync-from-prod in sync: %v\n%s", err, stdout)
	}
	rec.on("POST "+appBase+"/env/sync-from-prod", 422, `{"status":"error","message":"Only a test copy paired with a production app can be synced."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "sync-from-prod", "--yes", "--account", "acct", "--app", "app-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The test copy was not synced: Only a test copy paired with a production app can be synced." {
		t.Errorf("sync-from-prod refused: %#v", err)
	}
}

func TestImageInspect(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	rec.on("POST "+containerBase+"/image/insight", 200, `{"status":"success","insight":{"image":"postgres:17","inspected":true,"error":null,
	  "label":"PostgreSQL","summary":"A relational database.","docs":"https://example.org/postgres","notes":["Needs a volume to keep its data."],
	  "declares":{"ports":[5432],"volumes":["/var/lib/postgresql/data"],"user":"postgres"},
	  "variables":[{"name":"POSTGRES_PASSWORD","level":"required","description":"Superuser password.","secret":true},{"name":"POSTGRES_DB","level":"optional","description":"Database to create.","secret":false}]}}`)

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "image", "inspect", "--account", "acct", "--image", "postgres", "--tag", "17", "--registry-credential", "cred-1"})
	})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	body := rec.bodyOf("POST " + containerBase + "/image/insight")
	if body["image"] != "postgres" || body["tag"] != "17" || body["registry_credential_uuid"] != "cred-1" || body["scan"] != true {
		t.Errorf("inspect body: %v", body)
	}
	for _, want := range []string{
		"Image      postgres:17", "Known as   PostgreSQL. A relational database.", "Ports      5432", "Volumes    /var/lib/postgresql/data", "Runs as    postgres",
		"POSTGRES_PASSWORD  required  secret  Superuser password.", "POSTGRES_DB        optional          Database to create.", "- Needs a volume to keep its data.",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("inspect lacks %q:\n%s", want, stdout)
		}
	}

	// The registry did not let the image be read: what is known is printed, exit 1.
	rec.on("POST "+containerBase+"/image/insight", 200, `{"status":"success","insight":{"image":"acme/private:1","inspected":false,"error":"The registry asked for a login.","variables":[],"notes":[],"declares":[]}}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "image", "inspect", "--account", "acct", "--image", "acme/private", "--no-scan"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The image could not be inspected: The registry asked for a login." {
		t.Errorf("unreadable image: %#v", err)
	}
	if body := rec.bodies[len(rec.bodies)-1]; body["scan"] != false {
		t.Errorf("--no-scan body: %v", body)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	_, _, err = captureOutput(t, func() error { return run([]string{"container", "image", "inspect", "--account", "acct"}) })
	if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
		t.Errorf("inspect without --image: exit %d, calls %v", exitCodeOf(err), rec.calls)
	}
}

func TestUsageRefreshAndActivity(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("POST "+containerBase+"/usage/refresh", 200, `{"status":"success","message":"Managed Container usage snapshot refreshed.","current":{"apps":2}}`)
	rec.on("GET "+containerBase+"/activity", 200, `{"status":"success","activity":[
	  {"uuid":"op-2","operation_type":"container_app_deploy","status":"failed","step":"runtime_failed","last_error":"CrashLoopBackOff","created_at":"2026-12-25T09:30:00+00:00","actor":{"user_id":4,"email":"dev@example.com","ip":"203.0.113.9"}},
	  {"uuid":"op-1","operation_type":"object_storage_bucket_create","status":"success","step":"bucket_active","last_error":null,"created_at":"2026-12-24T18:02:00+00:00","actor":null}]}`)

	stdout, _, err := captureOutput(t, func() error { return run([]string{"container", "usage", "--account", "acct", "--refresh"}) })
	if got := oneJSONObject(t, stdout); err != nil || got["message"] != "Managed Container usage snapshot refreshed." {
		t.Fatalf("usage --refresh: %v, %v", err, got)
	}
	// Without the flag it is the read it always was.
	if _, _, err := captureOutput(t, func() error { return run([]string{"container", "usage", "--account", "acct"}) }); err != nil {
		t.Fatal(err)
	}
	if got := rec.joined(); got != "POST "+containerBase+"/usage/refresh, GET "+containerBase+"/usage" {
		t.Errorf("usage calls: %s", got)
	}

	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "activity", "--account", "acct", "--limit", "2", "--format", "table"})
	})
	if err != nil {
		t.Fatalf("activity: %v", err)
	}
	for _, want := range []string{
		"WHEN              WHAT                          STATUS   BY               ERROR",
		"2026-12-25 09:30  container_app_deploy          failed   dev@example.com  CrashLoopBackOff",
		"2026-12-24 18:02  object_storage_bucket_create  success  -                -",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("activity lacks %q:\n%s", want, stdout)
		}
	}
	if rec.queries[len(rec.queries)-1] != "limit=2" {
		t.Errorf("activity query: %q", rec.queries[len(rec.queries)-1])
	}
	// The address the request came from is the API's to keep: the table does not print it.
	if strings.Contains(stdout, "203.0.113.9") {
		t.Errorf("the table prints the actor's IP address:\n%s", stdout)
	}

	_, _, err = captureOutput(t, func() error { return run([]string{"container", "activity", "--account", "acct", "--limit", "0"}) })
	if exitCodeOf(err) != 2 {
		t.Errorf("--limit 0: exit %d", exitCodeOf(err))
	}
}

func TestContainerExtrasMcpTools(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET "+appBase+"/health", 200, unhealthyAnswer)
	rec.on("POST "+containerBase+"/image/insight", 200, `{"status":"success","insight":{"image":"nginx:latest","inspected":true,"error":null,"variables":[]}}`)
	answers := mcpSession(t,
		mcpCallLine(1, "app_health", `{"account":"acct","app":"app-1"}`),
		mcpCallLine(2, "image_inspect", `{"account":"acct","image":"nginx"}`),
		mcpCallLine(3, "container_activity", `{"account":"acct","limit":5}`),
		mcpCallLine(4, "image_inspect", `{"account":"acct"}`),
	)
	result, isError := mcpResult(t, answers[0])
	output, _ := result["output"].(map[string]any)
	if !isError || result["exit_code"] != float64(1) || childMap(output, "health")["runtime_status"] != "deploying" {
		t.Errorf("app_health of an unhealthy app: isError %v, %v", isError, result)
	}
	if result, isError = mcpResult(t, answers[1]); isError || result["succeeded"] != true {
		t.Errorf("image_inspect: %v %v", isError, result)
	}
	if result, isError = mcpResult(t, answers[2]); isError || result["succeeded"] != true || rec.queries[2] != "limit=5" {
		t.Errorf("container_activity: %v %v (query %q)", isError, result, rec.queries[2])
	}
	if text, isError := mcpText(t, answers[3]); !isError || !strings.Contains(text, "image is required") {
		t.Errorf("image_inspect without image: %v %q", isError, text)
	}
}
