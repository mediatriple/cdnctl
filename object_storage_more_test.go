package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bucketsBase = "accounts/acct/platform/container/object-storage/buckets"

func TestBucketsUpdateSendsOnlyWhatIsNamed(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("PATCH "+bucketsBase+"/b-1", 200, `{"status":"success","message":"Object storage bucket settings updated.","bucket":{"uuid":"b-1","name":"media","visibility":"private","quota_mb":500}}`)
	asPerson(t)
	cors := filepath.Join(t.TempDir(), "cors.json")
	if err := os.WriteFile(cors, []byte(`[{"AllowedOrigins":["https://example.com"],"AllowedMethods":["GET"]}]`), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--quota-mb", "500", "--cors-file", cors})
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	body := rec.bodyOf("PATCH " + bucketsBase + "/b-1")
	rules, _ := body["cors"].([]any)
	if body["quota_mb"] != float64(500) || len(rules) != 1 || len(body) != 2 {
		t.Errorf("body should hold quota_mb and cors only: %v", body)
	}
	for _, want := range []string{"Bucket media updated. The change is in effect now.", "Size limit: 500 MB.", "The CORS rules are replaced by the file's."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("update lacks %q:\n%s", want, stdout)
		}
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--no-quota", "--no-cors", "--visibility", "private"})
	}); err != nil {
		t.Fatalf("update --no-quota --no-cors: %v", err)
	}
	body = rec.bodyOf("PATCH " + bucketsBase + "/b-1")
	if body["clear_quota"] != true || body["clear_cors"] != true || body["visibility"] != "private" || len(body) != 3 {
		t.Errorf("body: %v", body)
	}
}

func TestBucketsUpdatePublicNeedsYesBeforeAnyRequest(t *testing.T) {
	rec := newPlatformRecorder(t)
	_, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--visibility", "public"})
	})
	exit, _ := isExitError(err)
	if exit.code != 2 || len(rec.calls) != 0 || !strings.Contains(exit.message, "--yes") {
		t.Fatalf("public without --yes: %#v, calls %v", err, rec.calls)
	}

	// --yes is a switch here: the word after it is not swallowed.
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "update", "--yes", "--bucket", "b-1", "--account", "acct", "--visibility", "public", "--format", "table"})
	})
	if err != nil || rec.bodyOf("PATCH " + bucketsBase + "/b-1")["visibility"] != "public" {
		t.Fatalf("public with --yes: %v, calls %v", err, rec.calls)
	}
	if !strings.Contains(stdout, "Anyone with the address can now read the objects of this bucket.") {
		t.Errorf("the outcome should say what public means:\n%s", stdout)
	}
}

func TestBucketsUpdateRefusals(t *testing.T) {
	rec := newPlatformRecorder(t)
	notJSON := filepath.Join(t.TempDir(), "cors.json")
	if err := os.WriteFile(notJSON, []byte(`"GET"`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range [][]string{
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1"},
		{"object-storage", "buckets", "update", "--account", "acct", "--quota-mb", "5"},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--quota-mb", "0"},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--quota-mb", "5", "--no-quota"},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--visibility", "open"},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--cors-file", notJSON},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--cors-file", notJSON + ".missing"},
		{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--cors-file", notJSON, "--no-cors"},
		{"object-storage", "buckets", "retry", "--account", "acct"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exitCodeOf(err), rec.calls)
		}
	}

	// The API's refusal: exit 1, its words, and for a program the JSON too.
	rec.on("PATCH "+bucketsBase+"/b-1", 422, `{"message":"The given data was invalid.","errors":{"object_storage":["Object storage is not ready yet."]}}`)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "update", "--account", "acct", "--bucket", "b-1", "--no-quota"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "The bucket was not changed:") || !strings.Contains(exit.message, "object_storage: Object storage is not ready yet.") {
		t.Errorf("refused update: %#v", err)
	}
	if got := oneJSONObject(t, stdout); got["message"] != "The given data was invalid." {
		t.Errorf("a program should still get the answer: %v", got)
	}
}

func TestBucketsRetry(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	rec.on("POST "+bucketsBase+"/b-1/retry", 200, `{"status":"success","message":"Object storage bucket created.","bucket":{"uuid":"b-1","name":"media","status":"active"}}`)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "retry", "--account", "acct", "--bucket", "b-1"})
	})
	if err != nil || !strings.Contains(stdout, "Bucket media is created and ready to use.") {
		t.Fatalf("retry: %v\n%s", err, stdout)
	}

	rec.on("POST "+bucketsBase+"/b-1/retry", 422, `{"status":"error","message":"Object storage bucket creation failed again.","bucket":{"uuid":"b-1","name":"media","status":"failed","last_error":"The name is taken."}}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "retry", "--account", "acct", "--bucket", "b-1"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "Object storage bucket creation failed again.") || !strings.Contains(exit.message, "The name is taken.") {
		t.Errorf("failed retry: %#v", err)
	}

	rec.on("POST "+bucketsBase+"/b-1/retry", 409, `{"status":"error","message":"Only a bucket whose creation failed can be retried."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "retry", "--account", "acct", "--bucket", "b-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "Only a bucket whose creation failed can be retried.") {
		t.Errorf("retry of a healthy bucket: %#v", err)
	}
}

func TestBucketsCreateSendsRegionLimitAndCors(t *testing.T) {
	rec := newPlatformRecorder(t)
	cors := filepath.Join(t.TempDir(), "cors.json")
	if err := os.WriteFile(cors, []byte(`{"CORSRules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "create", "--account", "acct", "--name", "media", "--region", "eu-1", "--quota-mb", "1024", "--cors-file", cors})
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	body := rec.bodyOf("POST " + bucketsBase)
	if body["name"] != "media" || body["visibility"] != "private" || body["region"] != "eu-1" || body["quota_mb"] != float64(1024) || body["cors"] == nil {
		t.Errorf("create body: %v", body)
	}
	if got := oneJSONObject(t, stdout); got["status"] != "success" {
		t.Errorf("create prints the API's answer: %v", got)
	}

	// As before: the name and nothing else.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "buckets", "create", "--account", "acct", "--name", "plain"})
	}); err != nil {
		t.Fatal(err)
	}
	if body := rec.bodyOf("POST " + bucketsBase); len(body) != 2 || body["visibility"] != "private" {
		t.Errorf("plain create body: %v", body)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	_, _, err = captureOutput(t, func() error { return run([]string{"object-storage", "buckets", "create", "--account", "acct"}) })
	if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
		t.Errorf("create without --name: exit %d, calls %v", exitCodeOf(err), rec.calls)
	}
}

const bucketsWithKeys = `{"status":"success","buckets":[
  {"uuid":"b-1","name":"media","status":"active","access_keys":[
     {"uuid":"k-1","name":"app","access_key":"AKIAEXAMPLE1","secret_key":"MUST-NOT-APPEAR","status":"active","last_used_at":"2026-12-24T09:15:00.000000Z","created_at":"2026-11-01T10:00:00.000000Z"},
     {"uuid":"k-2","name":null,"access_key":"AKIAEXAMPLE2","status":"active","last_used_at":null,"created_at":"2026-12-01T10:00:00.000000Z"}]},
  {"uuid":"b-2","name":"backups","status":"active","access_keys":[
     {"uuid":"k-3","name":"cron","access_key":"AKIAEXAMPLE3","status":"active","created_at":"2026-12-02T10:00:00.000000Z"}]}]}`

func TestAccessKeysListNeverPrintsASecret(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET "+bucketsBase, 200, bucketsWithKeys)

	stdout, stderr, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "access-keys", "list", "--account", "acct", "--format", "table"})
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{
		"KEY_UUID  NAME  ACCESS_KEY    BUCKET   LAST_USED         CREATED",
		"k-1       app   AKIAEXAMPLE1  media    2026-12-24 09:15  2026-11-01 10:00",
		"k-2       -     AKIAEXAMPLE2  media    -                 2026-12-01 10:00",
		"k-3       cron  AKIAEXAMPLE3  backups  -                 2026-12-02 10:00",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "shown only when it is created or rotated") {
		t.Errorf("the table should say where the secret is: %q", stderr)
	}

	jsonOut, _, err := captureOutput(t, func() error {
		return run([]string{"object-storage", "access-keys", "list", "--account", "acct", "--bucket", "media", "--format", "json"})
	})
	got := oneJSONObject(t, jsonOut)
	keys, _ := got["access_keys"].([]any)
	if err != nil || len(keys) != 2 || keys[0].(map[string]any)["bucket_uuid"] != "b-1" {
		t.Errorf("--bucket media as JSON: err %v, %v", err, got)
	}
	for _, out := range []string{stdout, stderr, jsonOut} {
		if strings.Contains(out, "MUST-NOT-APPEAR") || strings.Contains(out, "secret_key") {
			t.Fatalf("the secret reached the output:\n%s", out)
		}
	}

	_, _, err = captureOutput(t, func() error {
		return run([]string{"object-storage", "access-keys", "list", "--account", "acct", "--bucket", "nope"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "No bucket nope on this account.") {
		t.Errorf("unknown bucket: %#v", err)
	}
}

func TestObjectStorageMcpTools(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET "+bucketsBase, 200, bucketsWithKeys)
	answers := mcpSession(t,
		mcpCallLine(1, "access_keys_list", `{"account":"acct"}`),
		mcpCallLine(2, "bucket_update", `{"account":"acct","bucket":"b-1","visibility":"public"}`),
		mcpCallLine(3, "bucket_update", `{"account":"acct","bucket":"b-1","confirm":true}`),
		mcpCallLine(4, "bucket_update", `{"account":"acct","bucket":"b-1","visibility":"public","quota_mb":200,"confirm":true}`),
		mcpCallLine(5, "bucket_update", `{"account":"acct","bucket":"b-1","no_quota":true,"confirm":true}`),
	)
	text, isError := mcpText(t, answers[0])
	if isError || !strings.Contains(text, "AKIAEXAMPLE3") || strings.Contains(text, "MUST-NOT-APPEAR") {
		t.Errorf("access_keys_list: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "anyone on the internet") || !strings.Contains(text, `"confirm": true`) {
		t.Errorf("bucket_update without confirm: %v %q", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); !isError || !strings.Contains(text, "Nothing to change") {
		t.Errorf("bucket_update with nothing to change: %v %q", isError, text)
	}
	if result, isError := mcpResult(t, answers[3]); isError || result["succeeded"] != true {
		t.Errorf("bucket_update: %v %v", isError, result)
	}
	if got := rec.joined(); got != "GET "+bucketsBase+", PATCH "+bucketsBase+"/b-1, PATCH "+bucketsBase+"/b-1" {
		t.Errorf("calls: %s", got)
	}
	if body := rec.bodies[1]; body["visibility"] != "public" || body["quota_mb"] != float64(200) {
		t.Errorf("bucket_update body: %v", body)
	}
	if body := rec.bodies[2]; body["clear_quota"] != true || len(body) != 1 {
		t.Errorf("bucket_update no_quota body: %v", body)
	}
}
