package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// platformRecorder is a fake API that records every call ("METHOD path") with
// its JSON body and answers from a table keyed the same way; a call that is
// not in the table gets {"status":"success"}.
type platformRecorder struct {
	t       *testing.T
	calls   []string
	bodies  []map[string]any
	queries []string
	answers map[string]platformAnswer
	queued  map[string][]platformAnswer
	server  *httptest.Server
}

type platformAnswer struct {
	status int
	body   string
}

func newPlatformRecorder(t *testing.T) *platformRecorder {
	t.Helper()
	rec := &platformRecorder{t: t, answers: map[string]platformAnswer{}}
	rec.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		call := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/")
		rec.calls = append(rec.calls, call)
		rec.bodies = append(rec.bodies, body)
		rec.queries = append(rec.queries, r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		if queue := rec.queued[call]; len(queue) > 0 {
			rec.answers[call] = queue[0]
			rec.queued[call] = queue[1:]
		}
		if answer, ok := rec.answers[call]; ok {
			if answer.status != 0 {
				w.WriteHeader(answer.status)
			}
			_, _ = io.WriteString(w, answer.body)
			return
		}
		_, _ = io.WriteString(w, `{"status":"success"}`)
	}))
	t.Cleanup(rec.server.Close)
	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", rec.server.URL)
	t.Setenv("CDNCTL_ENDPOINT", "")
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDNCTL_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "")
	return rec
}

// then queues answers of one call: each request takes the next one, and the
// last one stays.
func (rec *platformRecorder) then(call string, bodies ...string) *platformRecorder {
	if rec.queued == nil {
		rec.queued = map[string][]platformAnswer{}
	}
	for _, body := range bodies {
		rec.queued[call] = append(rec.queued[call], platformAnswer{body: body})
	}
	return rec
}

// on sets the answer of one call.
func (rec *platformRecorder) on(call string, status int, body string) *platformRecorder {
	rec.answers[call] = platformAnswer{status: status, body: body}
	return rec
}

// bodyOf is the JSON body of the first recorded call that matches.
func (rec *platformRecorder) bodyOf(call string) map[string]any {
	for i, recorded := range rec.calls {
		if recorded == call {
			return rec.bodies[i]
		}
	}
	rec.t.Fatalf("no call %q; calls: %v", call, rec.calls)
	return nil
}

func (rec *platformRecorder) joined() string { return strings.Join(rec.calls, ", ") }

// asPerson makes the container commands print what a person at a terminal gets.
func asPerson(t *testing.T) {
	t.Helper()
	previous := platformTerminal
	platformTerminal = func() bool { return true }
	t.Cleanup(func() { platformTerminal = previous })
}

func TestAppsUpdateRefusesTheDiskSizeAndCreateStillSendsIt(t *testing.T) {
	rec := newPlatformRecorder(t)

	_, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "update", "--account", "acct", "--app", "app-1", "--persistent-storage-gb", "10"})
	})
	exit, _ := isExitError(err)
	if exit.code != 2 || len(rec.calls) != 0 {
		t.Fatalf("update --persistent-storage-gb: exit %d, calls %v; want 2 and no request", exit.code, rec.calls)
	}
	if !strings.Contains(exit.message, "`cdnctl container apps resources upgrade --app <app_uuid> --storage-gb N`") {
		t.Errorf("the refusal should name the upgrade command, got %q", exit.message)
	}

	// The mount path alone is still an update.
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "update", "--account", "acct", "--app", "app-1", "--persistent-mount-path", "/app/data"})
	}); err != nil {
		t.Fatalf("update --persistent-mount-path: %v", err)
	}
	body := rec.bodyOf("PATCH accounts/acct/platform/container/apps/app-1")
	if _, sent := body["persistent_storage_size_gb"]; sent || body["persistent_mount_path"] != "/app/data" {
		t.Errorf("update body: %v", body)
	}

	if _, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "create", "--account", "acct", "--name", "demo", "--image", "nginx", "--persistent-mount-path", "/app/data", "--persistent-storage-gb", "5"})
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := rec.bodyOf("POST accounts/acct/platform/container/apps")["persistent_storage_size_gb"]; got != float64(5) {
		t.Errorf("create should still send the disk size, got %v", got)
	}

	// The banner no longer offers the flag on update, and still does on create.
	for _, line := range strings.Split(usageText(t), "\n") {
		if strings.HasPrefix(line, "  cdnctl container apps update ") && strings.Contains(line, "--persistent-storage-gb") {
			t.Errorf("the update line still offers --persistent-storage-gb: %s", line)
		}
		if strings.HasPrefix(line, "  cdnctl container apps create ") && !strings.Contains(line, "--persistent-storage-gb") {
			t.Errorf("the create line lost --persistent-storage-gb: %s", line)
		}
	}
}

const resourceOptionsAnswer = `{"status":"success","options":{
  "current":{"cpu_millicores":500,"memory_mb":512,"storage_gb":5},
  "caps":{"cpu_millicores":4000,"memory_mb":8192,"storage_gb":100,"max_units":8},
  "catalog":[
    {"code":"cpu","name":"Extra CPU","unit_label":"m","unit_size":500,"monthly_usd":5,"monthly_try":200.5,"annual_usd":50,"annual_try":2000},
    {"code":"storage","name":"Extra disk","unit_label":"GB","unit_size":1,"monthly_usd":0.2,"monthly_try":null}],
  "order":{"id":7,"expires_at":"2027-01-05"},"proration":{"days":11,"period_days":30}}}`

func TestResourcesOptionsAndUpgrade(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/acct/platform/container/apps/app-1/resources/options", 200, resourceOptionsAnswer)
	rec.on("POST accounts/acct/platform/container/apps/app-1/resources/upgrade", 200, `{"status":"payment_required","message":"Payment is required to apply this upgrade.","batch":"b-1",
	  "quote":{"batch":"b-1","days":11,"renewal_at":"2027-01-05","amount_usd":1.5,"amount_try":61.25,"items":[{"code":"cpu","name":"Extra CPU","qty":1}]},
	  "new_limits":{"cpu_millicores":1000,"memory_mb":512,"storage_gb":7},
	  "checkout_url":"/en/management/cdn/addon-checkout/b-1"}`)

	// A program (a pipe) gets the API's answer.
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "resources", "options", "--account", "acct", "--app", "app-1"})
	})
	if got := oneJSONObject(t, stdout); err != nil || got["status"] != "success" {
		t.Fatalf("options as JSON: err %v, %v", err, got)
	}

	asPerson(t)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "resources", "options", "--account", "acct", "--app", "app-1"})
	})
	if err != nil {
		t.Fatalf("options: %v", err)
	}
	for _, want := range []string{
		"Current limits: CPU 500 m, memory 512 MB, disk 5 GB",
		"Highest possible: CPU 4000 m, memory 8192 MB, disk 100 GB (at most 8 CPU or memory units in one purchase)",
		"cpu      Extra CPU   +500 m    5.00  200.50",
		"storage  Extra disk  +1 GB     0.20  -",
		"`cdnctl container apps resources upgrade",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("options lacks %q:\n%s", want, stdout)
		}
	}

	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1", "--cpu-units", "1", "--storage-gb", "2"})
	})
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	body := rec.bodyOf("POST accounts/acct/platform/container/apps/app-1/resources/upgrade")
	if body["cpu_units"] != float64(1) || body["storage_gb_units"] != float64(2) || body["memory_units"] != nil {
		t.Errorf("upgrade body: %v", body)
	}
	for _, want := range []string{
		"Upgrade prepared. Nothing changes until it is paid.",
		"To pay now: 1.50 USD (61.25 TRY)",
		"for the 11 days until the package renews on 2027-01-05",
		"Limits after payment: CPU 1000 m, memory 512 MB, disk 7 GB",
		// The API answers with a path; the address printed is the endpoint's.
		"Pay in the browser to apply it: " + rec.server.URL + "/en/management/cdn/addon-checkout/b-1",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("upgrade lacks %q:\n%s", want, stdout)
		}
	}

	// As JSON the whole address is one field next to the API's own.
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1", "--memory-units", "1", "--json"})
	})
	got := oneJSONObject(t, stdout)
	if err != nil || got["checkout_link"] != rec.server.URL+"/en/management/cdn/addon-checkout/b-1" || got["checkout_url"] != "/en/management/cdn/addon-checkout/b-1" {
		t.Errorf("upgrade --json: err %v, %v", err, got)
	}
}

func TestResourcesUpgradeRefusals(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)

	// No unit named: nothing to buy, nothing is sent.
	for _, command := range [][]string{
		{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1"},
		{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1", "--cpu-units", "0"},
		{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1", "--cpu-units", "two"},
		{"container", "apps", "resources", "upgrade", "--account", "acct", "--cpu-units", "1"},
		{"container", "apps", "resources"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exitCodeOf(err), rec.calls)
		}
	}

	rec.on("POST accounts/acct/platform/container/apps/app-1/resources/upgrade", 422, `{"message":"The given data was invalid.","errors":{"order":["No active order found to bill this upgrade."]}}`)
	_, _, err := captureOutput(t, func() error {
		return run([]string{"container", "apps", "resources", "upgrade", "--account", "acct", "--app", "app-1", "--cpu-units", "1"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "The upgrade was not prepared:") || !strings.Contains(exit.message, "order: No active order found to bill this upgrade.") {
		t.Errorf("refused upgrade: %#v", err)
	}
}
