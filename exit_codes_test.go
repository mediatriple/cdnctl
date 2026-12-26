package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// exitCodeFake answers every request with one status and body, and counts the
// requests. Empty body with status 0 means "close the port": the request never
// arrives.
func exitCodeFake(t *testing.T, status int, body string) *int {
	t.Helper()
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDNCTL_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "")
	return &hits
}

// closedPort returns an endpoint nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := listener.Addr().String()
	listener.Close()
	return "http://" + address
}

// Every command here is one printRequest call: it prints what the API said and
// used to exit 0 whatever that was.
var exitCodeCommands = [][]string{
	{"accounts", "list"},
	{"purge", "--account", "acct", "--path", "/a.css"},
	{"purge", "all", "status", "--account", "acct"},
	{"files", "ls", "--account", "acct"},
	{"files", "mkdir", "--account", "acct", "--path", "/new"},
	{"files", "rm", "--account", "acct", "--path", "/old", "--yes"},
	{"container", "preflight", "--account", "acct"},
	{"container", "usage", "--account", "acct"},
	{"container", "apps", "restart", "--account", "acct", "--app", "app-1"},
	{"container", "apps", "scale", "--account", "acct", "--app", "app-1", "--replicas", "2"},
	{"container", "apps", "update", "--account", "acct", "--app", "app-1", "--tag", "2"},
	{"container", "apps", "operations", "--account", "acct", "--app", "app-1"},
	{"container", "apps", "logs", "--account", "acct", "--app", "app-1"},
	{"container", "addons", "list", "--account", "acct", "--app", "app-1"},
	{"container", "addons", "enable-redis", "--account", "acct", "--app", "app-1"},
	{"container", "jobs", "list", "--account", "acct", "--app", "app-1"},
	{"container", "imports", "list", "--account", "acct", "--app", "app-1"},
	{"container", "registry-credentials", "list", "--account", "acct"},
	{"object-storage", "buckets", "usage", "--account", "acct", "--bucket", "b-1"},
	{"object-storage", "buckets", "delete", "--account", "acct", "--bucket", "b-1", "--yes"},
	{"object-storage", "access-keys", "revoke", "--account", "acct", "--key", "k-1", "--yes"},
	{"deploy-token", "list", "--account", "acct"},
	{"deploy-token", "revoke", "--account", "acct", "--id", "3"},
	{"acme-token", "list", "--account", "acct"},
	// `cdn advanced-rules list` left this table when it got a table of its own:
	// its refusal is a sentence on stderr, see cdn_rules_edit_test.go.
}

func TestPrintRequestExitCodeFollowsTheAnswer(t *testing.T) {
	answers := []struct {
		name   string
		status int
		body   string
		exit   int
	}{
		{"200 success", 200, `{"status":"success","message":"done"}`, 0},
		{"200 info", 200, `{"status":"info","message":"queued"}`, 0},
		{"200 ok", 200, `{"status":"ok"}`, 0},
		{"200 no status", 200, `{"items":[]}`, 0},
		{"202 success", 202, `{"status":"success","message":"queued"}`, 0},
		{"200 error", 200, `{"status":"error","message":"Not allowed for this package"}`, 1},
		{"200 warning", 200, `{"status":"warning","message":"Nothing was changed"}`, 1},
		{"200 false", 200, `{"status":false,"message":"The provisioner refused"}`, 1},
		{"403 read_only_role", 403, `{"status":"error","code":"read_only_role","message":"Your role is read-only."}`, 1},
		{"404", 404, `{"status":"error","message":"Not found"}`, 1},
		{"422", 422, `{"message":"The given data was invalid.","errors":{"name":["The name field is required."]}}`, 1},
		{"500", 500, `{"message":"Server Error"}`, 1},
	}
	for _, answer := range answers {
		for _, command := range exitCodeCommands {
			name := answer.name + ": " + strings.Join(command, " ")
			hits := exitCodeFake(t, answer.status, answer.body)
			stdout, _, err := captureOutput(t, func() error { return run(command) })
			if got := exitCodeOf(err); got != answer.exit {
				t.Errorf("%s: exit %d, want %d (err %v)", name, got, answer.exit, err)
			}
			if *hits != 1 {
				t.Errorf("%s: %d requests, want 1", name, *hits)
			}
			// The answer is still printed, as one JSON object, whatever it says.
			printed := oneJSONObject(t, stdout)
			if code, _ := intFrom(printed["_http_status"]); code != answer.status {
				t.Errorf("%s: printed _http_status %v, want %d", name, printed["_http_status"], answer.status)
			}
			// A refusal says nothing a second time on stderr: the JSON has it.
			if exit, ok := isExitError(err); err != nil && (!ok || exit.message != "") {
				t.Errorf("%s: the refusal should be a bare exit 1, got %#v", name, err)
			}
		}
	}
}

func TestPrintRequestExitsOneWhenTheRequestNeverArrives(t *testing.T) {
	for _, command := range exitCodeCommands {
		englishMessages(t)
		t.Setenv("CDN_ENDPOINT", closedPort(t))
		t.Setenv("CDN_ACCESS_TOKEN", "test-token")
		t.Setenv("CDN_ACCOUNT", "")
		stdout, _, err := captureOutput(t, func() error { return run(command) })
		if got := exitCodeOf(err); got != 1 {
			t.Errorf("%s: exit %d, want 1 (err %v)", strings.Join(command, " "), got, err)
		}
		printed := oneJSONObject(t, stdout)
		if code, ok := intFrom(printed["http_status"]); !ok || code != 0 || strval(printed["error"]) == "" {
			t.Errorf("%s: the network error should be printed, got %v", strings.Join(command, " "), printed)
		}
	}
}

func TestPrintRequestExitsTwoWithoutAToken(t *testing.T) {
	for _, command := range exitCodeCommands {
		hits := exitCodeFake(t, 200, `{"status":"success"}`)
		t.Setenv("CDN_ACCESS_TOKEN", "")
		stdout, _, err := captureOutput(t, func() error { return run(command) })
		if got := exitCodeOf(err); got != 2 || *hits != 0 {
			t.Errorf("%s: exit %d with %d requests, want 2 and none", strings.Join(command, " "), got, *hits)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Errorf("%s: nothing should be printed on stdout, got %q", strings.Join(command, " "), stdout)
		}
	}
}

// purge all answers status info when it queued the purge: that is the success
// answer of this route, and it must stay exit 0.
func TestPurgeAllQueuedStaysExitZero(t *testing.T) {
	hits := exitCodeFake(t, 200, `{"status":"info","message":"Purge all request has been queued."}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"purge", "all", "--account", "acct", "--yes"}) })
	if err != nil || *hits != 1 {
		t.Fatalf("purge all: err %v, %d requests", err, *hits)
	}
	if got := oneJSONObject(t, stdout); got["status"] != "info" {
		t.Errorf("purge all should print the answer, got %v", got)
	}

	exitCodeFake(t, 200, `{"status":"error","message":"A purge all is already running."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"purge", "all", "--account", "acct", "--yes"}) })
	if exitCodeOf(err) != 1 {
		t.Errorf("a refused purge all should exit 1, got %v", err)
	}
}
