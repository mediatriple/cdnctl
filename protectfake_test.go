package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// protectFake is the API the tests of the dns, security, waf-switch, usage,
// purge-saved, operations, notifications and activity commands talk to. A test
// names the routes it expects; a request for any other route fails the test, so
// a command that reaches for a route it should not use (the panel's selected
// account, say) is caught by every test that runs it.
type protectFake struct {
	t      *testing.T
	routes map[string]func(protectCall) (int, string)
	calls  []protectCall
}

// protectCall is one request as the fake saw it.
type protectCall struct {
	Method string
	Path   string // with the query string, as sent
	Body   map[string]any
	Raw    string
	Lang   string // Accept-Language
	Auth   string
}

const protectAccount = "acct-uuid"

func newProtectFake(t *testing.T) *protectFake {
	t.Helper()
	fake := &protectFake{t: t, routes: map[string]func(protectCall) (int, string){}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		call := protectCall{Method: r.Method, Path: r.URL.RequestURI(), Raw: string(raw), Lang: r.Header.Get("Accept-Language"), Auth: r.Header.Get("Authorization")}
		_ = json.Unmarshal(raw, &call.Body)
		fake.calls = append(fake.calls, call)
		w.Header().Set("Content-Type", "application/json")
		handler, ok := fake.routes[r.Method+" "+r.URL.RequestURI()]
		if !ok {
			handler, ok = fake.routes[r.Method+" "+r.URL.Path]
		}
		if !ok {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"status":"error","message":"the fake has no such route"}`)
			return
		}
		status, body := handler(call)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDNCTL_ENDPOINT", "")
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDNCTL_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "")
	return fake
}

// on answers a route ("GET /api/accounts/acct-uuid/quota", with or without the
// query string) with a fixed status and body.
func (f *protectFake) on(route string, status int, body string) {
	f.routes[route] = func(protectCall) (int, string) { return status, body }
}

// handle answers a route from a function of the request.
func (f *protectFake) handle(route string, handler func(protectCall) (int, string)) {
	f.routes[route] = handler
}

// seen lists the requests so far as "METHOD path".
func (f *protectFake) seen() string {
	lines := make([]string, 0, len(f.calls))
	for _, call := range f.calls {
		lines = append(lines, call.Method+" "+call.Path)
	}
	return strings.Join(lines, ", ")
}

// only returns the single request for a method and path prefix; the test fails
// when there is none or more than one.
func (f *protectFake) only(method, pathPrefix string) protectCall {
	f.t.Helper()
	var found []protectCall
	for _, call := range f.calls {
		if call.Method == method && strings.HasPrefix(call.Path, pathPrefix) {
			found = append(found, call)
		}
	}
	if len(found) != 1 {
		f.t.Fatalf("want one %s %s, got %d (requests: %s)", method, pathPrefix, len(found), f.seen())
	}
	return found[0]
}

// count is how many requests matched a method and path prefix.
func (f *protectFake) count(method, pathPrefix string) int {
	n := 0
	for _, call := range f.calls {
		if call.Method == method && strings.HasPrefix(call.Path, pathPrefix) {
			n++
		}
	}
	return n
}

// protectRun runs a command line against the fake and returns what it printed
// and its exit code (0 when it succeeded) with the exit's message.
func protectRun(t *testing.T, args ...string) (stdout, stderr string, code int, message string) {
	t.Helper()
	stdout, stderr, err := captureOutput(t, func() error { return run(args) })
	if err == nil {
		return stdout, stderr, 0, ""
	}
	if exit, ok := isExitError(err); ok {
		return stdout, stderr, exit.code, exit.message
	}
	return stdout, stderr, 1, err.Error()
}

// protectFakeClock makes waits instant: the clock moves by what the command
// would have slept. It returns how many pauses were taken.
func protectFakeClock(t *testing.T) *int {
	t.Helper()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	pauses := 0
	previousClock, previousSleep := clock, protectSleep
	clock = func() time.Time { return now }
	protectSleep = func(d time.Duration) {
		pauses++
		now = now.Add(d)
	}
	t.Cleanup(func() { clock, protectSleep = previousClock, previousSleep })
	return &pauses
}

// protectJSON is a small helper for bodies built in a test.
func protectJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// protectToolNames reads the tool names out of a tools/list answer.
func protectToolNames(t *testing.T, answer map[string]any) []string {
	t.Helper()
	result, _ := answer["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	if len(tools) == 0 {
		t.Fatalf("tools/list returned no tools: %v", answer)
	}
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		entry, _ := tool.(map[string]any)
		names = append(names, strval(entry["name"]))
	}
	return names
}
