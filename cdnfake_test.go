package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// cdnFake is the panel API as the cdn family and `cdnctl cert` see it:
// /api/cname, /api/advanced_managements, /api/certificates, /api/accounts/...
// A test scripts the answers of each route and reads back what was sent.
//
//	fake := newCdnFake(t)
//	fake.on("POST", "/api/cname/acct-uuid/domainStore", `{"status":"success"}`)
//	... run([]string{"cdn", "domains", "add", ...}) ...
//	fake.body("POST", "/api/cname/acct-uuid/domainStore")
//
// A route answers its scripted answers in order and repeats the last one. A
// route nobody scripted fails the test and answers 404.
type cdnFake struct {
	t      *testing.T
	mu     sync.Mutex
	routes map[string][]cdnFakeAnswer
	served map[string]int
	calls  []cdnFakeCall
	// token is the bearer token every request must carry ("test-token" when empty).
	token string
}

type cdnFakeAnswer struct {
	code int
	body string
}

type cdnFakeCall struct {
	Method string
	Path   string
	Query  string         // the raw query, as sent
	Body   map[string]any // the JSON body, nil when there was none
}

// cdnAnswer is an answer with an HTTP status other than 200.
func cdnAnswer(code int, body string) cdnFakeAnswer {
	return cdnFakeAnswer{code: code, body: body}
}

// newCdnFake starts the fake, points cdnctl at it with a login session's
// token, pins English, and makes every wait instant: the pause between two
// looks is a millisecond and the clock moves ten seconds each time it is read.
func newCdnFake(t *testing.T) *cdnFake {
	t.Helper()
	fake := &cdnFake{t: t, routes: map[string][]cdnFakeAnswer{}, served: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)
	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDNCTL_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "")

	previousInterval := cdnDeployPollInterval
	cdnDeployPollInterval = time.Millisecond
	previousClock := clock
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(10 * time.Second)
		return now
	}
	t.Cleanup(func() {
		cdnDeployPollInterval = previousInterval
		clock = previousClock
	})
	return fake
}

// on scripts a route. An answer is a JSON string (HTTP 200) or a cdnAnswer.
func (f *cdnFake) on(method, path string, answers ...any) {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	key := method + " " + path
	f.routes[key] = nil
	f.served[key] = 0
	for _, answer := range answers {
		switch a := answer.(type) {
		case string:
			f.routes[key] = append(f.routes[key], cdnFakeAnswer{code: 200, body: a})
		case cdnFakeAnswer:
			f.routes[key] = append(f.routes[key], a)
		default:
			f.t.Fatalf("cdnFake.on: an answer is a string or a cdnAnswer, got %T", answer)
		}
	}
}

func (f *cdnFake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	call := cdnFakeCall{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery}
	if raw, _ := io.ReadAll(r.Body); len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &call.Body); err != nil {
			f.t.Errorf("%s %s: the body is not a JSON object: %s", r.Method, r.URL.Path, raw)
		}
	}
	f.calls = append(f.calls, call)
	want := f.token
	if want == "" {
		want = "test-token"
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+want {
		f.t.Errorf("%s %s: Authorization %q", r.Method, r.URL.Path, got)
	}

	key := r.Method + " " + r.URL.Path
	answers := f.routes[key]
	w.Header().Set("Content-Type", "application/json")
	if len(answers) == 0 {
		f.t.Errorf("cdnFake: unexpected request %s", key)
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		return
	}
	index := f.served[key]
	if index >= len(answers) {
		index = len(answers) - 1
	}
	f.served[key]++
	w.WriteHeader(answers[index].code)
	_, _ = io.WriteString(w, answers[index].body)
}

// log is every request so far: "GET /api/a, POST /api/b".
func (f *cdnFake) log() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := make([]string, 0, len(f.calls))
	for _, call := range f.calls {
		parts = append(parts, call.Method+" "+call.Path)
	}
	return strings.Join(parts, ", ")
}

// sent returns the requests a route received, in order.
func (f *cdnFake) sent(method, path string) []cdnFakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []cdnFakeCall
	for _, call := range f.calls {
		if call.Method == method && call.Path == path {
			out = append(out, call)
		}
	}
	return out
}

// body is the JSON body of the only request a route received; the test fails
// when there was none or more than one.
func (f *cdnFake) body(method, path string) map[string]any {
	f.t.Helper()
	calls := f.sent(method, path)
	if len(calls) != 1 {
		f.t.Fatalf("%s %s was called %d times, want once (all calls: %s)", method, path, len(calls), f.log())
	}
	if calls[0].Body == nil {
		return map[string]any{}
	}
	return calls[0].Body
}

// reset forgets the requests seen so far (the scripted answers stay).
func (f *cdnFake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// cdnRun runs a command line and returns what it printed and how it ended:
// the exit code (0 for nil) and the message of its exit error.
func cdnRun(t *testing.T, args ...string) (stdout, stderr string, code int, message string) {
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

// cdnMcpNames is the tool names of a tools/list answer, each preceded by a space.
func cdnMcpNames(answer map[string]any) string {
	result, _ := answer["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	names := ""
	for _, tool := range tools {
		if entry, ok := tool.(map[string]any); ok {
			names += " " + strval(entry["name"])
		}
	}
	return names + " "
}
