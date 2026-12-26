package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// logoutFake is a server that ends every session it is asked to end. answer
// replaces that; it gets the request and writes the whole answer.
func logoutFake(t *testing.T, answer http.HandlerFunc) string {
	t.Helper()
	if answer == nil {
		answer = func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete || r.URL.Path != "/api/tokens/current" {
				t.Errorf("logout sent %s %s", r.Method, r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"status":"success","revoked":true,"message":"This session is signed out."}`)
		}
	}
	server := httptest.NewServer(answer)
	t.Cleanup(server.Close)
	return server.URL
}

// logoutHome is an empty home without a session in the environment. The two
// functions write a config file and read one back.
func logoutHome(t *testing.T) (save func(path, endpoint, token string), read func(path string) string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	englishMessages(t)
	for _, key := range []string{"CDN_ACCESS_TOKEN", "CDNCTL_TOKEN", "CDN_ACCOUNT", "CDN_ENDPOINT", "CDNCTL_ENDPOINT"} {
		t.Setenv(key, "")
	}
	save = func(path, endpoint, token string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"endpoint":"`+endpoint+`","token":"`+token+`","account":"acc","email":"a@example.com","lang":"en"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read = func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	return save, read
}

func TestLogoutEndsTheSessionOnTheServer(t *testing.T) {
	save, read := logoutHome(t)
	var seen []string
	server := logoutFake(t, func(w http.ResponseWriter, r *http.Request) {
		// The session is ended first: a logout cut short here can be run again.
		if !strings.Contains(read(configPath()), "tok-1") {
			t.Error("the token was removed before the server was asked")
		}
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		_, _ = io.WriteString(w, `{"status":"success","revoked":true}`)
	})
	save(configPath(), server, "tok-1")

	stdout, stderr, code, message := protectRun(t, "logout")
	if code != 0 || message != "" {
		t.Fatalf("exit %d, %q", code, message)
	}
	if !strings.Contains(stdout, "Logged out.") || !strings.Contains(stderr, "ended on the server too") {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	if strings.Join(seen, ",") != "DELETE /api/tokens/current Bearer tok-1" {
		t.Errorf("requests: %v", seen)
	}
	if strings.Contains(read(configPath()), "tok-1") {
		t.Errorf("the token is still saved: %s", read(configPath()))
	}
	if strings.Contains(stdout+stderr, "tok-1") {
		t.Errorf("the token was printed")
	}
}

// The local token goes whatever the server says; the exit code and the message
// tell what the server did.
func TestLogoutForgetsTheTokenWhateverTheServerSays(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	answer := func(status int, body string) string {
		return logoutFake(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
	}
	for _, c := range []struct {
		name, endpoint string
		code           int
		want           string
	}{
		{"unreachable", closed.URL, 1, "did not confirm the sign-out"},
		{"server error", answer(500, `{"message":"Server Error"}`), 1, "did not confirm the sign-out: Server Error"},
		{"no such route", answer(404, `<html>not found</html>`), 1, "this installation cannot end a session"},
		{"success without revoked", answer(200, `{"status":"success"}`), 1, "unexpected response from the API"},
		{"token no longer valid", answer(401, `{"message":"Unauthenticated."}`), 0, "no longer accepted this token"},
	} {
		save, read := logoutHome(t)
		save(configPath(), c.endpoint, "tok-1")
		stdout, stderr, code, message := protectRun(t, "logout")
		if code != c.code || !strings.Contains(stderr+message, c.want) {
			t.Errorf("%s: exit %d, stderr %q, message %q", c.name, code, stderr, message)
		}
		if !strings.Contains(stdout, "Logged out.") {
			t.Errorf("%s: stdout %q", c.name, stdout)
		}
		if saved := read(configPath()); strings.Contains(saved, "tok-1") || strings.Contains(saved, "a@example.com") || !strings.Contains(saved, c.endpoint) {
			t.Errorf("%s: the config file holds %s", c.name, saved)
		}
		if strings.Contains(stdout+stderr+message, "tok-1") {
			t.Errorf("%s: the token was printed", c.name)
		}
	}
}

func TestLogoutWithoutARequest(t *testing.T) {
	refuse := func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("a request was sent: %s %s", r.Method, r.URL.Path)
	}
	for _, c := range []struct {
		name, token string
		args        []string
		want        string
	}{
		{"--local", "tok-1", []string{"logout", "--local"}, "The server was not asked (--local)"},
		{"deploy token", "cdnctl_abc", []string{"logout"}, "cdnctl deploy-token revoke"},
		{"certificate token", "cdnctl_acme_abc", []string{"logout"}, "cdnctl acme-token revoke"},
		{"nothing saved", "", []string{"logout"}, ""},
	} {
		save, read := logoutHome(t)
		save(configPath(), logoutFake(t, refuse), c.token)
		stdout, stderr, code, message := protectRun(t, c.args...)
		if code != 0 || !strings.Contains(stderr, c.want) {
			t.Errorf("%s: exit %d, stderr %q, message %q", c.name, code, stderr, message)
		}
		if c.token == "" {
			if !strings.Contains(stdout, "nothing to clear") {
				t.Errorf("%s: stdout %q", c.name, stdout)
			}
		} else if strings.Contains(read(configPath()), c.token) {
			t.Errorf("%s: the token is still saved", c.name)
		}
	}

	// A stray word stops before anything is sent or removed.
	save, read := logoutHome(t)
	save(configPath(), logoutFake(t, refuse), "tok-1")
	if _, _, code, _ := protectRun(t, "logout", "-local"); code != 2 || !strings.Contains(read(configPath()), "tok-1") {
		t.Errorf("a stray word: exit %d, config %s", code, read(configPath()))
	}
}

// Both config files are signed out, each token at the server it was saved
// with; the token of the environment was not saved here and is left alone.
func TestLogoutEndsEverySavedSessionAndNotTheEnvironments(t *testing.T) {
	save, read := logoutHome(t)
	seen := map[string]string{}
	record := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			seen[name] += r.Header.Get("Authorization") + ";"
			_, _ = io.WriteString(w, `{"status":"success","revoked":true}`)
		}
	}
	save(configPath(), logoutFake(t, record("first")), "tok-1")
	save(legacyConfigPath(), logoutFake(t, record("second")), "tok-2")
	t.Setenv("CDN_ACCESS_TOKEN", "tok-env")
	_, stderr, code, _ := protectRun(t, "logout")
	if code != 0 || seen["first"] != "Bearer tok-1;" || seen["second"] != "Bearer tok-2;" {
		t.Errorf("exit %d, requests %v", code, seen)
	}
	if !strings.Contains(stderr, "a token is still set via CDN_ACCESS_TOKEN") {
		t.Errorf("stderr %q", stderr)
	}
	for _, path := range []string{configPath(), legacyConfigPath()} {
		if saved := read(path); strings.Contains(saved, "tok-") {
			t.Errorf("%s still holds a token: %s", path, saved)
		}
	}
}

const sessionsBody = `{"status":"success","tokens":[
{"id":"9f2c41d07ab3","name":"cdnctl","created_at":"2026-12-22T10:00:00+03:00","expires_at":"2027-12-22T10:00:00+03:00","last_used_at":null,"current":true},
{"id":"11aa22bb33cc","name":"cdnctl","created_at":"2026-11-01T10:00:00+03:00","expires_at":null,"last_used_at":null,"current":false}],
"last_used_tracked":false}`

func TestSessionsList(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/tokens", 200, sessionsBody)
	stdout, stderr, code, _ := protectRun(t, "sessions", "list")
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if code != 0 || len(lines) != 2 || !strings.HasPrefix(lines[0], "9f2c41d07ab3  cdnctl  ") || !strings.HasSuffix(lines[0], "*") || strings.Contains(lines[1], "*") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "SIGNED IN") || strings.Contains(stderr, "LAST USED") {
		t.Errorf("header: %s", stderr)
	}

	fake.on("GET /api/tokens", 200, strings.Replace(sessionsBody, `"last_used_tracked":false`, `"last_used_tracked":true`, 1))
	if _, stderr, _, _ := protectRun(t, "sessions", "list"); !strings.Contains(stderr, "LAST USED") {
		t.Errorf("the column is missing once the server records it: %s", stderr)
	}
	stdout, _, code, _ = protectRun(t, "sessions", "list", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || len(arrayMap(got["tokens"])) != 2 {
		t.Errorf("json: exit %d, %v", code, got)
	}
}

func TestSessionsListRefusals(t *testing.T) {
	fake := newProtectFake(t)
	for _, args := range [][]string{{"sessions"}, {"sessions", "revoke"}, {"sessions", "list", "extra"}, {"sessions", "list", "--format", "csv"}} {
		if _, _, code, _ := protectRun(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	t.Setenv("CDN_ACCESS_TOKEN", "cdnctl_abc")
	if _, _, code, message := protectRun(t, "sessions", "list"); code != 2 || !strings.Contains(message, "needs a login session") {
		t.Errorf("a deploy token: exit %d, %q", code, message)
	}
	if len(fake.calls) != 0 {
		t.Errorf("requests were sent: %s", fake.seen())
	}
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	fake.on("GET /api/tokens", 401, `{"message":"Unauthenticated."}`)
	if _, _, code, message := protectRun(t, "sessions", "list"); code != 1 || message != "The sessions could not be read: the session is no longer valid. Sign in again with `cdnctl login`." {
		t.Errorf("exit %d, %q", code, message)
	}
	fake.on("GET /api/tokens", 404, `<html>not found</html>`)
	if _, _, code, message := protectRun(t, "sessions", "list"); code != 1 || !strings.Contains(message, "cannot list the terminal sessions yet") {
		t.Errorf("exit %d, %q", code, message)
	}
}
