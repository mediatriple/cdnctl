package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// loginFake is /api/login of an account with two-factor sign-in: the password
// is "right-password", the code "123456".
func loginFake(t *testing.T) *[]map[string]any {
	t.Helper()
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path != "/api/login":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"status":"error","message":"not found"}`)
		case body["password"] != "right-password":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"status":"error","message":"E-mail or password is incorrect."}`)
		case body["code"] == nil || body["code"] == "":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"status":"error","code":"two_factor_required","message":"This account needs a two-factor code."}`)
		case body["code"] != "123456":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"status":"error","message":"E-mail or password is incorrect."}`)
		default:
			_, _ = io.WriteString(w, `{"status":"success","token":"fake-session-token"}`)
		}
	}))
	t.Cleanup(server.Close)
	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDNCTL_ENDPOINT", "")
	t.Setenv("CDN_ACCESS_TOKEN", "")
	t.Setenv("CDNCTL_TOKEN", "")
	return &bodies
}

// noTerminal makes the code prompt behave as in CI: nobody to ask.
func noTerminal(t *testing.T) {
	t.Helper()
	previous := loginAsk
	loginAsk = func(string, bool) (string, bool) { return "", false }
	t.Cleanup(func() { loginAsk = previous })
}

func savedToken(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(configPath())
	if err != nil {
		return ""
	}
	var stored config
	_ = json.Unmarshal(data, &stored)
	return stored.Token
}

func TestLoginSendsTheCodeAndSavesTheSession(t *testing.T) {
	bodies := loginFake(t)
	noTerminal(t)

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"login", "--email", "dev@example.com", "--password", "right-password", "--code", "123 456"})
	})
	if err != nil {
		t.Fatalf("login with --code: %v", err)
	}
	if len(*bodies) != 1 || (*bodies)[0]["code"] != "123456" {
		t.Errorf("the code should travel with the first request, spaces removed: %v", *bodies)
	}
	if got := oneJSONObject(t, stdout); got["status"] != true || strings.Contains(stdout, "fake-session-token") {
		t.Errorf("login output: %s", stdout)
	}
	if savedToken(t) != "fake-session-token" {
		t.Errorf("the session was not saved")
	}
}

func TestLoginWithoutACodeAndWithoutATerminalNamesTheFlag(t *testing.T) {
	bodies := loginFake(t)
	noTerminal(t)

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"login", "--email", "dev@example.com", "--password", "right-password"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "--code <code>") || !strings.Contains(exit.message, "authenticator app") {
		t.Fatalf("want exit 1 naming --code, got %#v", err)
	}
	got := oneJSONObject(t, stdout)
	if got["status"] != false || got["code"] != "two_factor_required" || got["http_status"] != float64(401) {
		t.Errorf("failure JSON: %v", got)
	}
	if len(*bodies) != 1 {
		t.Errorf("one request only, got %d", len(*bodies))
	}
	if _, sent := (*bodies)[0]["code"]; sent {
		t.Errorf("no code was given, none should be sent: %v", (*bodies)[0])
	}
	if savedToken(t) != "" {
		t.Errorf("a refused sign-in saved a token")
	}

	// A wrong password is the API's own message and nothing about codes.
	_, _, err = captureOutput(t, func() error {
		return run([]string{"login", "--email", "dev@example.com", "--password", "wrong"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "" {
		t.Errorf("wrong password: %#v", err)
	}
}

func TestLoginAsksForTheCodeOnceAtATerminal(t *testing.T) {
	bodies := loginFake(t)
	asked := []string{}
	answer := "123456"
	previous := loginAsk
	loginAsk = func(label string, hidden bool) (string, bool) {
		asked = append(asked, label)
		return answer, true
	}
	t.Cleanup(func() { loginAsk = previous })

	_, _, err := captureOutput(t, func() error {
		return run([]string{"login", "--email", "dev@example.com", "--password", "right-password"})
	})
	if err != nil {
		t.Fatalf("login with a typed code: %v", err)
	}
	if len(asked) != 1 || asked[0] != "Two-factor code" {
		t.Errorf("the code should be asked for once: %v", asked)
	}
	if len(*bodies) != 2 || (*bodies)[1]["code"] != "123456" || (*bodies)[1]["password"] != "right-password" {
		t.Errorf("the sign-in should be sent again with the code: %v", *bodies)
	}
	if savedToken(t) != "fake-session-token" {
		t.Errorf("the session was not saved")
	}

	// A wrong code: asked once, not in a loop, and the refusal says what a code is.
	*bodies, asked, answer = nil, nil, "000000"
	t.Setenv("HOME", t.TempDir())
	_, _, err = captureOutput(t, func() error {
		return run([]string{"login", "--email", "dev@example.com", "--password", "right-password"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, "two-factor code was not accepted") || len(asked) != 1 || len(*bodies) != 2 {
		t.Errorf("wrong code: %#v, asked %v, requests %d", err, asked, len(*bodies))
	}
	if savedToken(t) != "" {
		t.Errorf("a wrong code saved a token")
	}
}
