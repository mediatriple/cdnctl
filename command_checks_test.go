package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// countingAPI is an API that answers every call and remembers its address.
func countingAPI(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","apps":[]}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CDN_ENDPOINT", srv.URL)
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDN_ACCOUNT", "")
	t.Setenv("CDNCTL_LANG", "en")
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string{}, seen...)
	}
}

// Values that are a piece of a URL, not an ID. The first two turned a read-only
// tool of 0.41.1 into GET /api/accounts/<uuid>/destroy and .../status/false.
var notIDs = []string{
	"acct-1/destroy?x=", "acct-1/status/false?x=", "acct-1/destroy#", "../users", "a/b", "a?b", "a#b", "a%2Fb", "a b", "a\n", ".", "..", "-x", `a\b`,
}

func TestMcpToolsRefuseAnAccountOrAppThatIsAPieceOfAURL(t *testing.T) {
	seen := countingAPI(t)
	for _, bad := range notIDs {
		for name, a := range map[string]mcpArgs{
			"apps_list": {Account: bad},
			"app_show":  {Account: bad, App: "app-1"},
			"deploy":    {Account: bad, Dir: t.TempDir(), Health: "none"},
		} {
			if _, rerr := mcpCallTool(name, a); rerr == nil || rerr.Code != -32602 {
				t.Errorf("%s with account %q: want a refusal, got %+v", name, bad, rerr)
			}
		}
		if _, rerr := mcpCallTool("app_show", mcpArgs{Account: "acct-1", App: bad}); rerr == nil || rerr.Code != -32602 {
			t.Errorf("app_show with app %q: want a refusal, got %+v", bad, rerr)
		}
	}
	if calls := seen(); len(calls) != 0 {
		t.Fatalf("nothing may be sent: %v", calls)
	}
	if _, rerr := mcpCallTool("app_show", mcpArgs{Account: "wylh0mvk", App: "ca-15e13951c1de"}); rerr != nil {
		t.Fatalf("a real UUID still works: %+v", rerr)
	}
	if calls := seen(); len(calls) != 1 || calls[0] != "GET /api/accounts/wylh0mvk/platform/container/apps/ca-15e13951c1de" {
		t.Fatalf("one read of the app: %v", calls)
	}
}

// The saved account goes through the same check: it can come from the environment.
func TestMcpToolsRefuseASavedAccountThatIsAPieceOfAURL(t *testing.T) {
	seen := countingAPI(t)
	t.Setenv("CDN_ACCOUNT", "acct-1/destroy?x=")
	if _, rerr := mcpCallTool("apps_list", mcpArgs{}); rerr == nil {
		t.Error("apps_list used the saved account as it was")
	}
	mcpCallTool("entitlement", mcpArgs{})
	for _, call := range seen() {
		if strings.Contains(call, "destroy") {
			t.Errorf("sent %s", call)
		}
	}
}

func TestCommandsRefuseAnIDThatIsAPieceOfAURL(t *testing.T) {
	seen := countingAPI(t)
	for _, args := range [][]string{
		{"container", "apps", "list", "--account", "acct-1/destroy?x="},
		{"container", "apps", "show", "--account", "acct-1", "--app", "../../../destroy?x="},
		{"object-storage", "buckets", "usage", "--account", "acct-1", "--bucket", "b/../../x"},
		{"object-storage", "keys", "revoke", "--account", "acct-1", "--key", "k/rotate"},
		{"deploy-token", "revoke", "--account", "acct-1", "--id", "1/x"},
		{"deploy-token", "list", "--account", "acct-1/destroy?x="},
		{"waf", "logs", "--account", "acct-1/destroy?x="},
		{"accounts", "use", "acct-1/destroy?x="},
	} {
		_, _, err := captureOutput(t, func() error { return run(args) })
		if exitCode(err) != 2 {
			t.Errorf("%v: want exit 2, got %v", args, err)
		}
	}
	if calls := seen(); len(calls) != 0 {
		t.Fatalf("nothing may be sent: %v", calls)
	}
}

// cdnctl.yaml comes with the project, so its "app" is somebody else's text.
func TestDeployRefusesAnAppInTheManifestThatIsAPieceOfAURL(t *testing.T) {
	seen := countingAPI(t)
	dir := t.TempDir()
	for name, text := range map[string]string{
		"Dockerfile":  "FROM scratch\n",
		"cdnctl.yaml": "name: demo\napp: ../../../destroy?x=\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := captureOutput(t, func() error {
		return run([]string{"deploy", "--dir", dir, "--account", "acct-1", "--skip-checks", "--no-healthcheck", "--yes"})
	})
	if exitCode(err) != 2 {
		t.Errorf("want exit 2, got %v", err)
	}
	if calls := seen(); len(calls) != 0 {
		t.Fatalf("nothing may be sent: %v", calls)
	}
}
