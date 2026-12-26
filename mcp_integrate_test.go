package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// mcpListedTools returns tools/list as the server answers it.
func mcpListedTools(t *testing.T) []map[string]any {
	t.Helper()
	answers := mcpSession(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	result, _ := answers[0]["result"].(map[string]any)
	tools := arrayMap(result["tools"])
	if len(tools) < 100 {
		t.Fatalf("tools/list holds %d tools: the reader is broken", len(tools))
	}
	return tools
}

// mcpAnyAPI is an API that records every request and answers each with one body.
func mcpAnyAPI(t *testing.T, status int, body string) *[]string {
	t.Helper()
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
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
	return &requests
}

// The list an assistant reads is the only documentation it has: one name per
// tool, a description that says what the tool does, and a schema in which
// every argument is explained.
func TestMcpToolListIsWellFormed(t *testing.T) {
	englishMessages(t)
	name := regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)
	seen := map[string]bool{}
	for _, tool := range mcpListedTools(t) {
		tool := tool
		id := strval(tool["name"])
		if !name.MatchString(id) {
			t.Errorf("tool name %q is not lower_snake_case", id)
		}
		if seen[id] {
			t.Errorf("tools/list names %s twice", id)
		}
		seen[id] = true
		description := strings.TrimSpace(strval(tool["description"]))
		if len(description) < 40 || !strings.HasSuffix(description, ".") {
			t.Errorf("%s: the description must be a sentence that says what the tool does: %q", id, description)
		}
		schema, _ := tool["inputSchema"].(map[string]any)
		if schema["type"] != "object" {
			t.Errorf("%s: inputSchema.type is %v, want object", id, schema["type"])
			continue
		}
		properties, isMap := schema["properties"].(map[string]any)
		if !isMap {
			t.Errorf("%s: inputSchema has no properties object", id)
			continue
		}
		for key, raw := range properties {
			property, _ := raw.(map[string]any)
			if strval(property["type"]) == "" {
				t.Errorf("%s.%s has no type", id, key)
			}
			if len(strings.TrimSpace(strval(property["description"]))) < 8 {
				t.Errorf("%s.%s has no description", id, key)
			}
		}
		for _, required := range mcpRequired(schema) {
			if properties[required] == nil {
				t.Errorf("%s requires %q, which is not one of its arguments", id, required)
			}
		}
		if properties["confirm"] != nil && !strings.Contains(strings.ToLower(description), "confirm") {
			t.Errorf("%s takes confirm but its description does not say that it needs it", id)
		}
		if properties["confirm"] == nil && properties["dry_run"] == nil && id != "deploy" &&
			!strings.Contains(description, "Read-only") && !strings.Contains(description, "Changes nothing") && !strings.Contains(description, "local") {
			t.Errorf("%s takes neither confirm nor dry_run, so it must be a read, and its description must say \"Read-only\": %q", id, description)
		}
	}
}

// mcpRequired reads the required list of a schema.
func mcpRequired(schema map[string]any) []string {
	var names []string
	list, _ := schema["required"].([]any)
	for _, item := range list {
		if name, ok := item.(string); ok {
			names = append(names, name)
		}
	}
	return names
}

// mcpSampleArguments builds arguments that satisfy a tool's schema: every
// required argument, and nothing else.
func mcpSampleArguments(tool map[string]any) map[string]any {
	schema, _ := tool["inputSchema"].(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	args := map[string]any{"account": "acct-uuid"}
	if properties["account"] == nil {
		delete(args, "account")
	}
	for _, key := range mcpRequired(schema) {
		property, _ := properties[key].(map[string]any)
		if enum, ok := property["enum"].([]any); ok && len(enum) > 0 {
			args[key] = enum[0]
			continue
		}
		switch strval(property["type"]) {
		case "boolean":
			args[key] = true
		case "integer", "number":
			args[key] = 1
		case "array":
			items, _ := property["items"].(map[string]any)
			if enum, ok := items["enum"].([]any); ok && len(enum) > 0 {
				args[key] = []any{enum[0]}
			} else {
				args[key] = []any{"203.0.113.7"}
			}
		case "object":
			args[key] = map[string]any{}
		default:
			args[key] = "example.com"
		}
	}
	return args
}

// The line of this round: a tool that changes something sends nothing until
// the call carries confirm: true. Checked for every tool that takes confirm,
// whichever file registered it; a tool that previews by default is asked for
// the real change (dry_run: false) and must refuse it the same way.
func TestMcpEveryWriteToolSendsNothingWithoutConfirm(t *testing.T) {
	requests := mcpAnyAPI(t, 200, `{"status":"success"}`)
	tools := mcpListedTools(t)
	writes := 0
	for _, tool := range tools {
		schema, _ := tool["inputSchema"].(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		if properties["confirm"] == nil {
			continue
		}
		writes++
		id := strval(tool["name"])
		args := mcpSampleArguments(tool)
		if properties["dry_run"] != nil {
			args["dry_run"] = false
		}
		if id == "files_get" { // a read, unless it replaces a local file
			args["force"] = true
		}
		for _, confirm := range []any{nil, false, "true", "yes", 1} {
			if confirm == nil {
				delete(args, "confirm")
			} else {
				args["confirm"] = confirm
			}
			encoded, err := json.Marshal(args)
			if err != nil {
				t.Fatal(err)
			}
			*requests = nil
			answers := mcpSession(t, mcpCallLine(1, id, string(encoded)))
			text, isError := mcpText(t, answers[0])
			if answers[0]["error"] != nil {
				isError = true
			}
			if !isError {
				t.Errorf("%s with confirm %v did not refuse: %s", id, confirm, text)
			}
			if len(*requests) != 0 {
				t.Errorf("%s with confirm %v sent %v before being confirmed", id, confirm, *requests)
			}
		}
	}
	if writes < 30 {
		t.Errorf("only %d tools take confirm: the reader is broken", writes)
	}
}

// The read tools added when the families were put together run the command
// they name: each sends its request to the route of that command and answers
// its JSON.
func TestMcpReadToolsOfTheIntegrationRunTheirCommand(t *testing.T) {
	compose := filepath.Join(t.TempDir(), "docker-compose.yml")
	if err := os.WriteFile(compose, []byte("services:\n  web:\n    image: nginx\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	composeJSON, _ := json.Marshal(compose)
	cases := []struct {
		tool, arguments, request string
	}{
		{"team_roles", `{}`, "GET /api/roles"},
		{"deploy_tokens_list", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/deploy-tokens"},
		{"acme_tokens_list", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/acme/tokens"},
		{"sessions_list", `{}`, "GET /api/tokens"},
		{"container_preflight", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/preflight"},
		{"container_usage", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/usage"},
		{"registry_credentials_list", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/registry-credentials"},
		{"imports_list", `{"account":"acct-uuid","app":"app-1"}`, "GET /api/accounts/acct-uuid/platform/container/apps/app-1/imports"},
		{"compose_preview", `{"account":"acct-uuid","file":` + string(composeJSON) + `}`, "POST /api/accounts/acct-uuid/platform/container/compose/preview"},
		{"git_connections", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/git/connections"},
		{"git_repositories", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/platform/container/git/repositories"},
		{"bucket_usage", `{"account":"acct-uuid","bucket":"b-1"}`, "GET /api/accounts/acct-uuid/platform/container/object-storage/buckets/b-1/usage"},
		{"domain_target", `{"account":"acct-uuid"}`, "GET /api/cname/acct-uuid/getServiceDomain"},
		{"domain_verify_route", `{"account":"acct-uuid","domains":["www.example.com"]}`, "POST /api/accounts/acct-uuid/hostname_destinations/verify"},
		{"ssl_dns01_status", `{"account":"acct-uuid","domain":"example.com"}`, "GET /api/certificates/acct-uuid/dns01/status"},
		{"origin_tls_show", `{"account":"acct-uuid"}`, "GET /api/accounts/acct-uuid/origin-tls"},
		{"source_show", `{"account":"acct-uuid"}`, "GET /api/accounts/pull-cdn/acct-uuid/show"},
		{"mobile_redirect_show", `{"account":"acct-uuid"}`, "GET /api/accounts/pull-cdn/acct-uuid/show"},
		{"cert_show", `{"account":"acct-uuid","id":"7"}`, "GET /api/accounts/acct-uuid/origin-certs/7"},
		{"logs_list", `{"account":"acct-uuid","day":"2026-12-24"}`, "GET /api/accounts/acct-uuid/logpush/files"},
		{"notifications_count", `{}`, "GET /api/notification/user/notifications/count"},
	}
	listed := map[string]bool{}
	for _, tool := range mcpListedTools(t) {
		listed[strval(tool["name"])] = true
	}
	for _, c := range cases {
		if !listed[c.tool] {
			t.Errorf("tools/list lacks %s", c.tool)
			continue
		}
		requests := mcpAnyAPI(t, 200, `{"status":"success"}`)
		answers := mcpSession(t, mcpCallLine(1, c.tool, c.arguments))
		text, _ := mcpText(t, answers[0])
		if strings.Contains(text, "usage:") || strings.Contains(text, "unknown flag") || strings.Contains(text, "unknown command") {
			t.Errorf("%s did not reach its command: %s", c.tool, text)
		}
		sent := append([]string{}, *requests...)
		sort.Strings(sent)
		if len(sent) != 1 || sent[0] != c.request {
			t.Errorf("%s sent %v, want only %s", c.tool, sent, c.request)
		}
	}
}
