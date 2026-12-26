package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of what the review of the parity round found in `cdnctl mcp`.

// inFolder makes dir the working directory for the rest of the test.
func inFolder(t *testing.T, dir string) {
	t.Helper()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
}

func mcpEncoded(t *testing.T, args map[string]any) string {
	t.Helper()
	data, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// An argument that ends up in the path of a call must not reach another route:
// several of the API's plain GETs delete ("…/destroy"), and a %2F counts as a
// slash there. Every text argument of every tool is tried, confirmed.
func TestMcpNoArgumentReachesAnotherRoute(t *testing.T) {
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(w, `{"status":"error","message":"no"}`)
	}))
	defer server.Close()
	mcpAnyAPI(t, 200, `{}`) // the environment
	t.Setenv("CDN_ENDPOINT", server.URL)
	inFolder(t, t.TempDir())

	tried := 0
	for _, tool := range mcpListedTools(t) {
		id := strval(tool["name"])
		schema := childMap(tool, "inputSchema")
		for key, raw := range childMap(schema, "properties") {
			property, _ := raw.(map[string]any)
			if property["type"] != "string" || property["enum"] != nil {
				continue
			}
			for _, value := range []string{"zz/destroy", "zz/destroy?y=", "../zz/destroy"} {
				args := mcpSampleArguments(tool)
				args["confirm"], args["dry_run"] = true, false
				args[key] = value
				paths = nil
				mcpSession(t, mcpCallLine(1, id, mcpEncoded(t, args)))
				for _, path := range paths {
					if strings.Contains(path, "zz/destroy") {
						t.Errorf("%s with %s=%q sent %s", id, key, value, path)
					}
				}
				tried++
			}
		}
	}
	if tried < 300 {
		t.Errorf("only %d calls: the reader is broken", tried)
	}
}

// Every tool, the built-in ones too, answers JSON that says whether it worked,
// and marks a failure.
func TestMcpEveryAnswerSaysWhetherItWorked(t *testing.T) {
	for _, status := range []int{401, 403} {
		requests := mcpAnyAPI(t, status, `{"status":"error","message":"The fake refuses."}`)
		for _, tool := range mcpListedTools(t) {
			id := strval(tool["name"])
			if id == "project_info" || id == "check" || id == "deploy" { // they read local files first
				continue
			}
			args := mcpSampleArguments(tool)
			*requests = nil
			text, isError := mcpText(t, mcpSession(t, mcpCallLine(1, id, mcpEncoded(t, args)))[0])
			if len(*requests) == 0 {
				continue
			}
			var answer map[string]any
			if !isError {
				t.Errorf("%s: HTTP %d is not marked as an error: %s", id, status, text)
			}
			if json.Unmarshal([]byte(text), &answer) == nil {
				if answer["succeeded"] != false {
					t.Errorf("%s: HTTP %d answers succeeded %v: %s", id, status, answer["succeeded"], text)
				}
			} else if strings.TrimSpace(text) == "" {
				t.Errorf("%s: HTTP %d: an empty answer", id, status)
			}
		}
	}
}

func TestMcpArgumentsOfAnotherTypeAreRefusedByName(t *testing.T) {
	requests := mcpAnyAPI(t, 200, `{"status":"success"}`)
	for _, c := range [][3]string{
		{"app_logs", `{"account":"acct","app":"app-1","tail":"20"}`, "tail must be a whole number. Nothing was sent."},
		{"purge_paths", `{"account":"acct","paths":"/a, /b","confirm":true}`, "paths must be a list. Nothing was sent."},
		{"purge_paths", `{"account":"acct","paths":["/a",{}],"confirm":true}`, "paths must be a list whose values are each a string. Nothing was sent."},
		{"waf_logs", `{"account":"acct","range":"2w"}`, "range must be one of 1h, 1d, 7d, 30d. Nothing was sent."},
		{"waf_exempt", `{"account":"acct","ref":"abcdef123456","dry_run":"false","confirm":true}`, "dry_run must be true or false. Nothing was sent."},
		{"app_logs", `{"account":["acct"],"app":"app-1"}`, "account must be a string. Nothing was sent."},
	} {
		answer := mcpSession(t, mcpCallLine(1, c[0], c[1]))[0]
		said := strval(childMap(answer, "error")["message"])
		if answer["result"] != nil {
			said, _ = mcpText(t, answer)
		}
		if said != c[2] {
			t.Errorf("%s %s: %q, want %q", c[0], c[1], said, c[2])
		}
	}
	if len(*requests) != 0 {
		t.Errorf("sent %v", *requests)
	}
	// An id that is copied as a number is the same id.
	mcpSession(t, mcpCallLine(1, "rule_show", `{"account":"acct","id":71}`))
	if !strings.Contains(strings.Join(*requests, ","), "/71/") {
		t.Errorf("a whole number as an id: %v", *requests)
	}
}

func TestMcpRulesNeverShowAnOriginHeadersValue(t *testing.T) {
	list := `{"status":"success","advanced_managements":[{"id":71,"path_regex":"/","configuration":{"proxy_origin_headers":["X-Origin-Key s3cret-value"]}},
 {"id":72,"path_regex":"/a","configuration":"{\"proxy_origin_headers\":\"X-Origin-Key s3cret-value\"}"}]}`
	edit := `{"status":"success","id":71,"masked":[],"rule":{"type":["http"],"path_regex":"/","server_domain_names":["www.example.com"],"proxy_origin_headers":"X-Origin-Key s3cret-value\nX-Country $geoip_country","custom_headers":"X-Frame-Options DENY"}}`
	for _, call := range [][3]string{{"rules_list", `{"account":"acct"}`, list}, {"rule_show", `{"account":"acct","id":"71"}`, edit}} {
		mcpAnyAPI(t, 200, call[2])
		text, isError := mcpText(t, mcpSession(t, mcpCallLine(1, call[0], call[1]))[0])
		if isError || strings.Contains(text, "s3cret-value") || !strings.Contains(text, "X-Origin-Key (set)") {
			t.Errorf("%s: error %v\n%s", call[0], isError, text)
		}
	}
	text, _ := mcpText(t, mcpSession(t, mcpCallLine(1, "rule_show", `{"account":"acct","id":"71"}`))[0])
	for _, want := range []string{"X-Origin-Key (set)", "$geoip_country", "X-Frame-Options DENY", "masked_headers"} {
		if !strings.Contains(text, want) {
			t.Errorf("rule_show lacks %q:\n%s", want, text)
		}
	}
}

func TestMcpFilesGetAsksBeforeItReplacesOrLeavesTheFolder(t *testing.T) {
	requests := mcpAnyAPI(t, 200, `{"status":"success"}`)
	dir := t.TempDir()
	inFolder(t, dir)
	outside := filepath.Join(t.TempDir(), "x.css")
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"account": "acct", "path": "/a.css", "force": true},
		{"account": "acct", "path": "/a.css", "out": outside},
		{"account": "acct", "path": "/a.css", "out": "../x.css"},
		{"account": "acct", "path": "/a.css", "out": "link/x.css"},
	} {
		*requests = nil
		text, isError := mcpText(t, mcpSession(t, mcpCallLine(1, "files_get", mcpEncoded(t, args)))[0])
		if !isError || !strings.Contains(text, "confirm") || len(*requests) != 0 {
			t.Errorf("%v: error %v, sent %v: %s", args, isError, *requests, text)
		}
		args["confirm"] = true
		mcpSession(t, mcpCallLine(1, "files_get", mcpEncoded(t, args)))
		if len(*requests) == 0 {
			t.Errorf("%v: confirmed and nothing was asked", args)
		}
	}
	*requests = nil
	mcpSession(t, mcpCallLine(1, "files_get", `{"account":"acct","path":"/a.css"}`))
	if len(*requests) == 0 {
		t.Error("a new file in the working directory needs no confirm")
	}
}

func TestMcpWafExemptNeverCoversTheWholeSite(t *testing.T) {
	requests := mcpAnyAPI(t, 200, `{"status":"success"}`)
	for _, tool := range mcpListedTools(t) {
		if tool["name"] == "waf_exempt" && childMap(childMap(tool, "inputSchema"), "properties")["whole_site"] != nil {
			t.Error("waf_exempt still offers whole_site")
		}
	}
	for _, args := range []string{
		`{"account":"acct","ref":"abcdef123456","path":"/","prefix":true,"dry_run":false,"confirm":true}`,
		`{"account":"acct","ref":"abcdef123456","path":"//","prefix":true}`,
		`{"account":"acct","ref":"abcdef123456","dry_run":false}`,
	} {
		if text, isError := mcpText(t, mcpSession(t, mcpCallLine(1, "waf_exempt", args))[0]); !isError {
			t.Errorf("%s was not refused: %s", args, text)
		}
	}
	if len(*requests) != 0 {
		t.Errorf("sent %v", *requests)
	}
}

// A block of every address there is and one of a very wide range: refused here
// as on the command line, before the list is even read.
func TestMcpSecurityBlockRefusesTheWholeInternet(t *testing.T) {
	requests := mcpAnyAPI(t, 200, `{"status":"success","ip_lists":{"blacklist":[]}}`)
	name := ""
	for _, tool := range mcpListedTools(t) {
		if id := strval(tool["name"]); strings.Contains(id, "ip") && strings.Contains(id, "block") && !strings.Contains(id, "unblock") {
			name = id
			args := mcpSampleArguments(tool)
			args["confirm"] = true
			for key, raw := range childMap(childMap(tool, "inputSchema"), "properties") {
				if property, _ := raw.(map[string]any); key != "account" && property["type"] == "string" && property["enum"] == nil && key != "note" {
					args[key] = "0.0.0.0/0"
				} else if property["type"] == "array" {
					args[key] = []any{"0.0.0.0/0"}
				}
			}
			text, isError := mcpText(t, mcpSession(t, mcpCallLine(1, id, mcpEncoded(t, args)))[0])
			if !isError || !strings.Contains(text, "every address there is") {
				t.Errorf("%s %v: error %v: %s", id, args, isError, text)
			}
		}
	}
	if name == "" {
		t.Fatal("no tool blocks an address")
	}
	if len(*requests) != 0 {
		t.Errorf("sent %v", *requests)
	}
}
