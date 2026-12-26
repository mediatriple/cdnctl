package main

import (
	"strings"
	"testing"
)

// A password that must never show up in anything a command prints.
const fakeMemberPassword = "correct-horse-battery-staple"

const teamAnswer = `{"status":"success","users":[
  {"id":7,"uuid":"mem-1","name":"Ada","surname":"Lovelace","email":"ada@example.com","phone_number":"+10000000001","roles":[{"id":3,"name":"editor-web"}]},
  {"id":8,"uuid":"mem-2","name":"Alan","surname":"Turing","email":"alan@example.com","phone_number":"+10000000002","roles":[{"id":4,"name":"viewer-web"}]}]}`

const rolesAnswer = `{"status":"success","roles":[{"id":3,"name":"editor-web","display_name":"Editor"},{"id":4,"name":"viewer-web","display_name":"Viewer"}]}`

func teamFake(t *testing.T) *platformRecorder {
	t.Helper()
	rec := newPlatformRecorder(t)
	rec.on("GET subusers", 200, teamAnswer)
	rec.on("GET roles", 200, rolesAnswer)
	previousAsk, previousStdin := teamAsk, teamStdin
	teamAsk = func(string, bool) (string, bool) { return "", false }
	t.Cleanup(func() { teamAsk, teamStdin = previousAsk, previousStdin })
	return rec
}

func TestTeamListAndRoles(t *testing.T) {
	teamFake(t)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"team", "list"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NAME          E-MAIL            ROLES       MEMBER", "Ada Lovelace  ada@example.com   editor-web  mem-1", "Alan Turing   alan@example.com  viewer-web  mem-2"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("team list lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, err = captureOutput(t, func() error { return run([]string{"team", "roles"}) })
	if err != nil || !strings.Contains(stdout, "editor-web  Editor") {
		t.Errorf("team roles: %v\n%s", err, stdout)
	}
	stdout, _, _ = captureOutput(t, func() error { return run([]string{"team", "list", "--format", "json"}) })
	if users, _ := oneJSONObject(t, stdout)["users"].([]any); len(users) != 2 {
		t.Errorf("team list as JSON:\n%s", stdout)
	}

	// A deploy token is not a login session: exit 2 before any request.
	t.Setenv("CDN_ACCESS_TOKEN", "cdnctl_deploy_fake")
	_, _, err = captureOutput(t, func() error { return run([]string{"team", "list"}) })
	if exitCodeOf(err) != 2 {
		t.Errorf("team list with a limited token: exit %d", exitCodeOf(err))
	}
}

func TestTeamAddTakesThePasswordFromStdinNeverFromAFlag(t *testing.T) {
	rec := teamFake(t)
	rec.on("POST subusers/store", 200, `{"status":"success","user":{"id":9,"uuid":"mem-3","email":"grace@example.com","roles":[{"id":3,"name":"editor-web"}]}}`)
	add := []string{"team", "add", "--email", "grace@example.com", "--name", "Grace", "--surname", "Hopper", "--phone", "+10000000003", "--role", "Editor-Web"}

	// --password is refused, and nobody to ask without --password-stdin: exit 2, nothing sent.
	for _, command := range [][]string{
		append(append([]string{}, add...), "--password", fakeMemberPassword),
		add,
		{"team", "add", "--email", "grace@example.com", "--name", "Grace", "--password-stdin"},
		append(append([]string{}, add[:11]...), "--role", "owner", "--password-stdin"),
	} {
		rec.calls, rec.bodies, rec.queries = nil, nil, nil
		teamStdin = strings.NewReader(fakeMemberPassword + "\n")
		_, stderr, err := captureOutput(t, func() error { return run(command) })
		exit, _ := isExitError(err)
		if exit.code != 2 || strings.Contains(rec.joined(), "store") {
			t.Errorf("%v: exit %d, calls %s; want 2 and no member", command, exit.code, rec.joined())
		}
		if strings.Contains(stderr+exit.message, fakeMemberPassword) {
			t.Errorf("%v: the refusal repeats the password", command)
		}
	}

	teamStdin = strings.NewReader(fakeMemberPassword + "\n")
	stdout, stderr, err := captureOutput(t, func() error { return run(append(append([]string{}, add...), "--password-stdin")) })
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	body := rec.bodyOf("POST subusers/store")
	roles, _ := body["roles"].([]any)
	if body["email"] != "grace@example.com" || body["name"] != "Grace" || body["surname"] != "Hopper" || body["phone_number"] != "+10000000003" ||
		body["password"] != fakeMemberPassword || body["password_confirmation"] != fakeMemberPassword || len(roles) != 1 || roles[0] != float64(3) {
		t.Errorf("add body: %v", body)
	}
	if !strings.Contains(stdout, "grace@example.com is added to the team with the role editor-web") || strings.Contains(stdout+stderr, fakeMemberPassword) {
		t.Errorf("add outcome (must not print the password):\n%s%s", stdout, stderr)
	}

	// At a terminal the password is typed twice; two different ones send nothing.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	typed := []string{fakeMemberPassword, "something-else"}
	teamAsk = func(string, bool) (string, bool) { answer := typed[0]; typed = typed[1:]; return answer, true }
	_, _, err = captureOutput(t, func() error { return run(add) })
	if exitCodeOf(err) != 2 || strings.Contains(rec.joined(), "store") {
		t.Errorf("two different passwords: exit %d, calls %s", exitCodeOf(err), rec.joined())
	}

	// The API's field errors reach the person.
	teamAsk = func(string, bool) (string, bool) { return "short", true }
	rec.on("POST subusers/store", 200, `{"status":"error","message":"The given data was invalid.","errors":{"password":["The password must be at least 12 characters."]}}`)
	_, _, err = captureOutput(t, func() error { return run(add) })
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The member was not added:") || !strings.Contains(exit.message, "at least 12 characters") {
		t.Errorf("add refused: %#v", err)
	}
}

func TestTeamUpdateSendsBackWhatIsNotNamed(t *testing.T) {
	rec := teamFake(t)
	rec.on("POST subusers/mem-1/update", 200, `{"status":"success","user":{"email":"ada@example.com","roles":[{"id":3,"name":"editor-web"}]}}`)

	stdout, _, err := captureOutput(t, func() error { return run([]string{"team", "update", "ADA@example.com", "--phone", "+10000000009"}) })
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	body := rec.bodyOf("POST subusers/mem-1/update")
	roles, _ := body["roles"].([]any)
	// The route replaces everything: name, e-mail and roles go back as they were.
	if body["id"] != float64(7) || body["name"] != "Ada" || body["surname"] != "Lovelace" || body["email"] != "ada@example.com" || body["phone_number"] != "+10000000009" || len(roles) != 1 || roles[0] != float64(3) {
		t.Errorf("update body: %v", body)
	}
	if _, sent := body["password"]; sent {
		t.Errorf("no password was asked for, none should be sent: %v", body)
	}
	if !strings.Contains(stdout, "ada@example.com is updated; roles: editor-web.") {
		t.Errorf("update outcome:\n%s", stdout)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	teamStdin = strings.NewReader(fakeMemberPassword + "\n")
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"team", "update", "mem-1", "--role", "viewer-web", "--password-stdin"})
	})
	body = rec.bodyOf("POST subusers/mem-1/update")
	roles, _ = body["roles"].([]any)
	if err != nil || len(roles) != 1 || roles[0] != float64(4) || body["password"] != fakeMemberPassword || strings.Contains(stdout, fakeMemberPassword) {
		t.Errorf("update role and password: %v, %v\n%s", err, body, stdout)
	}

	for command, wantExit := range map[string]int{"nobody@example.com": 1, "": 2} {
		rec.calls, rec.bodies, rec.queries = nil, nil, nil
		line := []string{"team", "update"}
		if command != "" {
			line = append(line, command, "--name", "X")
		}
		_, _, err := captureOutput(t, func() error { return run(line) })
		if exitCodeOf(err) != wantExit || strings.Contains(rec.joined(), "update") {
			t.Errorf("%v: exit %d, calls %s", line, exitCodeOf(err), rec.joined())
		}
	}
	// Nothing to change is a usage error, not a silent rewrite of the member.
	_, _, err = captureOutput(t, func() error { return run([]string{"team", "update", "ada@example.com"}) })
	if exitCodeOf(err) != 2 {
		t.Errorf("update with nothing named: exit %d", exitCodeOf(err))
	}
}

func TestTeamRmNeedsYes(t *testing.T) {
	rec := teamFake(t)
	_, _, err := captureOutput(t, func() error { return run([]string{"team", "rm", "ada@example.com"}) })
	if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
		t.Fatalf("rm without --yes: exit %d, calls %v", exitCodeOf(err), rec.calls)
	}
	// The API answers a removal with status "info".
	rec.on("GET subusers/mem-1/destroy", 200, `{"status":"info","message":""}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"team", "rm", "ada@example.com", "--yes"}) })
	if err != nil || !strings.Contains(stdout, "ada@example.com is removed from the team") {
		t.Errorf("rm: %v\n%s", err, stdout)
	}
	_, _, err = captureOutput(t, func() error { return run([]string{"team", "rm", "nobody@example.com", "--yes"}) })
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "No team member with the e-mail or UUID nobody@example.com") {
		t.Errorf("rm of an unknown member: %#v", err)
	}
}

func TestSiteTokens(t *testing.T) {
	rec := newPlatformRecorder(t)
	const key = "cdntr_site_fakeKeyForTests000000"
	rec.on("GET accounts/acct/site_tokens", 200, `{"status":"success","account_uuid":"acct","tokens":[{"id":12,"name":"Blog","domain":"blog.example.com","prefix":"cdntr_site_ab12","last_used_at":null,"created_at":"2026-12-20T08:00:00.000000Z"}]}`)
	rec.on("POST accounts/acct/site_tokens", 200, `{"status":"success","message":"created","token":"`+key+`","item":{"id":13,"name":"Shop","domain":"shop.example.com","prefix":"cdntr_site_fake"}}`)

	stdout, _, err := captureOutput(t, func() error { return run([]string{"site-token", "list", "--account", "acct"}) })
	if err != nil || !strings.Contains(stdout, "12  Blog  blog.example.com  cdntr_site_ab12  -          2026-12-20 08:00") {
		t.Errorf("list: %v\n%s", err, stdout)
	}

	stdout, stderr, err := captureOutput(t, func() error {
		return run([]string{"site-token", "create", "--account", "acct", "--name", "Shop", "--domain", "https://www.shop.example.com/", "--json"})
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if body := rec.bodyOf("POST accounts/acct/site_tokens"); body["name"] != "Shop" || body["domain"] != "https://www.shop.example.com/" {
		t.Errorf("create body: %v", body)
	}
	// The key is there once, as text, also when JSON was asked for.
	if strings.Count(stdout, key) != 1 || strings.Contains(stdout, `"token"`) || !strings.Contains(stdout, "shown ONCE") || !strings.Contains(stderr, "JSON output never carries it") {
		t.Errorf("create output:\n%s\n%s", stdout, stderr)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	for _, command := range [][]string{
		{"site-token", "revoke", "--account", "acct", "--id", "12"},
		{"site-token", "revoke", "--account", "acct", "--yes"},
		{"site-token", "revoke", "--account", "acct", "--id", "x", "--yes"},
		{"site-token"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v", command, exitCodeOf(err), rec.calls)
		}
	}
	stdout, _, err = captureOutput(t, func() error { return run([]string{"site-token", "revoke", "--account", "acct", "--id", "12", "--yes"}) })
	if err != nil || !strings.Contains(stdout, "Connection key 12 is revoked.") || rec.joined() != "POST accounts/acct/site_tokens/12/revoke" {
		t.Errorf("revoke: %v, %s\n%s", err, rec.joined(), stdout)
	}
	// The route answers 200 "Account not found" for a key that is not there.
	rec.on("POST accounts/acct/site_tokens/99/revoke", 200, `{"status":"warning","message":"Account not found"}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"site-token", "revoke", "--account", "acct", "--id", "99", "--yes"}) })
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "No active connection key 99 on this account.") {
		t.Errorf("revoke of an unknown key: %#v", err)
	}
}

func TestTeamAndSiteTokenMcpToolsOnlyRead(t *testing.T) {
	rec := teamFake(t)
	rec.on("GET accounts/acct/site_tokens", 200, `{"status":"success","tokens":[{"id":12,"name":"Blog","prefix":"cdntr_site_ab12"}]}`)
	answers := mcpSession(t,
		mcpCallLine(1, "team_list", `{}`),
		mcpCallLine(2, "site_tokens_list", `{"account":"acct"}`),
		mcpCallLine(3, "team_add", `{"email":"x@example.com","confirm":true}`),
		mcpCallLine(4, "team_rm", `{"member":"ada@example.com","confirm":true}`),
		mcpCallLine(5, "site_token_create", `{"account":"acct","confirm":true}`),
	)
	for i, answer := range answers[:2] {
		if result, isError := mcpResult(t, answer); isError || result["succeeded"] != true {
			t.Errorf("read tool %d: %v %v", i+1, isError, result)
		}
	}
	for i, answer := range answers[2:] {
		if text, isError := mcpText(t, answer); !isError || !strings.Contains(text, "unknown tool") {
			t.Errorf("write %d must not be a tool: %v %q", i+3, isError, text)
		}
	}
	if rec.joined() != "GET subusers, GET accounts/acct/site_tokens" {
		t.Errorf("calls: %s", rec.joined())
	}
}

func TestHelpPrintsOneCommandsLines(t *testing.T) {
	englishMessages(t)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"help", "container", "git"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"  cdnctl container git deploy --repo <https_url> --yes", "  cdnctl container git status [--wait]", "it is never", "CDNCTL_GIT_TOKEN"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help container git lacks %q:\n%s", want, stdout)
		}
	}
	for _, other := range []string{"cdnctl container apps", "cdnctl team", "cdnctl login", "Environment:"} {
		if strings.Contains(stdout, other) {
			t.Errorf("help container git prints %q too:\n%s", other, stdout)
		}
	}
	// A word is matched whole: "team" is not "te".
	stdout, _, err = captureOutput(t, func() error { return run([]string{"help", "team"}) })
	if err != nil || strings.Count(stdout, "  cdnctl team ") != 5 || !strings.Contains(stdout, "never a flag") {
		t.Errorf("help team: %v\n%s", err, stdout)
	}
	_, _, err = captureOutput(t, func() error { return run([]string{"help", "te"}) })
	if exit, _ := isExitError(err); exit.code != 2 || !strings.Contains(exit.message, "No command starts with: cdnctl te.") {
		t.Errorf("help for an unknown command: %#v", err)
	}
	// Bare help is still the whole banner.
	stdout, _, err = captureOutput(t, func() error { return run([]string{"help"}) })
	if err != nil || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "Exit code: 0 done, 1 the API refused") || strings.Contains(stdout, "All commands print JSON.") {
		t.Errorf("bare help: %v", err)
	}
}
