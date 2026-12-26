package main

import (
	"strings"
	"testing"
)

const cdnStatusPath = "/api/advanced_managements/acct-uuid/deploy_status"

func TestCdnStatusSaysWhereTheConfigurationStands(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"live","config_read_at":"2026-12-25T10:00:01.000+03:00","finished_at":"2026-12-25T10:00:40.000+03:00","covers":true}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "status", "--account", "acct-uuid", "--since", "2026-12-25T10:00:00.125+03:00")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stdout, "The saved configuration is live at the edge (published 2026-12-25T10:00:40.000+03:00).") ||
		!strings.Contains(stdout, "That publish read the change saved at 2026-12-25T10:00:00.125+03:00.") {
		t.Errorf("stdout: %q", stdout)
	}
	// The + of the offset must not arrive as a space.
	if calls := fake.sent("GET", cdnStatusPath); len(calls) != 1 || calls[0].Query != "since=2026-12-25T10%3A00%3A00.125%2B03%3A00" {
		t.Errorf("query: %+v", calls)
	}

	// --format json: the API's answer as one object.
	stdout, _, code, _ = cdnRun(t, "cdn", "status", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 0 || got["state"] != "live" || got["_http_status"] != nil {
		t.Errorf("json: exit %d, %v", code, got)
	}
}

func TestCdnStatusExitsOneWhenTheLastPublishFailed(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"failed","covers":false,"reason":"config_refused","reason_message":"The edge refused the configuration.","customer_action":true,"retry":{"attempt":3,"max_attempts":3,"parked":true,"retry_at":null}}`)

	stdout, _, code, _ := cdnRun(t, "cdn", "status", "--account", "acct-uuid")
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, want := range []string{
		"The last publish failed: The edge refused the configuration.",
		"The cause is in the account's own settings.",
		"There is no automatic retry",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}

	// The same failure in JSON is still exit 1, and still one object.
	stdout, _, code, _ = cdnRun(t, "cdn", "status", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["state"] != "failed" {
		t.Errorf("json: exit %d, %v", code, got)
	}

	// A since the API cannot read: HTTP 422, field by field, exit 1.
	fake.on("GET", cdnStatusPath, cdnAnswer(422, `{"status":"error","message":"The since is not a valid date.","errors":{"since":["The since is not a valid date."]}}`))
	_, _, code, message := cdnRun(t, "cdn", "status", "--account", "acct-uuid", "--since", "yesterday")
	if code != 1 || !strings.Contains(message, "The publish status could not be read: The since is not a valid date.") || !strings.Contains(message, "  since: The since is not a valid date.") {
		t.Errorf("422: exit %d, %q", code, message)
	}
}

func TestCdnPublishMapsWarningAndErrorToExitOne(t *testing.T) {
	const path = "/api/advanced_managements/acct-uuid/republish"
	fake := newCdnFake(t)

	fake.on("POST", path, `{"status":"success","message":"Publishing to the edge started.","saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":true}}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "publish", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Publishing started.") || !strings.Contains(stdout, "cdnctl cdn status --since 2026-12-25T10:00:00.125+03:00") {
		t.Errorf("success: exit %d, %q", code, stdout)
	}

	// A paused account: HTTP 200, status warning. Nothing was published.
	fake.on("POST", path, `{"status":"warning","message":"Nothing was published because the account is paused.","saved_at":"x","deploy":{"queued":false,"reason":"account_paused"}}`)
	_, _, code, message := cdnRun(t, "cdn", "publish", "--account", "acct-uuid")
	if code != 1 || message != "Not published: Nothing was published because the account is paused." {
		t.Errorf("warning: exit %d, %q", code, message)
	}

	// The pipeline could not be reached: HTTP 200, status error.
	fake.on("POST", path, `{"status":"error","message":"The publish could not be started.","saved_at":"x","deploy":{"queued":false,"reason":"pipeline_unreachable"}}`)
	_, _, code, message = cdnRun(t, "cdn", "publish", "--account", "acct-uuid")
	if code != 1 || message != "Not published: The publish could not be started." {
		t.Errorf("error: exit %d, %q", code, message)
	}

	// A viewer: 403 from the role check.
	fake.on("POST", path, cdnAnswer(403, `{"status":"error","error_code":"read_only_role","message":"Your role is read-only; this action is not permitted."}`))
	_, _, code, message = cdnRun(t, "cdn", "publish", "--account", "acct-uuid")
	if code != 1 || message != "Not published: Your role is read-only; this action is not permitted." {
		t.Errorf("403: exit %d, %q", code, message)
	}

	// A session that ended: the text says what to do.
	fake.on("POST", path, cdnAnswer(401, `{"message":"Unauthenticated."}`))
	_, _, code, message = cdnRun(t, "cdn", "publish", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Sign in again with `cdnctl login`") {
		t.Errorf("401: exit %d, %q", code, message)
	}
}

func TestCdnPublishWaitFollowsTheSaveToTheEdge(t *testing.T) {
	const publish = "/api/advanced_managements/acct-uuid/republish"
	const receipt = `{"status":"success","saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":true}}`
	fake := newCdnFake(t)
	fake.on("POST", publish, receipt)

	// An older deploy that is live does not count: only the one that covers the save.
	fake.on("GET", cdnStatusPath,
		`{"status":"success","state":"publishing","covers":false}`,
		`{"status":"success","state":"live","covers":false}`,
		`{"status":"success","state":"publishing","covers":true}`,
		`{"status":"success","state":"live","covers":true}`,
	)
	stdout, stderr, code, _ := cdnRun(t, "cdn", "publish", "--account", "acct-uuid", "--wait")
	if code != 0 || !strings.Contains(stdout, "Live at the edge.") || !strings.Contains(stderr, "Waiting for the edge...") {
		t.Fatalf("wait: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	polls := fake.sent("GET", cdnStatusPath)
	if len(polls) != 4 {
		t.Fatalf("%d polls, want 4", len(polls))
	}
	for _, poll := range polls {
		if poll.Query != "since=2026-12-25T10%3A00%3A00.125%2B03%3A00" {
			t.Errorf("poll query %q", poll.Query)
		}
	}

	// The deploy for the save failed: exit 1 with the reason.
	fake.reset()
	fake.on("GET", cdnStatusPath,
		`{"status":"success","state":"publishing","covers":false}`,
		`{"status":"success","state":"failed","covers":true,"reason_message":"The edge refused the configuration.","retry":{"parked":false,"retry_at":"2026-12-25T10:05:00+03:00"}}`,
	)
	_, _, code, message := cdnRun(t, "cdn", "publish", "--account", "acct-uuid", "--wait")
	if code != 1 || !strings.Contains(message, "The last publish failed: The edge refused the configuration.") || !strings.Contains(message, "It is retried automatically at 2026-12-25T10:05:00+03:00.") {
		t.Errorf("failed: exit %d, %q", code, message)
	}

	// Nothing arrives: the wait ends at --timeout on the (fake) clock, exit 1.
	fake.reset()
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"publishing","covers":false}`)
	_, _, code, message = cdnRun(t, "cdn", "publish", "--account", "acct-uuid", "--wait", "--timeout", "30")
	if code != 1 || !strings.Contains(message, "did not reach the edge within 30 seconds") {
		t.Errorf("timeout: exit %d, %q", code, message)
	}
	// The fake clock moves 10 s per read: a 30 s wait is three or four looks, never thirty.
	if polls := len(fake.sent("GET", cdnStatusPath)); polls < 2 || polls > 4 {
		t.Errorf("%d polls in a 30 s wait", polls)
	}

	// --format json with --wait: ONE object, printed after the wait, with the last status.
	fake.reset()
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"live","covers":true}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "publish", "--account", "acct-uuid", "--wait", "--format", "json")
	got := oneJSONObject(t, stdout)
	if edge, _ := got["edge"].(map[string]any); code != 0 || edge["state"] != "live" || got["saved_at"] == nil {
		t.Errorf("json: exit %d, %v", code, got)
	}
}

func TestWaitForDeployAfterASaveWithoutAReceipt(t *testing.T) {
	fake := newCdnFake(t)
	// The mark is the moment the last deploy read the account; the save's own
	// deploy is the first that read it at another moment.
	fake.on("GET", cdnStatusPath,
		`{"status":"success","state":"live","config_read_at":"2026-12-25T09:00:00.000+03:00"}`,
		`{"status":"success","state":"live","config_read_at":"2026-12-25T09:00:00.000+03:00"}`,
		`{"status":"success","state":"publishing","config_read_at":"2026-12-25T10:00:02.000+03:00"}`,
		`{"status":"success","state":"live","config_read_at":"2026-12-25T10:00:02.000+03:00"}`,
	)
	mark, err := cdnDeployMark("acct-uuid")
	if err != nil || mark != "mark:2026-12-25T09:00:00.000+03:00" {
		t.Fatalf("mark %q, %v", mark, err)
	}
	status, err := waitForDeploy("acct-uuid", mark, 300)
	if err != nil || status["state"] != "live" {
		t.Fatalf("wait: %v, %v", err, status)
	}
	polls := fake.sent("GET", cdnStatusPath)
	if len(polls) != 4 || polls[3].Query != "" {
		t.Errorf("polls: %+v", polls)
	}
}

func TestWaitForDeployStopsOnAPausedAccount(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"paused","covers":false}`)
	_, err := waitForDeploy("acct-uuid", "2026-12-25T10:00:00.125+03:00", 300)
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The account is paused") {
		t.Fatalf("paused: %#v", err)
	}
	if polls := len(fake.sent("GET", cdnStatusPath)); polls != 1 {
		t.Errorf("%d polls for a paused account, want 1", polls)
	}
}

func TestCdnCommandsRefuseALimitedTokenBeforeAnyRequest(t *testing.T) {
	fake := newCdnFake(t)
	t.Setenv("CDN_ACCESS_TOKEN", "cdnctl_deploy_abcdef")
	for _, argv := range [][]string{
		{"cdn", "status", "--account", "acct-uuid"},
		{"cdn", "publish", "--account", "acct-uuid"},
	} {
		_, _, code, message := cdnRun(t, argv...)
		if code != 2 || !strings.Contains(message, "needs a login session") {
			t.Errorf("%v: exit %d, %q", argv, code, message)
		}
	}
	if got := fake.log(); got != "" {
		t.Errorf("requests were sent: %s", got)
	}
}

func TestCdnStatusAndPublishRefuseABadCommandLine(t *testing.T) {
	fake := newCdnFake(t)
	for _, argv := range [][]string{
		{"cdn", "status", "extra", "--account", "acct-uuid"},
		{"cdn", "status", "--account", "acct-uuid", "--format", "yaml"},
		{"cdn", "publish", "--account", "acct-uuid", "--timeout", "0"},
		{"cdn", "publish", "--account", "acct-uuid", "--nope"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
	if got := fake.log(); got != "" {
		t.Errorf("requests were sent: %s", got)
	}
}

func TestCdnStatusAndPublishMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"live","covers":false}`)
	fake.on("POST", "/api/advanced_managements/acct-uuid/republish", `{"status":"success","saved_at":"2026-12-25T10:00:00.125+03:00","deploy":{"queued":true}}`)

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "cdn_status", `{"account":"acct-uuid"}`),
		mcpCallLine(3, "cdn_publish", `{"account":"acct-uuid"}`),
		mcpCallLine(4, "cdn_publish", `{"account":"acct-uuid","confirm":true}`),
	)
	if names := cdnMcpNames(answers[0]); !strings.Contains(names, " cdn_status ") || !strings.Contains(names, " cdn_publish ") {
		t.Errorf("tools/list lacks the tools:%s", names)
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"state": "live"`) {
		t.Errorf("cdn_status: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); !isError || !strings.Contains(text, "confirm") {
		t.Errorf("cdn_publish without confirm: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); isError || !strings.Contains(text, `"succeeded": true`) {
		t.Errorf("cdn_publish with confirm: isError %v, %s", isError, text)
	}
	if got := fake.log(); got != "GET "+cdnStatusPath+", POST /api/advanced_managements/acct-uuid/republish" {
		t.Errorf("calls: %s", got)
	}
}
