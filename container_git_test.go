package main

import (
	"strings"
	"testing"
	"time"
)

const gitBase = containerBase + "/git"

// A token that must never show up in anything the command prints.
const fakeGitToken = "ghp_fakeTokenForTests0000000000000000"

func gitOperation(state, step string, progress int, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return `{"status":"success","operation":{"uuid":"op-1","operation_type":"container_git_deploy","status":"` + state + `","step":"` + step + `","progress":` + platformNumber(float64(progress)) + extra + `}}`
}

// quickGit makes the wait between two looks instant and counts them.
func quickGit(t *testing.T) *int {
	t.Helper()
	sleeps := 0
	previous := gitSleep
	gitSleep = func(time.Duration) { sleeps++ }
	t.Cleanup(func() { gitSleep = previous })
	return &sleeps
}

func TestGitTokenComesFromTheEnvironmentAndIsNeverPrinted(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	quickGit(t)
	t.Setenv("CDNCTL_GIT_TOKEN", fakeGitToken)
	rec.on("POST "+gitBase+"/analyze", 200, `{"status":"success","source":"github.com/acme/shop@main:docker-compose.yml","required_env":["APP_KEY","SMTP_PASSWORD"],"warnings":["Service \"db\" has no volume."],"services":["web","worker"],"unsupported":["mailhog"]}`)
	rec.on("POST "+gitBase+"/deploy", 202, `{"status":"success","operation_uuid":"op-1"}`)
	rec.then("GET "+gitBase+"/operations/latest",
		gitOperation("in_queue", "queued", 5, ""),
		gitOperation("in_progress", "build:web:building", 10, `"output":{"builds":[{"service":"web","build_id":"b-1","phase":"building"}]}`),
		gitOperation("success", "deployed", 100, `"output":{"created":2,"source":"github.com/acme/shop@main","warnings":["Service \"db\" has no volume."],"builds":[{"service":"web","build_id":"b-1","phase":"success"}],"exposed":{"web":"https://abc123.example-apps.net"},"webhook":{"url":"https://panel.example.com/webhook/container-git/dep-1","secret":"whsec-fake-0001"}}`),
	)

	stdout, stderr, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "analyze", "--account", "acct", "--repo", "https://github.com/acme/shop.git", "--ref", "main", "--compose-path", "deploy/compose.yml", "--env", "APP_KEY=k1"})
	})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	body := rec.bodyOf("POST " + gitBase + "/analyze")
	if body["git_token"] != fakeGitToken || body["repo_url"] != "https://github.com/acme/shop.git" || body["git_ref"] != "main" || body["compose_path"] != "deploy/compose.yml" || childMap(body, "provided_env")["APP_KEY"] != "k1" {
		t.Errorf("analyze body: %v", body)
	}
	for _, want := range []string{"Services   web, worker", "Skipped    mailhog", "gives them no value: APP_KEY, SMTP_PASSWORD", "--env NAME=value", `- Service "db" has no volume.`, "Nothing was deployed."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("analyze lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout+stderr, fakeGitToken) {
		t.Fatalf("analyze printed the token")
	}

	stdout, stderr, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://github.com/acme/shop.git", "--keep-connected", "--yes", "--env", "APP_KEY=k1", "--env", "SMTP_PASSWORD=p=1"})
	})
	if err != nil {
		t.Fatalf("deploy: %v\n%s", err, stderr)
	}
	body = rec.bodyOf("POST " + gitBase + "/deploy")
	env := childMap(body, "provided_env")
	if body["git_token"] != fakeGitToken || body["keep_connected"] != true || env["APP_KEY"] != "k1" || env["SMTP_PASSWORD"] != "p=1" {
		t.Errorf("deploy body: %v", body)
	}
	for _, want := range []string{
		"State      success, deployed (100%)", "Build      web: success", "Apps       2", "web: https://abc123.example-apps.net",
		"URL      https://panel.example.com/webhook/container-git/dep-1", "whsec-fake-0001", "save it now", "The deploy finished.",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("deploy lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "build:web:building (10%)") {
		t.Errorf("the steps should be shown while waiting: %q", stderr)
	}
	if strings.Contains(stdout+stderr, fakeGitToken) {
		t.Fatalf("deploy printed the token")
	}

	// --json: the answer without the webhook's secret.
	stdout, stderr, err = captureOutput(t, func() error { return run([]string{"container", "git", "status", "--account", "acct", "--json"}) })
	got := oneJSONObject(t, stdout)
	webhook := childMap(childMap(childMap(got, "operation"), "output"), "webhook")
	if err != nil || webhook["url"] == nil || strings.Contains(stdout+stderr, "whsec-fake-0001") {
		t.Errorf("status --json must not carry the webhook secret: err %v\n%s", err, stdout)
	}
}

func TestGitTokenFromStdinAndNeverAsAFlag(t *testing.T) {
	rec := newPlatformRecorder(t)
	t.Setenv("CDNCTL_GIT_TOKEN", "")
	previous := gitStdin
	t.Cleanup(func() { gitStdin = previous })

	gitStdin = strings.NewReader(fakeGitToken + "\n")
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "analyze", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--token-stdin"})
	}); err != nil {
		t.Fatalf("analyze --token-stdin: %v", err)
	}
	if body := rec.bodyOf("POST " + gitBase + "/analyze"); body["git_token"] != fakeGitToken {
		t.Errorf("the token from stdin was not sent: %v", body)
	}

	// No token anywhere: a public repository, no git_token key at all.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "analyze", "--account", "acct", "--repo", "https://example.com/acme/shop.git"})
	}); err != nil {
		t.Fatal(err)
	}
	if _, sent := rec.bodies[0]["git_token"]; sent {
		t.Errorf("no token was given, none should be sent: %v", rec.bodies[0])
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	gitStdin = strings.NewReader("")
	for _, command := range [][]string{
		{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--git-token", fakeGitToken},
		{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--token-stdin"},
		{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git"},
		{"container", "git", "deploy", "--account", "acct", "--yes"},
		{"container", "git", "deploy", "--account", "acct", "--repo", "git@example.com:acme/shop.git", "--yes"},
		{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--env", "NOVALUE"},
		{"container", "git", "rebuild", "--account", "acct"},
		{"container", "git", "staging", "--account", "acct", "--deployment", "dep-1"},
		{"container", "git", "staging", "off", "--account", "acct", "--deployment", "dep-1"},
		{"container", "git", "checks", "on", "--account", "acct", "--deployment", "dep-1", "--timeout-minutes", "300"},
		{"container", "git"},
	} {
		_, stderr, err := captureOutput(t, func() error { return run(command) })
		exit, _ := isExitError(err)
		if exit.code != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exit.code, rec.calls)
		}
		if strings.Contains(stderr+exit.message, fakeGitToken) {
			t.Errorf("%v: the refusal repeats the token", command)
		}
	}
}

func TestGitDeployFailureAndTimeout(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	sleeps := quickGit(t)
	t.Setenv("CDNCTL_GIT_TOKEN", "")
	rec.on("POST "+gitBase+"/deploy", 202, `{"status":"success","operation_uuid":"op-1"}`)
	rec.then("GET "+gitBase+"/operations/latest",
		gitOperation("in_progress", "build:web:building", 10, ""),
		gitOperation("failed", "failed", 10, `"last_error":"Build failed for service \"web\" (build b-1). Check the build log.","output":{"builds":[{"service":"web","build_id":"b-1","phase":"failed"}]}`),
	)
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes"})
	})
	exit, _ := isExitError(err)
	if exit.code != 1 || !strings.Contains(exit.message, `The deploy from git failed: Build failed for service "web"`) || !strings.Contains(stdout, "Build      web: failed") {
		t.Fatalf("failed deploy: %#v\n%s", err, stdout)
	}
	if *sleeps != 1 {
		t.Errorf("one wait between the two looks, got %d", *sleeps)
	}

	// The API refuses the deploy: exit 1, nothing to follow.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	rec.on("POST "+gitBase+"/deploy", 422, `{"status":"error","message":"This GitHub connection is not linked to your account."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--github-installation", "77"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The deploy was not started: This GitHub connection is not linked to your account." || len(rec.calls) != 1 {
		t.Errorf("refused deploy: %#v, calls %v", err, rec.calls)
	}
	if body := rec.bodies[len(rec.bodies)-1]; body["github_installation_id"] != float64(77) {
		t.Errorf("--github-installation body: %v", body)
	}

	// --no-wait: queued, no look at the operation.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	rec.on("POST "+gitBase+"/deploy", 202, `{"status":"success","operation_uuid":"op-1"}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--no-wait"})
	})
	if err != nil || len(rec.calls) != 1 || !strings.Contains(stdout, "`cdnctl container git status --wait`") {
		t.Errorf("--no-wait: %v, calls %v\n%s", err, rec.calls, stdout)
	}

	// A deploy that never ends: the clock passes the deadline, exit 1, it keeps running.
	rec.then("GET "+gitBase+"/operations/latest", gitOperation("in_progress", "build:web:building", 10, ""))
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	previousClock := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = previousClock })
	previousSleep := gitSleep
	gitSleep = func(d time.Duration) { now = now.Add(d) }
	t.Cleanup(func() { gitSleep = previousSleep })
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes", "--timeout", "20", "--interval", "10"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "has not finished after 20 seconds; it keeps running") {
		t.Errorf("timeout: %#v", err)
	}

	// Another deploy took its place.
	rec.then("GET "+gitBase+"/operations/latest", `{"status":"success","operation":{"uuid":"op-9","status":"in_progress","step":"queued","progress":5}}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "deploy", "--account", "acct", "--repo", "https://example.com/acme/shop.git", "--yes"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "Another deploy from git started") {
		t.Errorf("superseded: %#v", err)
	}
}

func TestGitStatusConnectionsAndRepositories(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	quickGit(t)

	rec.on("GET "+gitBase+"/operations/latest", 200, `{"status":"success","operation":null}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"container", "git", "status", "--account", "acct"}) })
	if err != nil || !strings.Contains(stdout, "No deploy from git in the last 30 minutes.") {
		t.Errorf("no deploy: %v\n%s", err, stdout)
	}
	stdout, _, err = captureOutput(t, func() error { return run([]string{"container", "git", "status", "--account", "acct", "--wait"}) })
	if err != nil || !strings.Contains(stdout, "No deploy from git in the last 30 minutes.") {
		t.Errorf("--wait with nothing to wait for: %v\n%s", err, stdout)
	}

	rec.on("GET "+gitBase+"/operations/latest", 200, gitOperation("failed", "failed", 40, `"last_error":"Build timed out for service \"web\" (build b-2).","commit":"4f2a9c1"`))
	stdout, _, err = captureOutput(t, func() error { return run([]string{"container", "git", "status", "--account", "acct"}) })
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "Build timed out") || !strings.Contains(stdout, "Commit     4f2a9c1") {
		t.Errorf("failed latest deploy: %#v\n%s", err, stdout)
	}

	rec.on("GET "+gitBase+"/connections", 200, `{"status":"success","configured":true,"connect_url":"https://panel.example.com/git/connect/github",
	  "connections":[{"installation_id":77,"account_login":"acme","account_type":"Organization"}],
	  "deployments":[{"uuid":"dep-1","repo_url":"https://github.com/acme/shop.git","git_ref":"main","target_environment":"preprod","last_deployed_at":"2026-12-24T16:20:00+00:00","last_commit":"4f2a9c1","git_provider":"github_app","wait_for_checks":true,"checks_state":"passed"}]}`)
	stdout, _, err = captureOutput(t, func() error { return run([]string{"container", "git", "connections", "--account", "acct"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"acme    Organization  77", "dep-1       https://github.com/acme/shop.git  main    test copy        2026-12-24 16:20  4f2a9c1  waits for checks passed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("connections lacks %q:\n%s", want, stdout)
		}
	}
	rec.on("GET "+gitBase+"/connections", 200, `{"status":"success","configured":true,"connect_url":"https://panel.example.com/git/connect/github","connections":[],"deployments":[]}`)
	stdout, _, _ = captureOutput(t, func() error { return run([]string{"container", "git", "connections", "--account", "acct"}) })
	if !strings.Contains(stdout, "No GitHub connection.") || !strings.Contains(stdout, "open https://panel.example.com/git/connect/github in a browser") {
		t.Errorf("no connection:\n%s", stdout)
	}

	rec.on("GET "+gitBase+"/repositories", 200, `{"status":"success","repositories":[{"full_name":"acme/shop","clone_url":"https://github.com/acme/shop.git","default_branch":"main","private":true,"installation_id":77}]}`)
	stdout, _, err = captureOutput(t, func() error { return run([]string{"container", "git", "repositories", "--account", "acct"}) })
	if err != nil || !strings.Contains(stdout, "acme/shop   main    private  https://github.com/acme/shop.git  77") {
		t.Errorf("repositories: %v\n%s", err, stdout)
	}
}

func TestGitRebuildStagingAndChecks(t *testing.T) {
	rec := newPlatformRecorder(t)
	asPerson(t)
	quickGit(t)
	dep := gitBase + "/deployments/dep-1"

	rec.on("POST "+dep+"/rebuild", 409, `{"status":"error","error_code":"deploy_in_flight","message":"A deploy from git is already running for this account. Rebuild once it has finished."}`)
	_, _, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "rebuild", "--account", "acct", "--deployment", "dep-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The rebuild was not started: A deploy from git is already running") {
		t.Errorf("rebuild in flight: %#v", err)
	}
	rec.on("POST "+dep+"/rebuild", 404, `{"status":"error","message":"Deployment not found."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "rebuild", "--account", "acct", "--deployment", "dep-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "`cdnctl container git connections`") {
		t.Errorf("rebuild of an unknown deployment: %#v", err)
	}
	rec.on("POST "+dep+"/rebuild", 202, `{"status":"success","operation_uuid":"op-1","commit":"4f2a9c1"}`)
	rec.then("GET "+gitBase+"/operations/latest", gitOperation("success", "deployed", 100, `"output":{"created":1}`))
	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "git", "rebuild", "--account", "acct", "--deployment", "dep-1"})
	})
	if err != nil || !strings.Contains(stdout, "The deploy finished.") {
		t.Errorf("rebuild: %v\n%s", err, stdout)
	}

	rec.on("POST "+dep+"/enable-staging", 201, `{"status":"success","message":"Staging enabled — pushes now deploy to the test copy.","created":[{"uuid":"pre-1"}],"operation_uuids":["op-2"],"missing_services":["worker"],"target_environment":"preprod"}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "staging", "on", "--account", "acct", "--deployment", "dep-1", "--state", "isolated"})
	})
	if err != nil || !strings.Contains(stdout, "Staging is on: a push now deploys to the test copy") || !strings.Contains(stdout, "no test copy: worker") {
		t.Errorf("staging on: %v\n%s", err, stdout)
	}
	if body := rec.bodyOf("POST " + dep + "/enable-staging"); body["state"] != "isolated" {
		t.Errorf("staging on body: %v", body)
	}
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "staging", "off", "--yes", "--account", "acct", "--deployment", "dep-1"})
	})
	if err != nil || !strings.Contains(stdout, "Staging is off: the test copies were removed") || !strings.Contains(rec.joined(), "POST "+dep+"/disable-staging") {
		t.Errorf("staging off: %v\n%s", err, stdout)
	}

	rec.on("PATCH "+dep, 200, `{"status":"success","permission_missing":true,"deployment":{"uuid":"dep-1","wait_for_checks":true,"checks_timeout_minutes":45}}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "checks", "on", "--account", "acct", "--deployment", "dep-1", "--timeout-minutes", "45"})
	})
	if err != nil || !strings.Contains(stdout, "only after its GitHub checks pass (waits up to 45 minutes)") || !strings.Contains(stdout, "no permission to read checks yet") {
		t.Errorf("checks on: %v\n%s", err, stdout)
	}
	if body := rec.bodyOf("PATCH " + dep); body["wait_for_checks"] != true || body["checks_timeout_minutes"] != float64(45) {
		t.Errorf("checks on body: %v", body)
	}
	rec.on("PATCH "+dep, 422, `{"status":"error","error_code":"checks_need_github_app","message":"Waiting for GitHub checks is available only for repositories connected with the GitHub App."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "checks", "on", "--account", "acct", "--deployment", "dep-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The setting was not changed: Waiting for GitHub checks is available only") {
		t.Errorf("checks on a token connection: %#v", err)
	}
	rec.on("PATCH "+dep, 409, `{"status":"error","error_code":"not_available_yet","message":"This setting is not available yet."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "git", "checks", "off", "--account", "acct", "--deployment", "dep-1"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "This feature is not available on this installation." {
		t.Errorf("checks where the setting does not exist: %#v", err)
	}
}

func TestGitMcpTools(t *testing.T) {
	rec := newPlatformRecorder(t)
	t.Setenv("CDNCTL_GIT_TOKEN", fakeGitToken)
	rec.on("POST "+gitBase+"/analyze", 200, `{"status":"success","services":["web"],"required_env":[]}`)
	rec.on("POST "+gitBase+"/deploy", 202, `{"status":"success","operation_uuid":"op-1"}`)
	rec.on("GET "+gitBase+"/operations/latest", 200, gitOperation("success", "deployed", 100, `"output":{"created":1,"webhook":{"url":"https://panel.example.com/webhook/container-git/dep-1","secret":"whsec-fake-0001"}}`))

	answers := mcpSession(t,
		mcpCallLine(1, "git_analyze", `{"account":"acct","repo":"https://example.com/acme/shop.git","env":["APP_KEY=k1"]}`),
		mcpCallLine(2, "git_deploy", `{"account":"acct","repo":"https://example.com/acme/shop.git"}`),
		mcpCallLine(3, "git_deploy", `{"account":"acct","repo":"https://example.com/acme/shop.git","keep_connected":true,"confirm":true}`),
		mcpCallLine(4, "git_status", `{"account":"acct"}`),
		mcpCallLine(5, "git_deploy", `{"account":"acct","confirm":true}`),
	)
	if result, isError := mcpResult(t, answers[0]); isError || result["succeeded"] != true {
		t.Errorf("git_analyze: %v %v", isError, result)
	}
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "confirm") || strings.Count(rec.joined(), "/deploy") != 1 {
		t.Errorf("git_deploy without confirm must send nothing: %v %q; calls %s", isError, text, rec.joined())
	}
	if result, isError := mcpResult(t, answers[2]); isError || result["succeeded"] != true {
		t.Errorf("git_deploy: %v %v", isError, result)
	}
	if body := rec.bodyOf("POST " + gitBase + "/deploy"); body["keep_connected"] != true || body["git_token"] != fakeGitToken {
		t.Errorf("git_deploy body: %v", body)
	}
	// The deploy tool does not hold the call open for the build.
	if strings.Count(rec.joined(), "operations/latest") != 1 {
		t.Errorf("git_deploy should not wait: %s", rec.joined())
	}
	for i, answer := range answers {
		text, _ := mcpText(t, answer)
		if strings.Contains(text, fakeGitToken) || strings.Contains(text, "whsec-fake-0001") {
			t.Errorf("answer %d carries a secret: %s", i+1, text)
		}
	}
	if text, isError := mcpText(t, answers[4]); !isError || !strings.Contains(text, "repo is required") {
		t.Errorf("git_deploy without repo: %v %q", isError, text)
	}
}
