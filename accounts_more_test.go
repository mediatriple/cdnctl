package main

import (
	"strings"
	"testing"
)

const accountShowAnswer = `{"status":"success","account":{"id":41,"uuid":"acct","domain":"shop.example.com","alias":null,"status":1,"cdn_method_type":"pull-cdn","server_name":"acct.cdn.example.net","created_at":"2026-11-02T09:15:00.000000Z","package":[{"id":7,"package_name":"Standard 200 GB"}]}}`

func TestAccountsShow(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/show/acct", 200, accountShowAnswer)

	stdout, _, err := captureOutput(t, func() error { return run([]string{"accounts", "show", "acct"}) })
	if err != nil {
		t.Fatalf("show: %v", err)
	}
	for _, want := range []string{"Account    acct", "Name       shop.example.com", "Type       pull-cdn", "State      active", "Package    Standard 200 GB", "CNAME      acct.cdn.example.net", "Created    2026-11-02 09:15"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, err = captureOutput(t, func() error { return run([]string{"accounts", "show", "--account", "acct", "--format", "json"}) })
	if got := oneJSONObject(t, stdout); err != nil || childMap(got, "account")["uuid"] != "acct" {
		t.Errorf("show as JSON: %v %v", err, got)
	}

	// The API answers 200 with status error for an account that is not the user's.
	rec.on("GET accounts/show/other", 200, `{"status":"error","message":"Account not found."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"accounts", "show", "other"}) })
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The account could not be read: Account not found." {
		t.Errorf("unknown account: %#v", err)
	}
}

func TestAccountsDeleteNeedsTheAccountItsNameAndYes(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/show/acct", 200, accountShowAnswer)
	rec.on("GET accounts/acct/destroy", 200, `{"status":"info","message":"Account deletion request queued.","pending_deletion":{"scheduled_for":"2027-01-08 10:00:00","user_cancel_allowed":true}}`)
	// A saved default account must not be what gets deleted.
	t.Setenv("CDN_ACCOUNT", "acct")

	for _, command := range [][]string{
		{"accounts", "delete", "--confirmation", "shop.example.com", "--yes"},
		{"accounts", "delete", "--account", "acct", "--yes"},
		{"accounts", "delete", "--account", "acct", "--confirmation", "shop.example.com"},
	} {
		rec.calls, rec.bodies, rec.queries = nil, nil, nil
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exitCodeOf(err), rec.calls)
		}
	}

	// The wrong name: the account is read, the deletion is not asked for.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	_, _, err := captureOutput(t, func() error {
		return run([]string{"accounts", "delete", "--account", "acct", "--confirmation", "acct", "--yes"})
	})
	if exitCodeOf(err) != 2 || strings.Contains(rec.joined(), "destroy") {
		t.Fatalf("wrong name: exit %d, calls %s", exitCodeOf(err), rec.joined())
	}

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"accounts", "delete", "--account", "acct", "--confirmation", "shop.example.com", "--yes"})
	})
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if !strings.Contains(stdout, "The deletion of shop.example.com is requested.") || !strings.Contains(stdout, "will be deleted on 2027-01-08 10:00:00") || !strings.Contains(stdout, "`cdnctl accounts cancel-deletion`") {
		t.Errorf("delete outcome:\n%s", stdout)
	}

	rec.on("GET accounts/acct/cancel_deletion", 200, `{"status":"warning","message":"No pending deletion request was found for this account."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"accounts", "cancel-deletion", "--account", "acct"}) })
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The deletion request was not cancelled: No pending deletion request was found for this account." {
		t.Errorf("cancel with nothing pending: %#v", err)
	}
	rec.on("GET accounts/acct/cancel_deletion", 200, `{"status":"success","message":"Account deletion request cancelled."}`)
	stdout, _, err = captureOutput(t, func() error { return run([]string{"accounts", "cancel-deletion", "--account", "acct"}) })
	if err != nil || !strings.Contains(stdout, "The deletion request is cancelled.") {
		t.Errorf("cancel: %v\n%s", err, stdout)
	}
}

func TestAccountsPauseResume(t *testing.T) {
	rec := newPlatformRecorder(t)

	_, _, err := captureOutput(t, func() error { return run([]string{"accounts", "pause", "--account", "acct"}) })
	if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
		t.Fatalf("pause without --yes: exit %d, calls %v", exitCodeOf(err), rec.calls)
	}
	rec.on("GET accounts/acct/status/false", 200, `{"status":"success","message":"Status updated as inactive."}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"accounts", "pause", "--account", "acct", "--yes"}) })
	if err != nil || !strings.Contains(stdout, "The account is paused") || !strings.Contains(stdout, "`cdnctl accounts resume`") {
		t.Errorf("pause: %v\n%s", err, stdout)
	}

	// The API says no with HTTP 200 and status warning: that is exit 1.
	rec.on("GET accounts/acct/status/true", 200, `{"status":"warning","message":"The plan on this account is not paid for or has ended."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"accounts", "resume", "--account", "acct"}) })
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The account was not resumed: The plan on this account is not paid for or has ended." {
		t.Errorf("resume refused: %#v", err)
	}
	rec.on("GET accounts/acct/status/true", 200, `{"status":"success","message":"Status updated as active.","already_active":true}`)
	stdout, _, _ = captureOutput(t, func() error { return run([]string{"accounts", "resume", "--account", "acct"}) })
	if !strings.Contains(stdout, "already active") {
		t.Errorf("resume of an active account:\n%s", stdout)
	}
	rec.on("GET accounts/acct/status/true", 200, `{"status":"success","message":"Status updated as active."}`)
	stdout, _, err = captureOutput(t, func() error { return run([]string{"accounts", "resume", "--account", "acct"}) })
	if err != nil || !strings.Contains(stdout, "The account is active again.") {
		t.Errorf("resume: %v\n%s", err, stdout)
	}
}

func TestAccountsRenameKeepsWhatIsNotNamed(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/show/acct", 200, `{"status":"success","account":{"id":41,"uuid":"acct","domain":"shop.example.com","alias":"Old name","status":1}}`)

	if _, _, err := captureOutput(t, func() error { return run([]string{"accounts", "rename", "--account", "acct", "--name", "Shop EU"}) }); err != nil {
		t.Fatalf("rename: %v", err)
	}
	// The numeric id comes from the account; the domain is sent back unchanged.
	if body := rec.bodyOf("POST accounts/edit_account/41"); body["alias_name"] != "Shop EU" || body["domain_name"] != "shop.example.com" {
		t.Errorf("rename body: %v", body)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	_, _, err := captureOutput(t, func() error {
		return run([]string{"accounts", "rename", "--account", "acct", "--domain", "new.example.com"})
	})
	if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
		t.Errorf("a domain change without --yes: exit %d, calls %v", exitCodeOf(err), rec.calls)
	}
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"accounts", "rename", "--account", "acct", "--domain", "new.example.com", "--yes"})
	}); err != nil {
		t.Fatal(err)
	}
	if body := rec.bodyOf("POST accounts/edit_account/41"); body["alias_name"] != "Old name" || body["domain_name"] != "new.example.com" {
		t.Errorf("domain change body: %v", body)
	}

	rec.on("POST accounts/edit_account/41", 200, `{"status":"error","message":"Domain name already exists."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"accounts", "rename", "--account", "acct", "--domain", "taken.example.com", "--yes"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The account was not changed: Domain name already exists." {
		t.Errorf("rename refused: %#v", err)
	}
	for _, command := range [][]string{
		{"accounts", "rename", "--account", "acct"},
		{"accounts", "rename", "--account", "acct", "--domain", "https://x.example.com/", "--yes"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 {
			t.Errorf("%v: exit %d, want 2", command, exitCodeOf(err))
		}
	}
}

func TestAccountsCreate(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("POST accounts/store", 200, `{"status":"success","message":"Your account has been created","account":{"id":50,"uuid":"new-acct","domain":"shop.example.com","status":1},"cname_target":"new-acct.cdn.example.net","txt_verification":"cdn-site-verification=new-acct"}`)

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"accounts", "create", "--package", "912", "--type", "pull", "--domain", "www.Shop.example.com", "--origin", "origin.example.com", "--lets-encrypt"})
	})
	if err != nil {
		t.Fatalf("create pull: %v", err)
	}
	body := rec.bodyOf("POST accounts/store")
	if body["package"] != float64(912) || body["content_source"] != "pull" || body["domain"] != "shop.example.com" || body["origin_domain_or_ip"] != "origin.example.com" || body["automatic_lets_encrypt_for_domain"] != true {
		t.Errorf("create pull body: %v", body)
	}
	for _, want := range []string{"Account created: new-acct", "point shop.example.com to new-acct.cdn.example.net with a CNAME record", "cdn-site-verification=new-acct", "The account is active.", "`cdnctl accounts use <uuid>`"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("create lacks %q:\n%s", want, stdout)
		}
	}
	if rec.joined() != "POST accounts/store" {
		t.Errorf("an account the API already activated needs no second call: %s", rec.joined())
	}

	// A container account: app routes on, then active, as the panel's wizard does.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	rec.on("POST accounts/store", 200, `{"status":"success","account":{"id":51,"uuid":"c-acct","domain":"c-acct","status":0}}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"accounts", "create", "--package", "913", "--type", "container", "--name", "Shop", "--format", "json"})
	})
	if err != nil {
		t.Fatalf("create container: %v", err)
	}
	body = rec.bodyOf("POST accounts/store")
	if body["content_source"] != "hosting" || body["platform_type"] != "managed-container" || body["withoutDomain"] != float64(1) || body["alias"] != "Shop" {
		t.Errorf("create container body: %v", body)
	}
	if got := rec.joined(); got != "POST accounts/store, POST accounts/c-acct/platform/enable-apps, GET accounts/c-acct/status/true" {
		t.Errorf("create container calls: %s", got)
	}
	if got := oneJSONObject(t, stdout); got["active"] != true {
		t.Errorf("create container JSON: %v", got)
	}

	// Created but the activation is refused: the account exists, exit 1 says why.
	rec.on("GET accounts/c-acct/status/true", 200, `{"status":"warning","message":"The plan on this account is not paid for or has ended."}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"accounts", "create", "--package", "913", "--type", "push"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "created but not active yet: The plan on this account is not paid") || !strings.Contains(stdout, "Account created: c-acct") {
		t.Errorf("created, not activated: %#v\n%s", err, stdout)
	}

	rec.on("POST accounts/store", 200, `{"status":"warning","message":"You have made an incorrect record entry, please check."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"accounts", "create", "--package", "1", "--type", "push"}) })
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The account was not created:") || !strings.Contains(exit.message, "`cdnctl packages list --owned`") {
		t.Errorf("create refused: %#v", err)
	}

	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	for _, command := range [][]string{
		{"accounts", "create", "--type", "push"},
		{"accounts", "create", "--package", "912"},
		{"accounts", "create", "--package", "912", "--type", "pull", "--domain", "shop.example.com"},
		{"accounts", "create", "--package", "912", "--type", "pull", "--domain", "https://shop.example.com/x", "--origin", "o.example.com"},
		{"accounts", "create", "--package", "912", "--type", "push", "--domain", "shop.example.com"},
		{"accounts", "create", "--package", "abc", "--type", "push"},
		{"accounts", "attach-package", "--account", "acct", "--package", "912"},
		{"accounts", "attach-package", "--account", "acct", "--yes"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v; want 2 and no request", command, exitCodeOf(err), rec.calls)
		}
	}

	rec.on("POST accounts/account_package_change", 200, `{"status":"success","message":"Package definition saved."}`)
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"accounts", "attach-package", "--account", "acct", "--package", "912", "--yes"})
	})
	if body := rec.bodyOf("POST accounts/account_package_change"); err != nil || body["account_uuid"] != "acct" || body["package"] != float64(912) || !strings.Contains(stdout, "now runs on package 912") {
		t.Errorf("attach-package: %v, %v\n%s", err, body, stdout)
	}
}

func TestAccountsMcpShowsAndNeverDeletesOrPauses(t *testing.T) {
	rec := newPlatformRecorder(t)
	rec.on("GET accounts/show/acct", 200, accountShowAnswer)
	answers := mcpSession(t,
		mcpCallLine(1, "account_show", `{"account":"acct"}`),
		mcpCallLine(2, "account_delete", `{"account":"acct","confirm":true}`),
		mcpCallLine(3, "account_pause", `{"account":"acct","confirm":true}`),
	)
	result, isError := mcpResult(t, answers[0])
	output, _ := result["output"].(map[string]any)
	if isError || childMap(output, "account")["uuid"] != "acct" {
		t.Errorf("account_show: %v %v", isError, result)
	}
	for _, answer := range answers[1:] {
		if text, isError := mcpText(t, answer); !isError || !strings.Contains(text, "unknown tool") {
			t.Errorf("must not be a tool: %v %q", isError, text)
		}
	}
	if rec.joined() != "GET accounts/show/acct" {
		t.Errorf("calls: %s", rec.joined())
	}
}
