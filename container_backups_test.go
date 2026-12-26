package main

import (
	"strings"
	"testing"
)

const containerBase = "accounts/acct/platform/container"

const backupsAnswer = `{"status":true,"encrypted_backups":true,"backups":[
  {"taken_at":"2026-12-25T02:00:11+00:00","bytes":5242880,"addon":"shop-pg","kind":"postgres","file":"shop-pg-20261225.sql.gz.enc","legacy":false,"encrypted":true,"app_uuid":"app-1","addon_exists":true},
  {"taken_at":"2026-12-24T02:00:09+00:00","bytes":1048576,"addon":"shop-pg","kind":"postgres","file":"shop-pg-20261224.sql.gz","legacy":true,"encrypted":false,"app_uuid":"app-1","addon_exists":true},
  {"taken_at":"2026-11-23T02:00:09+00:00","bytes":1048576,"addon":null,"kind":"postgres","file":"20261123T020009Z.dump.gz","legacy":true,"encrypted":false,"app_uuid":null,"addon_exists":false},
  {"taken_at":"2026-12-20T02:00:00+00:00","bytes":2097152,"addon":"old-db","kind":"mysql","file":"old-db-20261220.sql.gz","legacy":false,"encrypted":false,"app_uuid":null,"addon_exists":false}]}`

func backupsFake(t *testing.T) *platformRecorder {
	t.Helper()
	rec := newPlatformRecorder(t)
	rec.on("GET "+containerBase+"/db-backups", 200, backupsAnswer)
	rec.on("GET "+containerBase+"/apps", 200, `{"status":"success","fast":true,"apps":[{"uuid":"app-1","name":"shop"},{"uuid":"app-2","name":"blog"}]}`)
	rec.on("POST "+containerBase+"/db-restore", 200, `{"status":true,"message":"Restore finished."}`)
	return rec
}

func TestBackupsList(t *testing.T) {
	rec := backupsFake(t)

	stdout, stderr, err := captureOutput(t, func() error {
		return run([]string{"container", "backups", "list", "--account", "acct", "--format", "table"})
	})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, want := range []string{
		"TAKEN             ADDON    APP   KIND      SIZE    FILE                         NOTES",
		"2026-12-25 02:00  shop-pg  shop  postgres  5.0 MB  shop-pg-20261225.sql.gz.enc  encrypted",
		"2026-12-24 02:00  shop-pg  shop  postgres  1.0 MB  shop-pg-20261224.sql.gz\n",
		"2026-11-23 02:00  -        -     postgres  1.0 MB  20261123T020009Z.dump.gz     cannot be matched to one add-on: ask support to restore it\n",
		"2026-12-20 02:00  old-db   -     mysql     2.0 MB  old-db-20261220.sql.gz       the add-on no longer exists",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "`cdnctl container backups restore") {
		t.Errorf("the list should say how to restore: %q", stderr)
	}
	if rec.queries[1] != "fast=1" {
		t.Errorf("the app names should come from the quick list, got query %q", rec.queries[1])
	}

	// A pipe gets the API's answer, filtered by --addon.
	stdout, _, err = captureOutput(t, func() error {
		return run([]string{"container", "backups", "list", "--account", "acct", "--addon", "old-db"})
	})
	got := oneJSONObject(t, stdout)
	if rows, _ := got["backups"].([]any); err != nil || len(rows) != 1 || got["encrypted_backups"] != true {
		t.Errorf("list --addon as JSON: err %v, %v", err, got)
	}

	// The provisioner could not answer: status false is a refusal.
	rec.on("GET "+containerBase+"/db-backups", 200, `{"status":false,"message":"Provisioner returned an invalid response."}`)
	_, _, err = captureOutput(t, func() error { return run([]string{"container", "backups", "list", "--account", "acct"}) })
	if exit, _ := isExitError(err); exit.code != 1 || exit.message != "The backups could not be read: Provisioner returned an invalid response." {
		t.Errorf("unreadable backups: %#v", err)
	}
}

func TestBackupsRestoreNeedsTheTypedAppName(t *testing.T) {
	rec := backupsFake(t)

	// Without --confirmation: exit 2 and not a single request.
	_, _, err := captureOutput(t, func() error {
		return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--kind", "postgres", "--file", "shop-pg-20261225.sql.gz.enc"})
	})
	exit, _ := isExitError(err)
	if exit.code != 2 || len(rec.calls) != 0 || !strings.Contains(exit.message, "--confirmation <app_name>") {
		t.Fatalf("restore without --confirmation: %#v, calls %v", err, rec.calls)
	}

	// The wrong name: the reads happen, the restore does not.
	for _, typed := range []string{"shop-pg", "Shop", "blog"} {
		rec.calls, rec.bodies, rec.queries = nil, nil, nil
		_, _, err = captureOutput(t, func() error {
			return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "shop-pg-20261225.sql.gz.enc", "--confirmation", typed})
		})
		if exitCodeOf(err) != 2 || strings.Contains(rec.joined(), "db-restore") {
			t.Errorf("--confirmation %s: exit %d, calls %s; want 2 and no restore", typed, exitCodeOf(err), rec.joined())
		}
	}

	// Usage errors send nothing either.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	for _, command := range [][]string{
		{"container", "backups", "restore", "--account", "acct", "--file", "x", "--confirmation", "shop"},
		{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--confirmation", "shop"},
		{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "x", "--kind", "oracle", "--confirmation", "shop"},
		{"container", "backups"},
	} {
		_, _, err := captureOutput(t, func() error { return run(command) })
		if exitCodeOf(err) != 2 || len(rec.calls) != 0 {
			t.Errorf("%v: exit %d, calls %v", command, exitCodeOf(err), rec.calls)
		}
	}
}

func TestBackupsRestoreSendsTheBackupItFound(t *testing.T) {
	rec := backupsFake(t)
	asPerson(t)

	stdout, _, err := captureOutput(t, func() error {
		return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "shop-pg-20261224.sql.gz", "--confirmation", "shop"})
	})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	body := rec.bodyOf("POST " + containerBase + "/db-restore")
	// kind and legacy come from the backup's own row when the command does not say.
	if body["addon"] != "shop-pg" || body["kind"] != "postgres" || body["file"] != "shop-pg-20261224.sql.gz" || body["legacy"] != true {
		t.Errorf("restore body: %v", body)
	}
	if !strings.Contains(stdout, "Backup shop-pg-20261224.sql.gz is restored into add-on shop-pg") || !strings.Contains(stdout, "Restore finished.") {
		t.Errorf("restore outcome:\n%s", stdout)
	}

	// An add-on whose app is gone is confirmed with its own name.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	if _, _, err = captureOutput(t, func() error {
		return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "old-db", "--kind", "mysql", "--file", "old-db-20261220.sql.gz", "--confirmation", "old-db"})
	}); err != nil {
		t.Fatalf("restore of an orphan add-on: %v", err)
	}
	if body := rec.bodyOf("POST " + containerBase + "/db-restore"); body["kind"] != "mysql" || body["legacy"] != false {
		t.Errorf("orphan restore body: %v", body)
	}

	// A backup that is not the account's is never sent.
	rec.calls, rec.bodies, rec.queries = nil, nil, nil
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "someone-else.sql.gz", "--confirmation", "shop"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "No backup someone-else.sql.gz of add-on shop-pg") || strings.Contains(rec.joined(), "db-restore") {
		t.Errorf("unknown backup: %#v, calls %s", err, rec.joined())
	}

	// The restore itself failed: exit 1 with the reason.
	rec.on("POST "+containerBase+"/db-restore", 200, `{"status":false,"message":"This backup was taken from PostgreSQL 17 and cannot be loaded into PostgreSQL 16."}`)
	_, _, err = captureOutput(t, func() error {
		return run([]string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "shop-pg-20261225.sql.gz.enc", "--confirmation", "shop"})
	})
	if exit, _ := isExitError(err); exit.code != 1 || !strings.Contains(exit.message, "The backup was not restored: This backup was taken from PostgreSQL 17") {
		t.Errorf("failed restore: %#v", err)
	}
}

func TestBackupsMcpListsAndNeverRestores(t *testing.T) {
	rec := backupsFake(t)
	answers := mcpSession(t,
		mcpCallLine(1, "backups_list", `{"account":"acct","addon":"shop-pg"}`),
		mcpCallLine(2, "backups_restore", `{"account":"acct","addon":"shop-pg","file":"x","confirm":true}`),
	)
	result, isError := mcpResult(t, answers[0])
	output, _ := result["output"].(map[string]any)
	if rows, _ := output["backups"].([]any); isError || len(rows) != 2 {
		t.Errorf("backups_list: %v %v", isError, result)
	}
	if text, isError := mcpText(t, answers[1]); !isError || !strings.Contains(text, "unknown tool") {
		t.Errorf("restore must not be a tool: %v %q", isError, text)
	}
	if strings.Contains(rec.joined(), "db-restore") {
		t.Errorf("a restore was sent: %s", rec.joined())
	}
}
