package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Backups of the managed databases of an account: the list, and loading one
// back. A restore replaces the add-on's data, so the panel makes the customer
// type the app's name first; the API itself does not check that, which makes
// the check this file's job.

func init() {
	addFlags("container", "addon", "kind")
	addSwitches("container", "legacy")
}

const (
	usageBackupsList    = "cdnctl container backups list [--account <uuid>] [--addon <name>] [--format table|json]"
	usageBackupsRestore = "cdnctl container backups restore --addon <name> --file <backup> --confirmation <app_name> [--kind postgres|mysql|mariadb] [--legacy] [--account <uuid>] [--json]"
)

// cmdContainerBackups is `cdnctl container backups list|restore`.
func cmdContainerBackups(args parsedArgs) error {
	verb := ""
	if len(args.Positionals) > 1 {
		verb = args.Positionals[1]
	}
	switch verb {
	case "list":
		return containerBackupsList(args)
	case "restore":
		return containerBackupsRestore(args)
	}
	return platformUsage(usageBackupsList, usageBackupsRestore)
}

// containerAppNames maps app UUID to app name, from the quick app list.
func containerAppNames(account string) (map[string]string, error) {
	resp, err := platformGet(platformContainerBase(account)+"/apps?fast=1", T("The apps could not be read: %s"))
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, app := range arrayMap(resp["apps"]) {
		names[strval(app["uuid"])] = strval(app["name"])
	}
	return names, nil
}

// containerBackupRows reads the account's backups, newest first as the API sends them.
func containerBackupRows(account string) (map[string]any, []map[string]any, error) {
	resp, err := platformGet(platformContainerBase(account)+"/db-backups", T("The backups could not be read: %s"))
	if err != nil {
		return nil, nil, err
	}
	return resp, arrayMap(resp["backups"]), nil
}

func containerBackupsList(args parsedArgs) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, rows, err := containerBackupRows(account)
	if err != nil {
		return err
	}
	if addon := platformFlag(args, "addon"); addon != "" {
		kept := []map[string]any{}
		for _, row := range rows {
			if strval(row["addon"]) == addon {
				kept = append(kept, row)
			}
		}
		rows = kept
		list := make([]any, 0, len(kept))
		for _, row := range kept {
			list = append(list, row)
		}
		resp["backups"] = list
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	if len(rows) == 0 {
		fmt.Println(T("No database backup yet. A backup of every managed database is taken once a day."))
		return nil
	}
	// The app's name is what restore asks for; the backup carries its UUID only.
	names, err := containerAppNames(account)
	if err != nil {
		names = map[string]string{}
	}
	table := [][]string{}
	for _, row := range rows {
		notes := []string{}
		if row["encrypted"] == true {
			notes = append(notes, T("encrypted"))
		}
		if strval(row["addon"]) == "" {
			// From before backups were kept per add-on: nothing says which
			// database it is from, and a restore has to name one.
			notes = append(notes, T("cannot be matched to one add-on: ask support to restore it"))
		} else if row["addon_exists"] == false {
			notes = append(notes, T("the add-on no longer exists"))
		}
		size := "-"
		if bytes, ok := row["bytes"].(float64); ok {
			size = fmt.Sprintf("%.1f MB", bytes/1048576)
		}
		table = append(table, []string{
			platformDay(row["taken_at"]), platformCell(row["addon"]), platformCell(names[strval(row["app_uuid"])]),
			platformCell(row["kind"]), size, platformCell(row["file"]), strings.Join(notes, "; "),
		})
	}
	platformTable([]string{"TAKEN", "ADDON", "APP", "KIND", "SIZE", "FILE", "NOTES"}, table)
	fmt.Fprintln(os.Stderr, T("To load one back: `cdnctl container backups restore --addon <name> --file <backup> --confirmation <app_name>`. It replaces the add-on's current data."))
	return nil
}

func containerBackupsRestore(args parsedArgs) error {
	addon, err := platformNeed(args, "addon", usageBackupsRestore)
	if err != nil {
		return err
	}
	file, err := platformNeed(args, "file", usageBackupsRestore)
	if err != nil {
		return err
	}
	kind := strings.ToLower(platformFlag(args, "kind"))
	if _, given := args.Options["kind"]; given && !containsString([]string{"postgres", "mysql", "mariadb"}, kind) {
		return errExitMessage(2, T("--kind must be postgres, mysql or mariadb."))
	}
	typed := platformFlag(args, "confirmation")
	if typed == "" {
		return errExitMessage(2, T("A restore replaces the add-on's current data with the backup's. To confirm, add --confirmation <app_name>: the name of the app the add-on belongs to (the APP column of `cdnctl container backups list`). Nothing was sent."))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}

	// The backup must be one of the account's, and it says which app it belongs to.
	_, rows, err := containerBackupRows(account)
	if err != nil {
		return err
	}
	var backup map[string]any
	for _, row := range rows {
		if strval(row["addon"]) == addon && strval(row["file"]) == file && (kind == "" || strval(row["kind"]) == kind) {
			backup = row
			break
		}
	}
	if backup == nil {
		return errExitMessage(1, fmt.Sprintf(T("No backup %s of add-on %s on this account. `cdnctl container backups list` shows the backups. Nothing was restored."), file, addon))
	}
	if kind == "" {
		kind = strval(backup["kind"])
	}

	expected := addon // an add-on whose app is gone: its own name is typed
	if appUUID := strval(backup["app_uuid"]); appUUID != "" {
		names, err := containerAppNames(account)
		if err != nil {
			return err
		}
		if name := names[appUUID]; name != "" {
			expected = name
		}
	}
	if typed != expected {
		return errExitMessage(2, fmt.Sprintf(T("--confirmation %s does not match. Type the name of the app this add-on belongs to, exactly as `cdnctl container backups list` shows it in the APP column (the add-on's own name when the app is gone). Nothing was restored."), typed))
	}

	payload := map[string]any{
		"addon":  addon,
		"kind":   kind,
		"file":   file,
		"legacy": args.Bools["legacy"] || backup["legacy"] == true,
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/db-restore", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		answer, unknown := containerRestoreAnswer(resp)
		if unknown {
			return platformFail(args, answer, fmt.Sprintf(T("No result came back for the restore of %s into %s: it may still be running, and it may still succeed. Do not start another one. Give it a few minutes, then look at the data in the database."), terminalSafe(file), terminalSafe(addon)))
		}
		if said := firstString(answer, "message", ""); said != "" {
			reason = terminalText(said, "")
		}
		if output := terminalText(strval(answer["output"]), ""); output != "" {
			reason += "\n" + output
		}
		return platformFail(args, answer, fmt.Sprintf(T("The backup was not restored: %s"), reason))
	}
	return platformDone(args, resp,
		fmt.Sprintf(T("Backup %s is restored into add-on %s: the add-on now holds the backup's data."), terminalSafe(file), terminalSafe(addon)),
		terminalSafe(strval(resp["message"])))
}

// containerRestoreAnswer is what a refused restore says about itself. The API
// passes on the answer of the service that runs the restore: its words are the
// reason, sometimes one level down (response_body), next to the address and the
// error of that call, which are not printed. unknown is true when no answer
// came at all, or only a gateway's: the restore runs on without us then.
func containerRestoreAnswer(resp map[string]any) (answer map[string]any, unknown bool) {
	answer = map[string]any{"status": false}
	keep := func(from map[string]any) {
		for _, key := range []string{"message", "output", "error_code", "errors", "exit_code"} {
			if value := from[key]; value != nil && value != "" {
				answer[key] = value
			}
		}
	}
	switch status := httpStatusOf(resp); {
	case status == 0, status == http.StatusBadGateway, status == http.StatusServiceUnavailable, status == http.StatusGatewayTimeout,
		strval(resp["error_code"]) == "restore_result_unknown":
		unknown = true
	case resp["exception_class"] != nil || resp["request_url"] != nil:
		inner := map[string]any{}
		if json.Unmarshal([]byte(strval(resp["response_body"])), &inner) == nil && strval(inner["message"]) != "" {
			keep(inner)
		} else if code, ok := intFrom(resp["http_status"]); !ok || code >= 500 {
			unknown = true
		} else {
			answer["message"] = fmt.Sprintf("HTTP %d", code)
		}
	default:
		keep(resp)
	}
	if unknown {
		answer["error_code"] = "restore_result_unknown"
		answer["message"] = "No result came back for the restore. It may still be running; do not start another one."
	}
	return answer, unknown
}
