package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// cdnctl operations: the long-running jobs of the caller's accounts (the
// panel's Operations page): setting an account up, deploying an app, moving
// DNS. list shows them, show prints one, wait stays until one ends.
//
// The API answers these routes with "success": true and the operation under
// "data"; the operation's own "status" (pending, in_progress, in_queue,
// success, failed, cancelled) is what happened to it, never a refusal.
func init() {
	registerCommand("operations", cmdOperations)
	addFlags("operations", "account", "format", "status", "limit", "timeout")
}

var operationsUsageLines = []string{
	"cdnctl operations list [--account <uuid>] [--status running|failed|done] [--limit 25] [--format table|json]",
	"cdnctl operations show <id> [--format table|json]",
	"cdnctl operations wait <id> [--timeout 300] [--format table|json]",
}

var operationIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// operationStatusGroups is what --status takes, and the API's values behind it.
var operationStatusGroups = map[string][]string{
	"running": {"pending", "in_progress", "in_queue"},
	"failed":  {"failed", "cancelled"},
	"done":    {"success"},
}

func cmdOperations(args parsedArgs) error {
	if len(args.Positionals) == 0 {
		return protectUsage(operationsUsageLines...)
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	switch args.Positionals[0] {
	case "list":
		if len(args.Positionals) != 1 {
			return protectUsage(operationsUsageLines...)
		}
		return operationsList(args, format)
	case "show", "wait":
		if len(args.Positionals) != 2 || !operationIDPattern.MatchString(args.Positionals[1]) {
			return errExitMessage(2, T("Name the operation: its id, as `cdnctl operations list` shows it."))
		}
		if args.Positionals[0] == "wait" {
			return operationsWait(args, format, args.Positionals[1])
		}
		operation, resp, err := operationRead(args.Positionals[1])
		if err != nil {
			return operationsEnd(resp, err, format)
		}
		if format == "json" {
			return printJSON(resp)
		}
		operationPrint(operation)
		return nil
	}
	return protectUsage(operationsUsageLines...)
}

// operationsEnd prints the API's answer for --format json and keeps the exit code.
func operationsEnd(resp map[string]any, err error, format string) error {
	if format != "json" || resp == nil {
		return err
	}
	_ = printJSON(resp)
	if exit, ok := isExitError(err); ok {
		return errExit(exit.code)
	}
	return err
}

// operationsRefused reads a refusal of these routes: anything but "success":
// true. A request that never arrived is one too: it has no operations in it,
// which is not the same as an account without any.
func operationsRefused(resp map[string]any) (bool, string) {
	if resp["success"] == true && httpStatusOf(resp) < 400 {
		return false, ""
	}
	if _, reason := apiRefused(resp); reason != "" {
		return true, reason
	}
	if message := terminalText(strval(resp["message"]), ""); message != "" {
		return true, message
	}
	return true, T("unexpected response from the API")
}

func operationRead(id string) (map[string]any, map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "operations/"+url.PathEscape(id), nil, protectHeaders())
	if err != nil {
		return nil, nil, err
	}
	if httpStatusOf(resp) == http.StatusNotFound {
		return nil, resp, errExitMessage(1, fmt.Sprintf(T("No operation with the id %s. `cdnctl operations list` shows the operations of your accounts."), terminalSafe(id)))
	}
	if refused, reason := operationsRefused(resp); refused {
		return nil, resp, errExitMessage(1, fmt.Sprintf(T("The operation could not be read: %s"), reason))
	}
	return childMap(resp, "data"), resp, nil
}

func operationProgress(operation map[string]any) string {
	if value, ok := wafInt(operation["progress"]); ok {
		return strconv.FormatInt(value, 10) + "%"
	}
	return "-"
}

func operationAccount(operation map[string]any) string {
	account := childMap(operation, "account")
	return terminalSafe(firstString(account, "domain", "alias", "-"))
}

func operationPrint(operation map[string]any) {
	pairs := [][2]string{
		{"ID", terminalSafe(strval(operation["uuid"]))},
		{T("Operation"), terminalSafe(strval(operation["operation_type"]))},
		{T("Account"), operationAccount(operation)},
		{T("Status"), terminalSafe(strval(operation["status"]))},
		{T("Step"), terminalSafe(firstString(operation, "step", "", "-"))},
		{T("Progress"), operationProgress(operation)},
		{T("Requested"), protectLocalTime(strval(operation["created_at"]))},
		{T("Started"), protectLocalTime(strval(operation["started_at"]))},
		{T("Finished"), protectLocalTime(strval(operation["finished_at"]))},
	}
	if lastError := terminalText(strval(operation["last_error"]), ""); lastError != "" {
		pairs = append(pairs, [2]string{T("Error"), lastError})
	}
	protectPairs(os.Stdout, pairs)
}

func operationsList(args parsedArgs, format string) error {
	limit, err := protectInt(args, "limit", 25)
	if err != nil {
		return err
	}
	if limit < 1 || limit > 500 {
		return errExitMessage(2, T("--limit must be between 1 and 500"))
	}
	var wanted []string
	if status := strings.ToLower(option(args, "status", "")); status != "" {
		group, known := operationStatusGroups[status]
		if !known {
			return errExitMessage(2, T("--status must be running, failed or done"))
		}
		wanted = group
	}
	account, _, err := accountFlag(args) // a filter here: the saved account is not used
	if err != nil {
		return err
	}

	// The API lists every account of the owner, newest first with the running
	// ones on top; the account and the status are picked out here.
	var first map[string]any
	kept := []any{}
	for page := 1; page <= 10 && len(kept) < limit; page++ {
		resp, err := requestJSONWithHeaders(http.MethodGet, "operations?per_page=100&page="+strconv.Itoa(page), nil, protectHeaders())
		if err != nil {
			return err
		}
		if refused, reason := operationsRefused(resp); refused {
			return operationsEnd(resp, errExitMessage(1, fmt.Sprintf(T("The operations could not be read: %s"), reason)), format)
		}
		if first == nil {
			first = resp
		}
		for _, operation := range arrayMap(resp["data"]) {
			if account != "" && strval(childMap(operation, "account")["uuid"]) != account {
				continue
			}
			if wanted != nil && !containsString(wanted, strval(operation["status"])) {
				continue
			}
			if len(kept) < limit {
				kept = append(kept, operation)
			}
		}
		if more, _ := childMap(resp, "meta")["has_more"].(bool); !more {
			break
		}
	}
	if format == "json" {
		return printJSON(map[string]any{"success": true, "data": kept})
	}
	if len(kept) == 0 {
		fmt.Fprintln(os.Stderr, T("No operations match."))
		return nil
	}
	rows := [][]string{{T("WHEN"), T("ACCOUNT"), T("OPERATION"), T("STATUS"), T("PROGRESS"), "ID"}}
	for _, operation := range arrayMap(kept) {
		rows = append(rows, []string{
			protectLocalTime(strval(operation["created_at"])),
			operationAccount(operation),
			terminalSafe(strval(operation["operation_type"])),
			terminalSafe(strval(operation["status"])),
			operationProgress(operation),
			terminalSafe(strval(operation["uuid"])),
		})
	}
	protectTable(rows)
	return nil
}

// operationsWait asks for the operation until it has ended or the time is up.
// Exit 0 only when it succeeded.
func operationsWait(args parsedArgs, format, id string) error {
	timeout, err := protectInt(args, "timeout", protectDefaultWait)
	if err != nil {
		return err
	}
	if timeout < 1 {
		return errExitMessage(2, T("--timeout must be 1 second or more"))
	}
	deadline := clock().Add(time.Duration(timeout) * time.Second)
	said := ""
	for {
		operation, resp, err := operationRead(id)
		if err != nil {
			return operationsEnd(resp, err, format)
		}
		status := strval(operation["status"])
		if line := terminalSafe(status) + " " + terminalSafe(strval(operation["step"])) + " " + operationProgress(operation); line != said {
			said = line
			fmt.Fprintln(os.Stderr, strings.Join(strings.Fields(line), " "))
		}
		ended := status == "success" || status == "failed" || status == "cancelled"
		if ended && format == "json" {
			if err := printJSON(resp); err != nil {
				return err
			}
		}
		switch status {
		case "success":
			if format != "json" {
				fmt.Println(T("The operation finished: it succeeded."))
			}
			return nil
		case "failed":
			reason := terminalText(strval(operation["last_error"]), "")
			if reason == "" {
				reason = "-"
			}
			if format == "json" {
				return errExit(1)
			}
			return errExitMessage(1, fmt.Sprintf(T("The operation failed: %s"), reason))
		case "cancelled":
			if format == "json" {
				return errExit(1)
			}
			return errExitMessage(1, T("The operation was cancelled."))
		}
		if !clock().Add(protectPollInterval).Before(deadline) {
			if format == "json" {
				_ = printJSON(resp)
			}
			return errExitMessage(1, fmt.Sprintf(T("The operation is still running after %d seconds. Look again later: `cdnctl operations show %s`"), timeout, id))
		}
		protectSleep(protectPollInterval)
	}
}
