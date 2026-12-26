package main

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// cdnctl purge saved: the paths a purge was told to keep (--save), as the
// panel's purge page lists them: run one again, or delete it. cmdPurge
// (main.go) hands every call that starts with the word saved to cmdPurgeSaved.
func init() {
	addFlags("purge", "id", "format")
}

var purgeSavedUsageLines = []string{
	"cdnctl purge saved list [--account <uuid>] [--format table|json]",
	"cdnctl purge saved run --id <id> [--account <uuid>] [--format table|json]",
	"cdnctl purge saved rm --id <id> --yes [--account <uuid>] [--format table|json]",
}

var purgeSavedIDPattern = regexp.MustCompile(`^[0-9]{1,18}$`)

func cmdPurgeSaved(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) != 2 {
		return protectUsage(purgeSavedUsageLines...)
	}
	action := args.Positionals[1]
	id := strings.TrimSpace(option(args, "id", ""))
	switch action {
	case "list":
	case "run", "rm":
		if !purgeSavedIDPattern.MatchString(id) {
			return errExitMessage(2, T("--id is needed: the entry's id, as `cdnctl purge saved list` shows it."))
		}
		if action == "rm" {
			if err := requireYes(args, T("delete the saved purge entry")); err != nil {
				return err
			}
		}
	default:
		return protectUsage(purgeSavedUsageLines...)
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	base := "purge_management/" + account

	switch action {
	case "run":
		resp, err := requestJSONWithHeaders(http.MethodPost, base+"/saved_paths_purge/"+id, map[string]any{}, protectHeaders())
		if err != nil {
			return err
		}
		if done, err := protectEnd(resp, format, T("The purge was not started: %s")); done {
			return err
		}
		fmt.Printf(T("The purge of saved entry %s was accepted: the edges clear its paths shortly. It counts toward the purge quota like any purge.")+"\n", id)
		return nil
	case "rm":
		resp, err := requestJSONWithHeaders(http.MethodPost, base+"/delete_saved_paths/"+id, map[string]any{}, protectHeaders())
		if err != nil {
			return err
		}
		if done, err := protectEnd(resp, format, T("The saved entry was not deleted: %s")); done {
			return err
		}
		fmt.Printf(T("Deleted saved entry %s. Nothing was purged.")+"\n", id)
		return nil
	}

	// list: every page, newest first.
	var first map[string]any
	entries := []any{}
	for page := 1; page <= 100; page++ {
		resp, err := requestJSONWithHeaders(http.MethodGet, base+"/saved_paths?per_page=100&page="+strconv.Itoa(page), nil, protectHeaders())
		if err != nil {
			return err
		}
		if refused, reason := protectReason(resp); refused {
			if format == "json" {
				_ = printJSON(resp)
				return errExit(1)
			}
			return errExitMessage(1, fmt.Sprintf(T("The saved purge paths could not be read: %s"), reason))
		}
		if first == nil {
			first = resp
		}
		list, _ := resp["paths"].([]any)
		entries = append(entries, list...)
		if last, _ := intFrom(childMap(resp, "pagination")["last_page"]); page >= last {
			break
		}
	}
	if format == "json" {
		first["paths"] = entries
		delete(first, "pagination")
		return printJSON(first)
	}
	if len(entries) == 0 {
		fmt.Fprintln(os.Stderr, T("No saved purge paths on this account. Add --save to a purge to keep its paths."))
		return nil
	}
	rows := [][]string{{"ID", T("PATHS")}}
	for _, entry := range arrayMap(entries) {
		rows = append(rows, []string{wafNumber(entry["id"]), terminalSafe(strings.Join(toStringSlice(entry["paths"]), " "))})
	}
	protectTable(rows)
	return nil
}
