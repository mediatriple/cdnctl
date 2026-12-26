package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// cdnctl activity: who changed what on an account (the panel's activity log):
// GET accounts/{uuid}/activities, newest first.
func init() {
	registerCommand("activity", cmdActivity)
	addFlags("activity", "account", "format", "action", "limit", "page")
}

var activityUsageLines = []string{
	"cdnctl activity list [--account <uuid>] [--action <type>] [--limit 25] [--page <n>] [--format table|json]",
}

func cmdActivity(args parsedArgs) error {
	if len(args.Positionals) != 1 || args.Positionals[0] != "list" {
		return protectUsage(activityUsageLines...)
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	limit, err := protectInt(args, "limit", 25)
	if err != nil {
		return err
	}
	if limit < 1 || limit > 100 {
		return errExitMessage(2, T("--limit must be between 1 and 100; --page gives the next ones."))
	}
	page, err := protectInt(args, "page", 1)
	if err != nil {
		return err
	}
	if page < 1 {
		return errExitMessage(2, T("--page must be 1 or more"))
	}
	action := strings.TrimSpace(option(args, "action", ""))
	if action == "true" {
		action = ""
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	// The API serves at least 10 a page. A smaller --limit asks for pages of a
	// multiple of it and shows the part --page is about, so no entry is lost
	// between two pages.
	perPage := limit
	for perPage < 10 {
		perPage += limit
	}
	first := (page - 1) * limit
	path := "accounts/" + account + "/activities?per_page=" + strconv.Itoa(perPage) + "&page=" + strconv.Itoa(first/perPage+1)
	if action != "" {
		path += "&action_type=" + url.QueryEscape(action)
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, path, nil, protectHeaders())
	if err != nil {
		return err
	}
	if refused, reason := protectReason(resp); refused {
		if format == "json" {
			_ = printJSON(resp)
			return errExit(1)
		}
		return errExitMessage(1, fmt.Sprintf(T("The activity log could not be read: %s"), reason))
	}
	// An action type the API does not know is dropped from its filter, and
	// the answer is then the whole log: said here instead of shown as a match.
	if types := toStringSlice(resp["action_types"]); action != "" && len(types) > 0 {
		for _, one := range strings.Split(action, ",") {
			if !containsString(types, strings.TrimSpace(one)) {
				return errExitMessage(2, fmt.Sprintf(T("%s is not an action type of the activity log. Types: %s"), terminalSafe(strings.TrimSpace(one)), strings.Join(types, ", ")))
			}
		}
	}
	entries := arrayMap(resp["data"])
	meta := childMap(resp, "meta")
	more, _ := meta["has_more"].(bool)
	if perPage != limit {
		start := min(first%perPage, len(entries))
		end := min(start+limit, len(entries))
		more = more || end < len(entries)
		entries = entries[start:end]
		shown := make([]any, 0, limit)
		for _, entry := range entries {
			shown = append(shown, entry)
		}
		resp["data"] = shown
		if meta != nil { // the page numbers of --limit, not of the request
			meta["per_page"], meta["current_page"], meta["has_more"] = limit, page, more
			if total, ok := intFrom(meta["total"]); ok {
				meta["last_page"] = max(1, (total+limit-1)/limit)
			}
		}
	}
	if format == "json" {
		return printJSON(resp)
	}
	if len(entries) == 0 {
		fmt.Fprintln(os.Stderr, T("No activity matches."))
		return nil
	}
	rows := [][]string{{T("WHEN"), T("WHO"), T("ACTION"), T("DETAIL")}}
	for _, entry := range entries {
		actor := childMap(entry, "actor")
		rows = append(rows, []string{
			protectLocalTime(strval(entry["created_at"])),
			terminalSafe(firstString(actor, "name", "email", "-")),
			terminalSafe(firstString(entry, "action_label", "action_type", "-")),
			strings.Join(strings.Fields(terminalText(strval(entry["detail"]), "")), " "),
		})
	}
	protectTable(rows)
	if more {
		total, _ := intFrom(meta["total"])
		fmt.Fprintf(os.Stderr, T("%d entries in all. The next ones: --page %d")+"\n", total, page+1)
	}
	return nil
}
