package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// What the commands of this family share: dns, security, waf (status, on, off,
// mode, methods), usage, purge saved, operations, notifications and activity.
// Everything here is named protect...: three families are written side by side
// in package main.

// protectPollInterval is the pause between two looks while a command waits
// (for a publish, for an operation). protectSleep is time.Sleep; a test
// replaces it to move the clock instead of waiting.
var (
	protectPollInterval = 3 * time.Second
	protectSleep        = time.Sleep
)

// protectDefaultWait is how long --wait waits when --timeout is not given.
const protectDefaultWait = 300

// protectHeaders asks the API for its texts in the reader's language.
func protectHeaders() map[string]string {
	return map[string]string{"Accept-Language": resolveLang()}
}

// protectUsage is the exit (2) of a malformed call: the command's lines, as the
// usage banner has them, after the translated word "usage:".
func protectUsage(lines ...string) error {
	prefix := T("usage:")
	indent := strings.Repeat(" ", utf8.RuneCountInString(prefix)+1)
	out := make([]string, 0, len(lines))
	for i, line := range lines {
		if i == 0 {
			out = append(out, prefix+" "+line)
		} else {
			out = append(out, indent+line)
		}
	}
	return errExitMessage(2, strings.Join(out, "\n"))
}

// protectFormat reads --format: table (the default) or json.
func protectFormat(args parsedArgs) (string, error) {
	format := option(args, "format", "table")
	if format != "table" && format != "json" {
		return "", errExitMessage(2, T("--format must be table or json"))
	}
	return format, nil
}

// protectInt reads a whole-number flag without ending the process (intOption
// does, which a tool of `cdnctl mcp` must never reach).
func protectInt(args parsedArgs, key string, fallback int) (int, error) {
	value, ok := args.Options[key]
	if !ok || value == "" {
		return fallback, nil
	}
	number, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || value == "true" {
		return 0, errExitMessage(2, fmt.Sprintf(T("--%s must be a whole number"), strings.ReplaceAll(key, "_", "-")))
	}
	return number, nil
}

// protectValues collects a flag that may repeat and may hold several values
// separated by commas ("--path /a --path /b,/c"), in the order given, once each.
func protectValues(args parsedArgs, key string) []string {
	var out []string
	for _, raw := range args.Multi[key] {
		for _, value := range strings.Split(raw, ",") {
			value = strings.TrimSpace(value)
			if value == "" || value == "true" || containsString(out, value) {
				continue
			}
			out = append(out, value)
		}
	}
	return out
}

// protectReason is why the API refused, in its own words. apiRefused covers the
// usual shapes; two more exist on the routes of this family: a message that is
// an object of field errors (the classic DNS validator) and errors as a list of
// {path, message} (Geo DNS).
func protectReason(resp map[string]any) (bool, string) {
	refused, reason := apiRefused(resp)
	if !refused {
		return false, ""
	}
	fieldErrors, messageIsObject := resp["message"].(map[string]any)
	items, errorsIsList := resp["errors"].([]any)
	if !messageIsObject && !errorsIsList {
		return true, reason // the usual shape: apiRefused said it
	}

	var lines []string
	if message, ok := resp["message"].(string); ok && strings.TrimSpace(message) != "" {
		lines = append(lines, terminalText(message, ""))
	}
	fields := make([]string, 0, len(fieldErrors))
	for field := range fieldErrors {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	for _, field := range fields {
		for _, text := range toStringSlice(fieldErrors[field]) {
			lines = append(lines, terminalSafe(text))
		}
	}
	for _, item := range items {
		entry, isMap := item.(map[string]any)
		if !isMap {
			lines = append(lines, "  "+terminalSafe(strval(item)))
			continue
		}
		text := terminalSafe(strval(entry["message"]))
		if text == "" {
			text = terminalSafe(strval(entry["code"]))
		}
		if path := terminalSafe(strval(entry["path"])); path != "" {
			text = path + ": " + text
		}
		lines = append(lines, "  "+text)
	}
	if len(lines) == 0 {
		return true, reason
	}
	return true, strings.Join(lines, "\n")
}

// protectEnd is the shared ending of a call. With --format json the API's
// answer is printed as it is and the exit says whether it was a refusal;
// otherwise a refusal is exit 1 with the given sentence and the API's reason.
// done is true when the command has nothing more to do.
func protectEnd(resp map[string]any, format, failed string) (done bool, err error) {
	refused, reason := protectReason(resp)
	if format == "json" {
		if err := printJSON(resp); err != nil {
			return true, err
		}
		if refused {
			return true, errExit(1)
		}
		return true, nil
	}
	if refused {
		return true, errExitMessage(1, fmt.Sprintf(failed, reason))
	}
	return false, nil
}

// protectSaved ends a write the same way everywhere: the API's answer as JSON
// or the command's own sentences (say), then what the save receipt tells about
// the edge. A refusal is exit 1 with the API's reason.
func protectSaved(resp map[string]any, format, account string, args parsedArgs, say func()) error {
	if done, err := protectEnd(resp, format, T("The change was not saved: %s")); done {
		if err != nil {
			return err
		}
		return protectAfterSave(os.Stderr, account, resp, args)
	}
	say()
	return protectAfterSave(os.Stdout, account, resp, args)
}

// protectAfterSave tells, after a setting was saved, whether it is on its way
// to the edge, and with --wait stays until it is live. The API's receipt says
// it: saved_at and deploy{queued, reason}. notes is stdout for a person and
// stderr when stdout carries JSON.
func protectAfterSave(notes io.Writer, account string, resp map[string]any, args parsedArgs) error {
	deploy := childMap(resp, "deploy")
	queued, _ := deploy["queued"].(bool)
	switch {
	case deploy == nil:
		fmt.Fprintln(notes, T("The edges apply it within 1-2 minutes."))
		return nil
	case !queued && strval(deploy["reason"]) == "unchanged":
		fmt.Fprintln(notes, T("Nothing changed at the edge: the setting already had this value."))
		return nil
	case !queued && strval(deploy["reason"]) == "account_paused":
		fmt.Fprintln(notes, T("The account is paused: the change is saved and goes live when the account is active again."))
		return nil
	case !queued:
		return errExitMessage(1, T("Saved, but publishing could not be started, so the edge still has the old setting. Publish the account again in a few minutes (`cdnctl cdn publish`, or \"Publish again\" in the panel)."))
	}
	if !args.Bools["wait"] {
		fmt.Fprintln(notes, T("The edges apply it within 1-2 minutes. Add --wait to wait until it is live."))
		return nil
	}
	timeout, err := protectInt(args, "timeout", protectDefaultWait)
	if err != nil {
		return err
	}
	return protectWaitForDeploy(notes, account, strval(resp["saved_at"]), timeout)
}

// protectWaitForDeploy asks the publish state until the publish that read the
// save (covers) is live or has failed, or the time is up. The API compares the
// two moments itself, so no clock of this computer is involved.
func protectWaitForDeploy(notes io.Writer, account, savedAt string, timeoutSeconds int) error {
	if timeoutSeconds <= 0 {
		timeoutSeconds = protectDefaultWait
	}
	fmt.Fprintf(os.Stderr, T("Waiting for the change to go live (up to %d seconds)...")+"\n", timeoutSeconds)
	path := "advanced_managements/" + account + "/deploy_status"
	if savedAt != "" {
		path += "?since=" + url.QueryEscape(savedAt)
	}
	deadline := clock().Add(time.Duration(timeoutSeconds) * time.Second)
	for {
		resp, err := requestJSONWithHeaders(http.MethodGet, path, nil, protectHeaders())
		if err != nil {
			return err
		}
		if httpStatusOf(resp) >= 400 {
			_, reason := apiRefused(resp)
			return errExitMessage(1, fmt.Sprintf(T("The publish state could not be read: %s"), reason))
		}
		covers, _ := resp["covers"].(bool)
		switch state := strval(resp["state"]); {
		case state == "live" && (covers || savedAt == ""):
			fmt.Fprintln(notes, T("The change is live at the edge."))
			return nil
		case state == "failed" && (covers || savedAt == ""):
			reason := terminalText(strval(resp["reason_message"]), "")
			if reason == "" {
				reason = terminalSafe(strval(resp["reason"]))
			}
			return errExitMessage(1, fmt.Sprintf(T("The change is saved, but publishing it failed: %s"), reason))
		case state == "paused":
			fmt.Fprintln(notes, T("The account is paused: the change is saved and goes live when the account is active again."))
			return nil
		}
		if !clock().Add(protectPollInterval).Before(deadline) {
			return errExitMessage(1, fmt.Sprintf(T("Still publishing after %d seconds. The change is saved; it may go live a little later."), timeoutSeconds))
		}
		protectSleep(protectPollInterval)
	}
}

// protectNotes is where a write command's sentences go: stdout for a person,
// stderr when stdout carries the JSON answer.
func protectNotes(format string) io.Writer {
	if format == "json" {
		return os.Stderr
	}
	return os.Stdout
}

// protectTable prints rows in columns; the first row is the header and goes to
// stderr, so piping the table hands on the rows only (as `waf logs` does).
func protectTable(rows [][]string) {
	lines := wafColumns(rows)
	if len(lines) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, lines[0])
	for _, line := range lines[1:] {
		fmt.Println(line)
	}
}

// protectPairs prints labelled lines, the labels padded to one width.
func protectPairs(w io.Writer, pairs [][2]string) {
	rows := make([][]string, 0, len(pairs))
	for _, pair := range pairs {
		rows = append(rows, []string{pair[0], pair[1]})
	}
	for _, line := range wafColumns(rows) {
		fmt.Fprintln(w, line)
	}
}

// protectFloat reads a JSON number (or its digits in a string).
func protectFloat(value any) (float64, bool) {
	switch number := value.(type) {
	case float64:
		return number, true
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(number), 64)
		return parsed, err == nil
	}
	return 0, false
}

// protectLocalTime shows a moment the API sent in this computer's time zone.
// The API writes ISO 8601 with or without a zone, or "2006-01-02 15:04:05" (UTC).
func protectLocalTime(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000000Z", "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t.Local().Format("2006-01-02 15:04")
		}
	}
	return terminalSafe(value)
}

// protectRouteMissing reports the answer of an address this installation does
// not have (an older one): 404, or 405 where the address only reads, written
// by the framework and not by a controller. A controller's own 404 (an account
// that is not the caller's) carries status and a code; the framework's carries
// neither.
func protectRouteMissing(resp map[string]any) bool {
	if code := httpStatusOf(resp); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
		return false
	}
	for _, key := range []string{"status", "error_code", "code", "errors"} {
		if resp[key] != nil {
			return false
		}
	}
	return true
}
