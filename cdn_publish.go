package main

// cdnctl cdn status and cdn publish, and what every write command of the cdn
// family does after its save: say what became of the deploy and, with --wait,
// follow it until the edge has it.
//
//	cdnctl cdn status [--since <saved_at>] ──▶ GET  /api/advanced_managements/{uuid}/deploy_status
//	cdnctl cdn publish [--wait]            ──▶ POST /api/advanced_managements/{uuid}/republish
//
// A save answers a receipt: saved_at and deploy{queued, reason}. The deploy
// that covers a save is the one that read the account after saved_at; the API
// compares the two moments (covers), cdnctl never compares clocks.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// cdnDefaultWait is how long --wait follows a deploy when --timeout is not given.
const cdnDefaultWait = 300

// cdnDeployPollInterval is the pause between two looks at the deploy status.
// A test shortens it; the deadline is read from clock (rollout.go).
var cdnDeployPollInterval = 3 * time.Second

func init() {
	registerCdnSubcommand("status", cmdCdnStatus)
	registerCdnSubcommand("publish", cmdCdnPublish)
	addFlags("cdn", "account", "format", "since", "timeout")
	addSwitches("cdn", "wait", "yes", "dry_run")
}

// cdnUsage is the exit (2) of a command line that cannot be read.
func cdnUsage(line string) error {
	return errExitMessage(2, fmt.Sprintf(T("usage: %s"), line))
}

// cdnAccount is the account of a cdn command, ready for a URL path. These
// commands are not on the limited tokens' surfaces, so a deploy or certificate
// token is refused here with a sentence instead of a 401 later.
func cdnAccount(args parsedArgs) (string, error) {
	if err := needSession(); err != nil {
		return "", err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return "", err
	}
	return url.PathEscape(account), nil
}

// cdnJSONOut reads --format: true for json, false for table, exit 2 for anything else.
func cdnJSONOut(args parsedArgs) (bool, error) {
	switch option(args, "format", "table") {
	case "json":
		return true, nil
	case "table":
		return false, nil
	}
	return false, errExitMessage(2, T("--format must be table or json."))
}

// cdnTimeout reads --timeout in seconds (default 300, 1 to 3600).
func cdnTimeout(args parsedArgs) (int, error) {
	raw := option(args, "timeout", "")
	if raw == "" {
		return cdnDefaultWait, nil
	}
	seconds, ok := intFrom(raw)
	if !ok || seconds < 1 || seconds > 3600 {
		return 0, errExitMessage(2, fmt.Sprintf(T("--timeout must be between 1 and %d seconds."), 3600))
	}
	return seconds, nil
}

// cdnRefusal is the exit (1) of a call the API refused: what was not done,
// then the API's own words.
func cdnRefusal(what string, resp map[string]any) error {
	_, reason := apiRefused(resp)
	cdnScrubKey(resp)
	return errExitAnswer(1, what+": "+reason, resp)
}

// cdnCall sends one request of the cdn family. A refusal is exit 1 with
// "what: the API's reason"; an answer is returned without its transport field.
func cdnCall(method, path string, payload map[string]any, what string) (map[string]any, error) {
	resp, err := requestJSONWithHeaders(method, path, payload, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, err
	}
	if refused, _ := apiRefused(resp); refused {
		return resp, cdnRefusal(what, resp)
	}
	delete(resp, "_http_status")
	return resp, nil
}

// cdnTable prints rows as aligned columns; the first row is the header.
func cdnTable(rows [][]string) {
	for _, line := range wafColumns(rows) {
		fmt.Println(line)
	}
}

// cdnDash is a table cell: the value made safe for a terminal, "-" when empty.
func cdnDash(value string) string {
	if value = terminalSafe(value); value == "" {
		return "-"
	}
	return value
}

// ---- deploy status ----

func cdnDeployStatusPath(account, since string) string {
	path := "advanced_managements/" + account + "/deploy_status"
	if since != "" {
		path += "?since=" + url.QueryEscape(since)
	}
	return path
}

// cdnDeployStatus reads where the account's saved configuration stands at the edge.
func cdnDeployStatus(account, since string) (map[string]any, error) {
	return cdnCall(http.MethodGet, cdnDeployStatusPath(account, since), nil, T("The publish status could not be read"))
}

// cdnDeployMark is taken BEFORE a save whose answer carries no receipt: the
// moment the last deploy read the account. The deploy for the save is the
// first one that read it at another moment. An account that was never deployed
// has an empty moment, which is a mark too; a read that failed has none, and
// waiting on it would take the deploy that is already there for the new one.
func cdnDeployMark(account string) (string, error) {
	status, err := cdnDeployStatus(account, "")
	if err != nil {
		return "", err
	}
	return "mark:" + strval(status["config_read_at"]), nil
}

// cdnMarkBeforeSave is cdnDeployMark for a command about to save with --wait
// ("" without it). It is read a second time when it fails; when that fails too
// the command stops before the save.
func cdnMarkBeforeSave(args parsedArgs, account string) (string, error) {
	if !args.Bools["wait"] {
		return "", nil
	}
	mark, err := cdnDeployMark(account)
	if err != nil {
		time.Sleep(cdnDeployPollInterval)
		mark, err = cdnDeployMark(account)
	}
	if err != nil {
		return "", errExitMessage(1, err.Error()+"\n"+T("--wait needs it to follow the change, so nothing was changed. Run the command again, or without --wait."))
	}
	return mark, nil
}

// cdnStateSentence says a deploy state in words.
func cdnStateSentence(status map[string]any) string {
	switch strval(status["state"]) {
	case "live":
		if at := strval(status["finished_at"]); at != "" {
			return fmt.Sprintf(T("The saved configuration is live at the edge (published %s)."), terminalSafe(at))
		}
		return T("The saved configuration is live at the edge.")
	case "publishing":
		return T("The configuration is being published. It usually reaches the edge within a minute.")
	case "failed":
		reason := firstString(status, "reason_message", "reason", "")
		if reason == "" {
			reason = T("unknown")
		}
		return fmt.Sprintf(T("The last publish failed: %s"), terminalSafe(reason))
	case "paused":
		return T("The account is paused: nothing is published until it is active again.")
	case "unpublished":
		return T("The saved configuration has not been published. Publish it with `cdnctl cdn publish`.")
	}
	return T("No publish is recorded for this account yet.")
}

// cdnRetrySentence says what happens next about a failed deploy; "" when the API did not say.
func cdnRetrySentence(status map[string]any) string {
	retry := childMap(status, "retry")
	if retry == nil {
		return ""
	}
	if at := strval(retry["retry_at"]); at != "" {
		return fmt.Sprintf(T("It is retried automatically at %s."), terminalSafe(at))
	}
	return T("There is no automatic retry: fix the cause and save again, or run `cdnctl cdn publish`.")
}

func cmdCdnStatus(args parsedArgs) error {
	if len(args.Positionals) > 0 {
		return cdnUsage("cdnctl cdn status [--account <uuid>] [--since <saved_at>] [--format table|json]")
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	since := option(args, "since", "")
	if since == "true" {
		since = ""
	}
	status, err := cdnDeployStatus(account, since)
	if err != nil {
		return err
	}
	failed := strval(status["state"]) == "failed"
	if jsonOut {
		if err := printJSON(status); err != nil {
			return err
		}
	} else {
		fmt.Println(cdnStateSentence(status))
		if failed {
			if customer, _ := status["customer_action"].(bool); customer {
				fmt.Println(T("The cause is in the account's own settings."))
			}
			if next := cdnRetrySentence(status); next != "" {
				fmt.Println(next)
			}
		}
		if since != "" {
			if covers, _ := status["covers"].(bool); covers {
				fmt.Printf(T("That publish read the change saved at %s.")+"\n", terminalSafe(since))
			} else {
				fmt.Printf(T("The change saved at %s is not at the edge yet.")+"\n", terminalSafe(since))
			}
		}
	}
	if failed {
		return errExit(1)
	}
	return nil
}

func cmdCdnPublish(args parsedArgs) error {
	if len(args.Positionals) > 0 {
		return cdnUsage("cdnctl cdn publish [--account <uuid>] [--wait] [--timeout 300] [--format table|json]")
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	if _, err := cdnJSONOut(args); err != nil {
		return err
	}
	if _, err := cdnTimeout(args); err != nil {
		return err
	}
	// A paused account answers status warning and an unreachable pipeline status
	// error, both with HTTP 200: neither published anything, both are exit 1.
	resp, err := cdnCall(http.MethodPost, "advanced_managements/"+account+"/republish", nil, T("Not published"))
	if err != nil {
		return err
	}
	return cdnFinishWrite(args, account, resp, "", T("Publishing started."))
}

// ---- after a save ----

// cdnPauseBeforeNextLook sleeps until the next look and reports whether the
// deadline leaves time for one.
func cdnPauseBeforeNextLook(deadline time.Time) bool {
	remaining := deadline.Sub(clock())
	if remaining <= 0 {
		return false
	}
	pause := cdnDeployPollInterval
	if pause > remaining {
		pause = remaining
	}
	time.Sleep(pause)
	return true
}

// waitForDeploy follows the deploy of a save until the edge has it. savedAt is
// the save's receipt (saved_at): the API then says whether the deploy that ran
// read that save (covers). A value from cdnDeployMark (taken before a save that
// answers no receipt) waits for the first deploy that read the account after it.
//
// nil: live at the edge. Exit 1 with a sentence: the deploy failed, the account
// is paused, or nothing arrived within timeoutSeconds. The last status read is
// returned either way. Every --wait of the cdn and security families uses this.
func waitForDeploy(account, savedAt string, timeoutSeconds int) (map[string]any, error) {
	mark, byMark := strings.CutPrefix(savedAt, "mark:")
	since := savedAt
	if byMark {
		since = ""
	}
	deadline := clock().Add(time.Duration(timeoutSeconds) * time.Second)
	var last map[string]any
	for {
		status, err := cdnDeployStatus(account, since)
		if err != nil {
			return last, err
		}
		last = status
		state := strval(status["state"])
		covers, _ := status["covers"].(bool)
		if byMark {
			read := strval(status["config_read_at"])
			covers = read != "" && read != mark
		}
		switch {
		case state == "paused":
			return last, errExitMessage(1, cdnStateSentence(status))
		case covers && state == "live":
			return last, nil
		case covers && state == "failed":
			message := cdnStateSentence(status)
			if next := cdnRetrySentence(status); next != "" {
				message += "\n" + next
			}
			return last, errExitMessage(1, message)
		}
		if !cdnPauseBeforeNextLook(deadline) {
			return last, errExitMessage(1, fmt.Sprintf(T("The change is saved, but it did not reach the edge within %d seconds. Look again with `cdnctl cdn status`."), timeoutSeconds))
		}
	}
}

// cdnFinishWrite is the end of every write command of the cdn family. resp is
// the API's answer to the save, mark what cdnDeployMark read before it (for a
// save whose answer has no receipt; "" otherwise), done the sentence that says
// what changed.
//
// Text: the sentence, then what became of the deploy. --format json: the
// answer as ONE object, after the wait, with the last status under "edge".
// Exit 1 when the save is stored but its deploy did not start, failed, or did
// not arrive in time.
func cdnFinishWrite(args parsedArgs, account string, resp map[string]any, mark, done string) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	timeout, err := cdnTimeout(args)
	if err != nil {
		return err
	}
	savedAt := strval(resp["saved_at"])
	deploy := childMap(resp, "deploy")
	queued := true // a save without a receipt always queues its deploy
	reason := ""
	if deploy != nil {
		queued, _ = deploy["queued"].(bool)
		reason = strval(deploy["reason"])
	}
	say := func(line string) {
		if !jsonOut && line != "" {
			fmt.Println(line)
		}
	}
	say(done)

	var failure error
	switch {
	case queued && args.Bools["wait"]:
		follow := savedAt
		if follow == "" {
			follow = mark
		}
		var status map[string]any
		var waitErr error
		if follow == "" {
			// No receipt and no mark taken before the save: the next deploy
			// that reads the account after this moment is the one.
			follow, waitErr = cdnDeployMark(account)
		}
		if waitErr == nil {
			if !jsonOut {
				fmt.Fprintln(os.Stderr, T("Waiting for the edge..."))
			}
			status, waitErr = waitForDeploy(account, follow, timeout)
		}
		if status != nil {
			resp["edge"] = status
		}
		if waitErr != nil {
			failure = waitErr
		} else {
			say(T("Live at the edge."))
		}
	case queued && savedAt != "":
		say(fmt.Sprintf(T("It is being published and usually reaches the edge within a minute. Follow it with: cdnctl cdn status --since %s"), savedAt))
	case queued:
		say(T("It is being published and usually reaches the edge within a minute. Follow it with `cdnctl cdn status`."))
	case reason == "unchanged":
		say(T("Nothing changed at the edge, so nothing was published."))
	case reason == "account_paused":
		say(T("The account is paused: this goes live when the account is active again."))
	case reason == "awaiting_verification":
		say(T("Nothing is published for this domain until it is verified: `cdnctl cdn domains verify <domain>`."))
	default:
		failure = errExitMessage(1, T("It is saved, but publishing could not start. Try again with `cdnctl cdn publish`."))
	}

	if jsonOut {
		if err := printJSON(resp); err != nil {
			return err
		}
	}
	return failure
}
