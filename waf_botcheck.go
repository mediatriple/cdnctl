package main

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
)

// cdnctl waf bot-check: the bot check of the WAF page (a short JavaScript
// verification a browser passes by itself). status reads the mode and what
// the check did in a range (GET accounts/{uuid}/waf/challenge?range=); off,
// risk and all set the mode (PUT accounts/{uuid}/waf/challenge {mode}).
//
// "all" stops every client that loads pages without running JavaScript, so it
// needs --yes, as the panel asks for a second confirmation there.
const (
	wafBotCheckStatusUsage = "cdnctl waf bot-check status [--range 1h|1d|7d|30d] [--account <uuid>] [--format table|json]"
	wafBotCheckSetUsage    = "cdnctl waf bot-check off|risk [--account <uuid>] [--format table|json]"
	wafBotCheckAllUsage    = "cdnctl waf bot-check all --yes [--account <uuid>] [--format table|json]"
)

func cmdWafBotCheck(args parsedArgs) error {
	usageError := func() error {
		return protectUsage(wafBotCheckStatusUsage, wafBotCheckSetUsage, wafBotCheckAllUsage)
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return usageError()
	}
	switch mode := args.Positionals[1]; mode {
	case "status":
		if word := wafUnexpected(args, 2, "account", "format", "range"); word != "" {
			return wafUnexpectedError(word, T("usage:")+" "+wafBotCheckStatusUsage)
		}
		return wafBotCheckStatus(args, format)
	case "off", "risk", "all":
		usageLine := wafBotCheckSetUsage
		if mode == "all" {
			usageLine = wafBotCheckAllUsage
		}
		if word := wafUnexpected(args, 2, "account", "format", "yes"); word != "" {
			return wafUnexpectedError(word, T("usage:")+" "+usageLine)
		}
		if mode == "all" && !args.Bools["yes"] {
			return errExitMessage(2, T("With `all`, every page request has to pass the check first: browsers do that in about a second, but a tool that loads your pages without running JavaScript (a monitoring check, a partner's crawler) is stopped. Requests that do not ask for a page (API calls, images, files) are not checked. It is meant for the time of an attack. To go on: `cdnctl waf bot-check all --yes`"))
		}
		return wafBotCheckSet(args, format, mode)
	}
	return usageError()
}

func wafBotCheckStatus(args parsedArgs, format string) error {
	rangeValue := option(args, "range", "1d")
	switch rangeValue {
	case "1h", "1d", "7d", "30d":
	default:
		return errExitMessage(2, T("--range must be 1h, 1d, 7d or 30d"))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/waf/challenge?range="+rangeValue, nil, protectHeaders())
	if err != nil {
		return err
	}
	if protectRouteMissing(resp) {
		// The mode is in the security settings on every installation; only
		// the numbers need this route.
		presets, _, err := securityPresetsRead(account)
		if err != nil {
			return err
		}
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "account_uuid": account, "mode": presets.BotCheck, "stats": nil})
		}
		protectPairs(os.Stdout, [][2]string{{T("Bot check"), wafBotCheckText(presets.BotCheck)}})
		fmt.Fprintln(os.Stderr, T("What the bot check did cannot be read on this installation yet; the mode above is current."))
		return nil
	}
	if done, err := protectEnd(resp, format, T("The bot check could not be read: %s")); done {
		return err
	}

	stats := childMap(resp, "stats")
	totals := childMap(stats, "totals")
	passed := wafNumber(totals["solved"])
	if rate, ok := protectFloat(stats["solve_rate"]); ok {
		passed += " (" + strconv.FormatFloat(rate, 'f', -1, 64) + "%)"
	}
	protectPairs(os.Stdout, [][2]string{
		{T("Bot check"), wafBotCheckText(strval(resp["mode"]))},
		{T("Range"), terminalSafe(strval(resp["range"]))},
		{T("Checks shown"), wafNumber(totals["challenged"])},
		{T("Checks passed"), passed},
		{T("Search engines let through"), wafNumber(totals["crawler_pass"])},
		{T("Failed verifications"), wafNumber(totals["verify_bad"])},
	})
	if reasons := wafBotCheckCounts(stats["reasons"]); len(reasons) > 0 {
		fmt.Println()
		rows := [][]string{{T("WHY CHECKED"), T("COUNT")}}
		for _, entry := range reasons {
			rows = append(rows, []string{wafBotCheckReason(entry.name), strconv.FormatInt(entry.count, 10)})
		}
		protectTable(rows)
	}
	if networks := wafBotCheckCounts(stats["orgs"]); len(networks) > 0 {
		fmt.Println()
		rows := [][]string{{T("NETWORK CHECKED MOST"), T("COUNT")}}
		for _, entry := range networks {
			rows = append(rows, []string{terminalSafe(entry.name), strconv.FormatInt(entry.count, 10)})
		}
		protectTable(rows)
	}
	if strval(resp["mode"]) == "off" {
		fmt.Fprintln(os.Stderr, T("The bot check is off. To check only visitors that look risky: `cdnctl waf bot-check risk`"))
	}
	return nil
}

type wafBotCheckCount struct {
	name  string
	count int64
}

// wafBotCheckCounts reads a {name: count} object (an empty one arrives as an
// empty list), highest count first.
func wafBotCheckCounts(value any) []wafBotCheckCount {
	object, _ := value.(map[string]any)
	counts := make([]wafBotCheckCount, 0, len(object))
	for name, raw := range object {
		count, _ := wafInt(raw)
		counts = append(counts, wafBotCheckCount{name, count})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].count != counts[j].count {
			return counts[i].count > counts[j].count
		}
		return counts[i].name < counts[j].name
	})
	return counts
}

// wafBotCheckReason names why visitors were checked, as the panel does.
func wafBotCheckReason(reason string) string {
	switch reason {
	case "asn_org":
		return T("datacenter or proxy network")
	case "short_ua":
		return T("anonymous client")
	case "rate":
		return T("too many requests")
	case "fake_crawler":
		return T("fake search engine")
	case "manual_test":
		return T("manual test")
	case "all":
		return T("every visitor is checked")
	}
	return terminalSafe(reason)
}

func wafBotCheckSet(args parsedArgs, format, mode string) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPut, "accounts/"+account+"/waf/challenge", map[string]any{"mode": mode}, protectHeaders())
	if err != nil {
		return err
	}
	if protectRouteMissing(resp) {
		if format == "json" {
			_ = printJSON(resp)
		}
		return errExitMessage(1, T("This installation cannot set the bot check from the terminal yet. Set it in the panel: the WAF page."))
	}
	if refused, reason := protectReason(resp); refused {
		if format == "json" {
			_ = printJSON(resp)
			return errExit(1)
		}
		switch strval(resp["error_code"]) {
		case "permission_denied":
			return errExitMessage(1, T("Your role cannot change the bot check. The account's owner or an editor can."))
		case "challenge_not_configured":
			return errExitMessage(1, T("The bot check cannot be set right now. Try again in a few minutes."))
		}
		return errExitMessage(1, fmt.Sprintf(T("The bot check was not changed: %s"), reason))
	}
	if format == "json" {
		return printJSON(resp)
	}
	if strval(resp["mode"]) != mode {
		return errExitMessage(1, fmt.Sprintf(T("The bot check was not changed: %s"), T("unexpected response from the API")))
	}
	fmt.Printf(T("Bot check: %s.")+"\n", wafBotCheckText(mode))
	changed, _ := resp["changed"].(bool)
	deployed, _ := resp["deployed"].(bool)
	switch {
	case !changed:
		fmt.Println(T("Nothing changed: it was already set this way."))
	case deployed:
		fmt.Println(T("Saved. The change goes live at the edge within a few minutes."))
	default:
		fmt.Println(T("Saved, but it was not sent to the edge. A paused account gets it when it is active again; otherwise publish the account again in a few minutes (`cdnctl cdn publish`, or \"Publish again\" in the panel)."))
	}
	return nil
}
