package main

// cdnctl cdn domains destinations / route / verify-route: which of the
// account's domains an app answers and which the CDN's own source answers.
//
//	destinations  GET  /api/accounts/{uuid}/hostname_destinations
//	route         POST /api/accounts/{uuid}/hostname_destinations/preview {changes[]}   (reads)
//	              POST /api/accounts/{uuid}/hostname_destinations         {changes[], rules{host: id}, confirm_token}
//	verify-route  POST /api/accounts/{uuid}/hostname_destinations/verify  {hosts[]}
//
// A change is {host, to}: to is an app's uuid, or "source" for the account's
// content source. route always previews and sends the preview's token.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func init() {
	addFlags("cdn", "to", "rule")
}

// cdnDestinationSide is one side of a route in words: "app (shop)".
func cdnDestinationSide(value any) string {
	entry, _ := value.(map[string]any)
	kind := strval(entry["kind"])
	switch kind {
	case "app":
		kind = T("app")
	case "origin":
		kind = T("origin server")
	case "push_storage":
		kind = T("uploaded files")
	case "unassigned":
		kind = T("not assigned")
	}
	if detail := strval(entry["detail"]); detail != "" {
		return terminalSafe(kind) + " (" + terminalSafe(detail) + ")"
	}
	return cdnDash(kind)
}

func cdnDestinationsList(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn domains destinations [--account <uuid>] [--format table|json]")
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodGet, "accounts/"+account+"/hostname_destinations", nil, T("The destinations could not be read"))
	if err != nil {
		return err
	}
	if resp["enabled"] != true {
		return errFeatureOff()
	}
	if jsonOut {
		return printJSON(resp)
	}
	table := [][]string{{T("DOMAIN"), T("SERVED FROM"), T("WAITING FOR")}}
	for _, row := range arrayMap(resp["hostnames"]) {
		waits := "-"
		switch strval(row["waits_for"]) {
		case "dns":
			waits = T("DNS to point to the CDN")
		case "ssl":
			waits = T("its certificate")
		}
		table = append(table, []string{cdnDash(strval(row["host"])), cdnDestinationSide(row["now"]), waits})
	}
	cdnTable(table)
	if apps := arrayMap(resp["apps"]); len(apps) > 0 {
		fmt.Println(T("Apps a domain can be routed to:"))
		for _, app := range apps {
			fmt.Printf("  %s  %s  %s\n", terminalSafe(strval(app["uuid"])), terminalSafe(strval(app["name"])), terminalSafe(strval(app["status"])))
		}
	}
	return nil
}

// cdnDestinationsRefused is the error of a refused preview or check. Where
// routing is switched off, those routes answer 422 as for a malformed change,
// and only the list says that it is off: asked once, after such a refusal.
func cdnDestinationsRefused(account string, resp map[string]any, refusal error) error {
	if httpStatusOf(resp) != http.StatusUnprocessableEntity {
		return refusal
	}
	state, err := requestJSON(http.MethodGet, "accounts/"+account+"/hostname_destinations", nil)
	if err == nil && httpStatusOf(state) == http.StatusOK && state["enabled"] == false {
		return errFeatureOff()
	}
	return refusal
}

func cdnDestinationsRoute(args parsedArgs) error {
	const usage = "cdnctl cdn domains route <domain> --to app:<uuid>|cdn [--rule <id>] [--dry-run] --yes [--wait] [--account <uuid>]"
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	to := option(args, "to", "")
	target := ""
	switch {
	case to == "cdn":
		target = "source"
	case strings.HasPrefix(to, "app:") && len(to) > 4:
		target = strings.TrimPrefix(to, "app:")
	default:
		return errExitMessage(2, T("--to is app:<uuid> (an app of the account, see `cdnctl cdn domains destinations`) or cdn (the account's content source)."))
	}
	rule := option(args, "rule", "")
	if rule != "" && !cdnDigits.MatchString(rule) {
		return errExitMessage(2, T("--rule takes a delivery rule's ID, from `cdnctl cdn advanced-rules list`."))
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	dryRun := args.Bools["dry_run"]
	if !dryRun {
		if err := requireYes(args, T("change where a domain is served from")); err != nil {
			return err
		}
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	base := "accounts/" + account + "/hostname_destinations"
	what := T("The domain was not routed")
	changes := []any{map[string]any{"host": domain, "to": target}}
	previewed, err := cdnCall(http.MethodPost, base+"/preview", map[string]any{"changes": changes}, T("The change could not be previewed"))
	if err != nil {
		return cdnDestinationsRefused(account, previewed, err)
	}
	preview := childMap(previewed, "preview")
	rows := arrayMap(preview["changes"])
	if len(rows) == 0 {
		if jsonOut {
			return printJSON(previewed)
		}
		fmt.Printf(T("%s is already served from there: nothing to change.")+"\n", terminalSafe(domain))
		return nil
	}
	needsRule := false
	for _, row := range rows {
		if !jsonOut {
			fmt.Printf(T("%s: now %s, after the change %s.")+"\n", terminalSafe(strval(row["host"])), cdnDestinationSide(row["now"]), cdnDestinationSide(row["after"]))
			if unused := intOf(row["rules_out_of_use"]); unused > 0 {
				fmt.Printf(T("%d delivery rules of this domain stop being used while the app answers it.")+"\n", unused)
			}
		}
		if row["needs_rule"] == true {
			needsRule = true
		}
	}
	if preview["blocked"] == true {
		return errExitMessage(1, what+": "+T("the app is not running. Start it first; see `cdnctl container apps list`."))
	}
	if needsRule && rule == "" {
		lines := []string{what + ": " + T("no delivery rule serves this domain yet. Name the rule that takes it with --rule <id>:")}
		for _, candidate := range arrayMap(preview["rules"]) {
			lines = append(lines, "  "+cdnID(candidate["id"])+"  "+terminalSafe(strings.Join(cdnStringList(candidate["domains"]), ", ")))
		}
		if !dryRun {
			return errExitAnswer(1, strings.Join(lines, "\n"), previewed)
		}
		if !jsonOut { // the preview's JSON holds the rules
			fmt.Println(strings.Join(lines[1:], "\n"))
		}
	}
	if dryRun {
		if jsonOut {
			return printJSON(previewed)
		}
		fmt.Println(T("Dry run: nothing was changed."))
		return nil
	}

	body := map[string]any{"changes": changes, "confirm_token": preview["token"]}
	if rule != "" {
		body["rules"] = map[string]any{domain: cdnIDValue(rule)}
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, base, body, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return err
	}
	if strval(resp["status"]) == "confirm" {
		return errExitMessage(1, what+": "+T("something changed on the account since the preview. Run the command again and check the new preview."))
	}
	if refused, _ := apiRefused(resp); refused {
		return cdnRefusal(what, resp)
	}
	// The answer repeats the whole state; the receipt is what the caller needs.
	out := map[string]any{"status": "success", "message": resp["message"], "host": domain, "to": target, "deploy": resp["deploy"]}
	done := fmt.Sprintf(T("%s is now routed to %s."), terminalSafe(domain), cdnDestinationSide(rows[0]["after"]))
	if strval(resp["saved_at"]) == "" {
		// Saved, and it goes live by itself once DNS or the certificate is ready.
		if jsonOut {
			return printJSON(out)
		}
		fmt.Println(done)
		fmt.Println(terminalSafe(firstString(resp, "message", "")))
		return nil
	}
	out["saved_at"] = resp["saved_at"]
	return cdnFinishWrite(args, account, out, "", done)
}

func cdnDestinationsVerify(args parsedArgs) error {
	if len(args.Positionals) < 2 || len(args.Positionals) > 11 {
		return cdnUsage("cdnctl cdn domains verify-route <domain> [<domain> ...] [--account <uuid>] [--format table|json]   (at most 10)")
	}
	hosts := []any{}
	for _, raw := range args.Positionals[1:] {
		host := cdnHostArg(raw)
		if !hostnamePattern.MatchString(host) {
			return errExitMessage(2, fmt.Sprintf(T("%s is not a valid domain name."), terminalSafe(host)))
		}
		hosts = append(hosts, host)
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodPost, "accounts/"+account+"/hostname_destinations/verify", map[string]any{"hosts": hosts}, T("The routes could not be checked"))
	if err != nil {
		return cdnDestinationsRefused(account, resp, err)
	}
	results := childMap(resp, "results")
	names := make([]string, 0, len(results))
	for name := range results {
		names = append(names, name)
	}
	sort.Strings(names)
	bad := 0
	table := [][]string{{T("DOMAIN"), T("RESULT"), "HTTP"}}
	for _, name := range names {
		result, _ := results[name].(map[string]any)
		state := strval(result["state"])
		sentence := terminalSafe(state)
		switch state {
		case "verified":
			sentence = T("the edge answers with the destination's content")
		case "answers":
			sentence = T("the edge answers")
		case "differs":
			sentence = T("the edge answers differently from the destination")
			bad++
		case "failed":
			sentence = T("the edge does not answer as expected")
			bad++
		case "skipped":
			sentence = T("not checked yet: DNS or the certificate is not ready")
		}
		table = append(table, []string{terminalSafe(name), sentence, cdnDash(cdnID(result["status"]))})
	}
	if jsonOut {
		if err := printJSON(resp); err != nil {
			return err
		}
	} else {
		cdnTable(table)
	}
	if bad > 0 {
		return errExit(1)
	}
	return nil
}
