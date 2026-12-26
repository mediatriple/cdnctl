package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// cmdCdn groups the CDN account settings that are not files or purges: the
// delivery rules here, and the subcommands that register themselves from
// their own files (status, publish, domains, redirects, ssl, origin, ...).
func cmdCdn(args parsedArgs) error {
	if len(args.Positionals) == 0 {
		return commandUsage("cdn", args)
	}

	switch args.Positionals[0] {
	case "advanced-rules":
		return cmdAdvancedRules(parsedArgs{
			Positionals: args.Positionals[1:],
			Options:     args.Options,
			Bools:       args.Bools,
			Multi:       args.Multi,
		})
	default:
		// A subcommand that lives in its own file (registry.go).
		if registered, ok := cdnSubcommands[args.Positionals[0]]; ok {
			return registered(parsedArgs{
				Positionals: args.Positionals[1:],
				Options:     args.Options,
				Bools:       args.Bools,
				Multi:       args.Multi,
			})
		}
		return commandUsage("cdn", args)
	}
}

const cdnRulesUsage = "cdnctl cdn advanced-rules list|show|create|update|delete|validate|options ... (see cdnctl help cdn advanced-rules)"

func init() {
	addFlags("cdn", "id", "out", "file", "format")
	addSwitches("cdn", "confirm_uncovered")
}

// cmdAdvancedRules is `cdnctl cdn advanced-rules`: the account's delivery rules
// (the panel's Delivery rules page).
//
//	list      GET  /api/advanced_managements/{uuid}
//	show      GET  /api/advanced_managements/{uuid}/{id}/edit   (the rule file form), else the stored row
//	validate  POST /api/advanced_managements/{uuid}/validate
//	create    POST .../validate, then POST .../store
//	update    POST .../validate {id}, then POST .../{id}/update  (+ confirm_uncovered)
//	delete    GET  /api/advanced_managements/{uuid}/{id}/destroy (+ confirm_uncovered)
//	options   GET  .../get_server_domain_names, .../get_container_apps_for_origin, .../get_presets
func cmdAdvancedRules(args parsedArgs) error {
	action := "list"
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}

	switch action {
	case "list":
		return cdnRulesList(args)
	case "show":
		return cdnRulesShow(args)
	case "validate":
		return cmdAdvancedRulesValidate(args, "validate")
	case "create":
		return cmdAdvancedRulesValidate(args, "create")
	case "update":
		return cmdAdvancedRulesValidate(args, "update")
	case "delete":
		return cdnRulesDelete(args)
	case "options":
		return cdnRulesOptions(args)
	default:
		return cdnUsage(cdnRulesUsage)
	}
}

// cdnStringList reads a list the API stores as JSON text ("[\"a\",\"b\"]") or
// sends as an array.
func cdnStringList(value any) []string {
	switch v := value.(type) {
	case []any:
		return toStringSlice(v)
	case string:
		var decoded []any
		if json.Unmarshal([]byte(v), &decoded) == nil {
			return toStringSlice(decoded)
		}
		if strings.TrimSpace(v) != "" {
			return []string{v}
		}
	}
	return nil
}

// cdnRulesWantJSON decides the list's form. This command printed JSON before
// it had a table: a pipe or a redirect still gets JSON unless --format says
// otherwise, so a script that reads it keeps working.
func cdnRulesWantJSON(args parsedArgs) (bool, error) {
	if _, given := args.Options["format"]; given {
		return cdnJSONOut(args)
	}
	info, err := os.Stdout.Stat()
	return err != nil || (info.Mode()&os.ModeCharDevice) == 0, nil
}

func cdnRulesList(args parsedArgs) error {
	jsonOut, err := cdnRulesWantJSON(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodGet, "advanced_managements/"+account, nil, T("The delivery rules could not be read"))
	if err != nil {
		return err
	}
	cdnHideRuleSecrets(resp)
	if jsonOut {
		return printJSON(resp)
	}
	rules := arrayMap(resp["advanced_managements"])
	if len(rules) == 0 {
		fmt.Println(T("This account has no delivery rules. A domain gets its default rule when it is added and verified."))
		return nil
	}
	table := [][]string{{"ID", T("DOMAINS"), T("PATH"), T("TYPE")}}
	for _, rule := range rules {
		table = append(table, []string{
			cdnID(rule["id"]),
			cdnDash(strings.Join(cdnStringList(rule["server_domain_names"]), ",")),
			cdnDash(strval(rule["path_regex"])),
			cdnDash(strings.Join(cdnStringList(rule["type"]), ",")),
		})
	}
	cdnTable(table)
	return nil
}

// cdnRuleSecretMark is what the API's rule file puts where a stored secret is.
// Sent back with an update it keeps what is stored.
const cdnRuleSecretMark = "(set)"

// cdnHideRuleSecrets puts the mark where the rules list answers a rule's
// signed-URL secret in clear (the panel's editor reads it there). A terminal's
// scrollback, a script's log and an assistant's context are no place for it.
func cdnHideRuleSecrets(resp map[string]any) {
	for _, rule := range arrayMap(resp["advanced_managements"]) {
		if strval(rule["expiration_password"]) != "" {
			rule["expiration_password"] = cdnRuleSecretMark
		}
	}
}

// cdnRuleFileSecrets lists the places of a rule file that hold the mark.
func cdnRuleFileSecrets(rule map[string]any) []string {
	var held []string
	if strval(rule["expirationPassword"]) == cdnRuleSecretMark {
		held = append(held, "expirationPassword")
	}
	if strval(childMap(rule, "basic_auth")["password"]) == cdnRuleSecretMark {
		held = append(held, "basic_auth.password")
	}
	if text, ok := rule["proxy_origin_headers"].(string); ok {
		for _, line := range strings.Split(text, "\n") {
			if cdnHeaderHeld(line) {
				held = append(held, "proxy_origin_headers")
				break
			}
		}
	}
	return held
}

// cdnRuleID reads --id: the rule's number from the list.
func cdnRuleID(args parsedArgs) (string, error) {
	id := option(args, "id", "")
	if !cdnDigits.MatchString(id) {
		return "", errExitMessage(2, T("--id is required: the rule's ID, from `cdnctl cdn advanced-rules list`."))
	}
	return id, nil
}

// cdnRulesShow prints one rule as JSON. The API's rule file form (what create
// and update take) is asked for first; an installation that does not offer it
// yet gets the rule as it is stored, with a note that says so.
func cdnRulesShow(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn advanced-rules show --id <id> [--out rule.json] [--account <uuid>]")
	}
	id, err := cdnRuleID(args)
	if err != nil {
		return err
	}
	out := option(args, "out", "")
	if out == "true" {
		return errExitMessage(2, T("--out takes a file name, e.g. --out rule.json"))
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}

	var rule map[string]any
	var masked []string
	fileForm, redirect := false, false
	if resp, reqErr := requestJSONWithHeaders(http.MethodGet, "advanced_managements/"+account+"/"+id+"/edit", nil, map[string]string{"Accept-Language": resolveLang()}); reqErr == nil {
		if refused, _ := apiRefused(resp); !refused {
			if candidate := childMap(resp, "rule"); candidate != nil {
				rule, fileForm = candidate, true
				masked = toStringSlice(resp["masked"])
				redirect = strval(resp["rule_type"]) == "redirect"
			}
		} else if code := firstString(resp, "error_code", "code", ""); code == "rule_not_found" {
			// The API's own answer: no such rule on this account (or a rule the
			// system keeps for itself). The stored rows are not searched for it.
			return errExitMessage(1, fmt.Sprintf(T("No rule with ID %s on this account. See its rules with `cdnctl cdn advanced-rules list`."), id))
		} else if code != "" || httpStatusOf(resp) == http.StatusUnauthorized || httpStatusOf(resp) == http.StatusForbidden {
			return cdnRefusal(T("The delivery rules could not be read"), resp)
		}
	}
	if rule == nil {
		// An installation without the rule file route: the stored row.
		resp, err := cdnCall(http.MethodGet, "advanced_managements/"+account, nil, T("The delivery rules could not be read"))
		if err != nil {
			return err
		}
		cdnHideRuleSecrets(resp)
		for _, candidate := range arrayMap(resp["advanced_managements"]) {
			if cdnID(candidate["id"]) == id {
				rule = candidate
			}
		}
		if rule == nil {
			return errExitMessage(1, fmt.Sprintf(T("No rule with ID %s on this account. See its rules with `cdnctl cdn advanced-rules list`."), id))
		}
	}

	if out != "" {
		data, err := marshalIndentNoHTMLEscape(rule)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, append(data, '\n'), 0o600); err != nil {
			return fmt.Errorf(T("cannot write %s: %w"), out, err)
		}
		fmt.Fprintf(os.Stderr, T("Rule %s written to %s.")+"\n", id, out)
	} else if err := printJSON(rule); err != nil {
		return err
	}
	if fileForm {
		if len(masked) == 0 {
			masked = cdnRuleFileSecrets(rule)
		}
		if len(masked) > 0 {
			fmt.Fprintf(os.Stderr, T("The rule's secrets are not in this output: %s reads \"(set)\". Leave it as it is and update keeps what is stored; write a new value to replace it.")+"\n", terminalSafe(strings.Join(masked, ", ")))
		}
		if redirect {
			fmt.Fprintln(os.Stderr, T("This rule is a redirect: change it with `cdnctl cdn redirects update`."))
		} else {
			fmt.Fprintf(os.Stderr, T("Change what you need and send it back with: cdnctl cdn advanced-rules update --id %s --file <file>")+"\n", id)
		}
	} else {
		fmt.Fprintln(os.Stderr, T("Note: this is the rule as it is stored (its lists are JSON text). It is not the rule file that create and update take; this installation does not offer that form yet."))
	}
	return nil
}

// cmdAdvancedRulesValidate answers "would this rule be accepted?" without writing it.
//
// A cache rule is the setting where being wrong is both expensive and quiet: a path
// regex that matches too much, or a query mode that drops part of the cache key, does
// not error — it serves the wrong thing until someone notices. The server runs the same
// validation the save runs, so a pass here means the save will not be rejected.
// create and update run the same path as validate and then save. Sharing the code is
// the point: a rule that validates and is then rejected by the save would make the dry
// run worthless, so there is only one way for a rule to reach the server.
func cmdAdvancedRulesValidate(args parsedArgs, verb string) error {
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}

	id := ""
	usage := "cdnctl cdn advanced-rules " + verb + " --account <uuid> --file rule.json"
	if verb == "update" {
		usage = "cdnctl cdn advanced-rules update --id <id> --file rule.json [--confirm-uncovered] [--wait] [--account <uuid>]"
	}
	file := option(args, "file", "")
	if file == "" || file == "true" {
		return cdnUsage(usage)
	}
	if verb == "update" || (verb == "validate" && option(args, "id", "") != "") {
		// With an id the dry run is that of an update: the rule being edited is
		// not its own path collision and its stored secrets pass unchanged.
		if id, err = cdnRuleID(args); err != nil {
			return err
		}
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf(T("cannot read %s: %w"), file, err)
	}

	var rule map[string]any
	if err := json.Unmarshal(data, &rule); err != nil {
		// A JSON error here is the most common failure and the least helpful when it
		// arrives as a server-side validation message about missing fields.
		return errExitMessage(2, fmt.Sprintf(T("%s is not valid JSON: %v"), file, err))
	}

	if id == "" {
		// A new rule has nothing stored behind the mark of another rule's file.
		if held := cdnRuleFileSecrets(rule); len(held) > 0 {
			return errExitMessage(2, fmt.Sprintf(T("%s holds \"(set)\" in %s: that stands for a secret of the rule the file was read from, and a new rule has none. Write the secret itself there, or remove the entry, and run the command again."), file, strings.Join(held, ", ")))
		}
	}

	if id != "" {
		if err := cdnRestoreRuleHeaders(account, id, rule); err != nil {
			return err
		}
	}

	// Always validate first, even when saving: the store endpoint reports the same
	// problems, but only one at a time, and a rule usually has more than one.
	check := rule
	if id != "" {
		check = map[string]any{}
		for key, value := range rule {
			check[key] = value
		}
		check["id"] = cdnIDValue(id)
	}
	headers := map[string]string{"Accept-Language": resolveLang()}
	resp, err := requestJSONWithHeaders(http.MethodPost, "advanced_managements/"+account+"/validate", check, headers)
	if err != nil {
		return err
	}

	valid, answered := resp["valid"].(bool)
	if !answered {
		// Not a verdict on the rule: the session, the role, the account.
		if refused, _ := apiRefused(resp); refused {
			return cdnRefusal(T("The rule could not be checked"), resp)
		}
	}
	if !valid {
		// Non-zero: a pipeline that validates before deploying has to be able to stop.
		// The fields say what is wrong; the message above them is only "the data is invalid".
		reason := "  " + terminalSafe(firstString(resp, "message", T("unexpected response from the API")))
		if fields, ok := resp["errors"].(map[string]any); ok && len(fields) > 0 {
			_, reason = apiRefused(map[string]any{"status": "error", "errors": fields})
		}
		return errExitMessage(1, T("Rule was rejected:")+"\n"+reason)
	}
	if verb == "validate" {
		fmt.Fprintln(os.Stderr, T("Rule is valid: the save would be accepted."))
		return nil
	}

	route, what := "advanced_managements/"+account+"/store", T("Rule was not saved")
	if verb == "update" {
		route = "advanced_managements/" + account + "/" + id + "/update"
	}
	saved, err := requestJSONWithHeaders(http.MethodPost, route, rule, headers)
	if err != nil {
		return err
	}
	// A change that would leave a domain with no rule is saved only with the token
	// of the list the API answered: the owner sees the names first.
	if strval(saved["status"]) == "confirm" {
		if !args.Bools["confirm_uncovered"] {
			return cdnUncoveredRefusal(T("Not saved: with this change no rule would serve these domains any more."), saved)
		}
		confirmed := map[string]any{}
		for key, value := range rule {
			confirmed[key] = value
		}
		confirmed["confirm_uncovered"] = saved["confirm_token"]
		if saved, err = requestJSONWithHeaders(http.MethodPost, route, confirmed, headers); err != nil {
			return err
		}
	}
	// HTTP 500 with saved: true is a rule that IS stored and whose publish did
	// not start (a paused account, or the pipeline): the receipt says which.
	if stored, _ := saved["saved"].(bool); !stored {
		if refused, _ := apiRefused(saved); refused {
			return cdnRefusal(what, saved)
		}
	}
	delete(saved, "_http_status")
	done := T("Rule saved.")
	if stored := childMap(saved, "advanced_management"); stored != nil {
		// The answer carries the whole stored row; the id is what the caller needs.
		saved["advanced_management"] = map[string]any{"id": stored["id"]}
		done = fmt.Sprintf(T("Rule %s saved."), cdnID(stored["id"]))
	}
	if strval(saved["status"]) != "success" {
		saved["status"] = "success" // stored: what became of the publish is in deploy
	}
	return cdnFinishWrite(args, account, saved, "", done)
}

// cdnUncoveredRefusal is the exit (1) of a change the API wants confirmed: the
// domains that would lose their last rule, and the flag that confirms it.
func cdnUncoveredRefusal(what string, resp map[string]any) error {
	lines := []string{what}
	for _, loss := range arrayMap(resp["uncovered"]) {
		line := "  " + terminalSafe(strval(loss["host"]))
		if protocols := cdnStringList(loss["protocols"]); len(protocols) > 0 {
			line += " (" + terminalSafe(strings.Join(protocols, ", ")) + ")"
		}
		lines = append(lines, line)
	}
	lines = append(lines, T("To go ahead anyway, run the command again with --confirm-uncovered."))
	return errExitMessage(1, strings.Join(lines, "\n"))
}

func cdnRulesDelete(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn advanced-rules delete --id <id> --yes [--confirm-uncovered] [--wait] [--account <uuid>]")
	}
	id, err := cdnRuleID(args)
	if err != nil {
		return err
	}
	if err := requireYes(args, T("delete a delivery rule")); err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	headers := map[string]string{"Accept-Language": resolveLang()}
	route := "advanced_managements/" + account + "/" + id + "/destroy"
	resp, err := requestJSONWithHeaders(http.MethodGet, route, nil, headers)
	if err != nil {
		return err
	}
	if strval(resp["status"]) == "confirm" {
		if !args.Bools["confirm_uncovered"] {
			return cdnUncoveredRefusal(T("Not deleted: this is the last rule that serves these domains."), resp)
		}
		resp, err = requestJSONWithHeaders(http.MethodGet, route+"?confirm_uncovered="+url.QueryEscape(strval(resp["confirm_token"])), nil, headers)
		if err != nil {
			return err
		}
	}
	if refused, _ := apiRefused(resp); refused {
		return cdnRefusal(T("The rule was not deleted"), resp)
	}
	delete(resp, "_http_status")
	return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(T("Rule %s deleted."), id))
}

// cdnRulesOptions prints what a rule file may name: the account's domains, the
// apps usable as an origin, and the presets.
func cdnRulesOptions(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn advanced-rules options [--account <uuid>] [--format table|json]")
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	base := "advanced_managements/" + account
	what := T("The rule options could not be read")
	domains, err := cdnCall(http.MethodGet, base+"/get_server_domain_names", nil, what)
	if err != nil {
		return err
	}
	apps, err := cdnCall(http.MethodGet, base+"/get_container_apps_for_origin", nil, what)
	if err != nil {
		return err
	}
	cache, err := cdnCall(http.MethodGet, base+"/get_presets?type=cache", nil, what)
	if err != nil {
		return err
	}
	security, err := cdnCall(http.MethodGet, base+"/get_presets?type=security", nil, what)
	if err != nil {
		return err
	}

	names := []any{}
	for _, row := range arrayMap(domains["cnames"]) {
		names = append(names, strval(row["domain"]))
	}
	appRows := []any{}
	for _, app := range arrayMap(apps["apps"]) {
		appRows = append(appRows, map[string]any{"uuid": app["uuid"], "name": app["name"], "status": app["status"]})
	}
	result := map[string]any{
		"server_domain_names":       names,
		"origin_container_app_uuid": appRows,
		"cache_presets":             cdnPresetNames(cache["presets"]),
		"security_presets":          cdnPresetNames(security["presets"]),
	}
	if jsonOut {
		return printJSON(result)
	}
	list := func(values []any) string {
		if len(values) == 0 {
			return T("(none)")
		}
		parts := make([]string, 0, len(values))
		for _, value := range values {
			parts = append(parts, terminalSafe(strval(value)))
		}
		return strings.Join(parts, ", ")
	}
	fmt.Println(T("What a rule file can name on this account:"))
	fmt.Printf("  server_domain_names:        %s\n", list(names))
	appList := T("(none)")
	if len(appRows) > 0 {
		parts := make([]string, 0, len(appRows))
		for _, app := range arrayMap(apps["apps"]) {
			parts = append(parts, terminalSafe(strval(app["uuid"]))+" ("+terminalSafe(strval(app["name"]))+")")
		}
		appList = strings.Join(parts, ", ")
	}
	fmt.Printf("  origin_container_app_uuid:  %s\n", appList)
	fmt.Printf("  cache_presets:              %s\n", list(result["cache_presets"].([]any)))
	fmt.Printf("  security_presets:           %s\n", list(result["security_presets"].([]any)))
	return nil
}

// cdnPresetNames reads the preset names: the API sends a list, or an object
// keyed by position when the list has gaps.
func cdnPresetNames(value any) []any {
	switch v := value.(type) {
	case []any:
		return v
	case map[string]any:
		out := make([]any, 0, len(v))
		for _, name := range v {
			out = append(out, name)
		}
		return out
	}
	return []any{}
}

func toStringSlice(v any) []string {
	switch value := v.(type) {
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			out = append(out, strval(item))
		}
		return out
	case string:
		return []string{value}
	default:
		return []string{strval(v)}
	}
}
