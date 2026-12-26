package main

import (
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// The WAF's switches: is it on, does it block or only log, and which HTTP
// methods it lets through. cmdWaf (waf.go) dispatches status, on, off, mode and
// methods here.
//
// On/off and the methods live on the account's security presets: the API has
// one route that replaces the account's whole preset list, so every change
// reads the list, changes one name or one value and writes the list back, and
// the other presets (HSTS) stay as they are. The mode has its own route.
func init() {
	addFlags("waf", "days", "wait", "timeout", "note")
	wafSwitches["wait"] = true
}

const (
	wafStatusUsage  = "cdnctl waf status [--account <uuid>] [--format table|json]"
	wafOnUsage      = "cdnctl waf on [--account <uuid>] [--wait] [--format table|json]"
	wafOffUsage     = "cdnctl waf off --yes [--account <uuid>] [--wait] [--format table|json]"
	wafModeUsage    = "cdnctl waf mode block [--account <uuid>] [--format table|json]"
	wafDetectUsage  = "cdnctl waf mode detect [--path <path> ...] [--prefix] [--days 7|14|30] [--account <uuid>] [--format table|json]"
	wafMethodsUsage = "cdnctl waf methods list [--account <uuid>] [--format table|json]"
	wafMethodsSet   = "cdnctl waf methods set GET HEAD POST ... [--account <uuid>] [--wait] [--format table|json]"
)

// wafMethodOrder is every method the WAF can be told to let through, in the
// order the edge config is built from: a list is always sent in this order.
var wafMethodOrder = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}

// wafMethodDefault is what the WAF lets through when nothing is stored.
var wafMethodDefault = []string{"GET", "HEAD", "POST", "OPTIONS"}

// securityPresets is the account's security presets as the API answers them.
type securityPresets struct {
	Names    []string // the presets that are on: Waf, Hsts
	Methods  []string // the WAF's allowed methods; the default when none is stored
	Stored   bool     // a method list is stored (false: the default applies)
	BotCheck string   // off | risk | all
}

func (p securityPresets) has(name string) bool { return containsString(p.Names, name) }

// securityPresetsRead reads GET accounts/{uuid}/get_presets?type=security.
func securityPresetsRead(account string) (securityPresets, map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/get_presets?type=security", nil, protectHeaders())
	if err != nil {
		return securityPresets{}, nil, err
	}
	if refused, reason := protectReason(resp); refused {
		return securityPresets{}, resp, errExitMessage(1, fmt.Sprintf(T("The security settings could not be read: %s"), reason))
	}
	presets := securityPresets{BotCheck: strval(resp["challenge_mode"])}
	if list, ok := resp["presets"].([]any); ok {
		for _, name := range list {
			if text := strings.TrimSpace(strval(name)); text != "" {
				presets.Names = append(presets.Names, text)
			}
		}
	}
	if presets.BotCheck == "" {
		presets.BotCheck = "off"
	}
	waf := childMap(childMap(resp, "preset_values"), "Waf")
	if stored, ok := waf["allowed_methods"].([]any); ok {
		for _, method := range wafMethodOrder {
			for _, have := range stored {
				if strings.EqualFold(strval(have), method) {
					presets.Methods = append(presets.Methods, method)
					break
				}
			}
		}
	}
	presets.Stored = len(presets.Methods) > 0
	if !presets.Stored {
		presets.Methods = append([]string{}, wafMethodDefault...)
	}
	return presets, resp, nil
}

// securityPresetsWrite replaces the account's security presets with names. A
// preset keeps its stored value unless values names it.
func securityPresetsWrite(account string, names []string, values map[string]any) (map[string]any, error) {
	if names == nil {
		names = []string{}
	}
	body := map[string]any{"type": "security", "presets": names}
	if values != nil {
		body["preset_values"] = values
	}
	return requestJSONWithHeaders(http.MethodPost, "accounts/update_account_presets/"+account, body, protectHeaders())
}

// securityPresetSwitch turns one security preset on or off and keeps the
// others. changed is false when it already was that way (nothing is sent).
func securityPresetSwitch(account, name string, on bool) (resp map[string]any, changed bool, err error) {
	presets, _, err := securityPresetsRead(account)
	if err != nil {
		return nil, false, err
	}
	if presets.has(name) == on {
		return nil, false, nil
	}
	names := []string{}
	for _, have := range presets.Names {
		if have != name {
			names = append(names, have)
		}
	}
	if on {
		names = append(names, name)
	}
	resp, err = securityPresetsWrite(account, names, nil)
	return resp, true, err
}

// wafModeRead reads GET accounts/{uuid}/waf/mode.
func wafModeRead(account string) (map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/waf/mode", nil, protectHeaders())
	if err != nil {
		return nil, err
	}
	if refused, reason := protectReason(resp); refused {
		return resp, errExitMessage(1, fmt.Sprintf(T("The WAF mode could not be read: %s"), reason))
	}
	return resp, nil
}

// wafModeText says what the WAF does now, from the mode answer.
func wafModeText(mode map[string]any) string {
	if strval(mode["mode"]) != "detect" {
		return T("blocks")
	}
	until := protectLocalTime(strval(mode["detect_until"]))
	days, _ := wafInt(mode["days_left"])
	if paths := arrayMap(mode["paths"]); strval(mode["scope"]) == "paths" && len(paths) > 0 {
		return fmt.Sprintf(T("only logs on %d paths, until %s (%d days left); blocks everywhere else"), len(paths), until, days)
	}
	return fmt.Sprintf(T("only logs, on the whole site, until %s (%d days left)"), until, days)
}

// wafBotCheckText names a bot check mode.
func wafBotCheckText(mode string) string {
	switch mode {
	case "risk":
		return T("on for requests that look risky")
	case "all":
		return T("on for every visitor")
	}
	return T("off")
}

func wafOnOff(on bool) string {
	if on {
		return T("on")
	}
	return T("off")
}

// cmdWafStatus is `cdnctl waf status`: everything the WAF page's header says.
func cmdWafStatus(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if word := wafUnexpected(args, 1, "account", "format"); word != "" {
		return protectUsage(wafStatusUsage)
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	presets, presetsResp, err := securityPresetsRead(account)
	if err != nil {
		if format == "json" && presetsResp != nil {
			_ = printJSON(presetsResp)
			return errExit(1)
		}
		return err
	}
	mode, err := wafModeRead(account)
	if err != nil {
		if format == "json" && mode != nil {
			_ = printJSON(mode)
			return errExit(1)
		}
		return err
	}
	if format == "json" {
		return printJSON(map[string]any{
			"status":          "success",
			"account_uuid":    account,
			"on":              presets.has("Waf"),
			"mode":            mode["mode"],
			"scope":           mode["scope"],
			"paths":           mode["paths"],
			"detect_until":    mode["detect_until"],
			"days_left":       mode["days_left"],
			"route_waf":       mode["route_waf"],
			"allowed_methods": presets.Methods,
			"bot_check":       presets.BotCheck,
		})
	}

	pairs := [][2]string{{"WAF", wafOnOff(presets.has("Waf"))}}
	if presets.has("Waf") {
		pairs = append(pairs,
			[2]string{T("Mode"), wafModeText(mode)},
			[2]string{T("Allowed methods"), strings.Join(presets.Methods, ", ")},
		)
	}
	pairs = append(pairs, [2]string{T("Bot check"), wafBotCheckText(presets.BotCheck)})
	protectPairs(os.Stdout, pairs)
	if strval(mode["mode"]) == "detect" && strval(mode["scope"]) == "paths" {
		fmt.Println()
		rows := [][]string{{T("LOG-ONLY PATH"), T("MATCH")}}
		for _, entry := range arrayMap(mode["paths"]) {
			rows = append(rows, []string{terminalSafe(strval(entry["path"])), terminalSafe(strval(entry["match"]))})
		}
		protectTable(rows)
	}
	if !presets.has("Waf") {
		fmt.Fprintln(os.Stderr, T("The WAF is off: no request is checked against its rules. Turn it on with `cdnctl waf on`."))
	}
	return nil
}

// cmdWafSwitch is `cdnctl waf on` and `cdnctl waf off --yes`.
func cmdWafSwitch(args parsedArgs, on bool) error {
	usageLine := wafOnUsage
	if !on {
		usageLine = wafOffUsage
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if word := wafUnexpected(args, 1, "account", "format", "yes", "wait", "timeout"); word != "" {
		return wafUnexpectedError(word, T("usage:")+" "+usageLine)
	}
	if !on {
		if err := requireYes(args, T("turn the WAF off")); err != nil {
			return err
		}
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, changed, err := securityPresetSwitch(account, "Waf", on)
	if err != nil {
		return err
	}
	if !changed {
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "changed": false, "on": on})
		}
		if on {
			fmt.Println(T("The WAF is already on. Nothing was changed."))
		} else {
			fmt.Println(T("The WAF is already off. Nothing was changed."))
		}
		return nil
	}
	return protectSaved(resp, format, account, args, func() {
		if on {
			fmt.Println(T("WAF turned on: requests are checked against its rules and attacks are blocked."))
		} else {
			fmt.Println(T("WAF turned off: no request is checked against its rules. Block lists, the rate limit and the bot check keep working."))
		}
	})
}

// cmdWafMode is `cdnctl waf mode block` and `cdnctl waf mode detect`.
func cmdWafMode(args parsedArgs) error {
	usageError := func() error { return protectUsage(wafModeUsage, wafDetectUsage) }
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return usageError()
	}
	mode := args.Positionals[1]
	body := map[string]any{"mode": mode}
	switch mode {
	case "block":
		if word := wafUnexpected(args, 2, "account", "format"); word != "" {
			return wafUnexpectedError(word, T("usage:")+" "+wafModeUsage)
		}
	case "detect":
		if word := wafUnexpected(args, 2, "account", "format", "path", "prefix", "days"); word != "" {
			return wafUnexpectedError(word, T("usage:")+" "+wafDetectUsage)
		}
		days, err := protectInt(args, "days", 30)
		if err != nil {
			return err
		}
		if days != 7 && days != 14 && days != 30 {
			return errExitMessage(2, T("--days must be 7, 14 or 30"))
		}
		body["days"] = days
		paths := protectValues(args, "path")
		if len(paths) == 0 {
			if args.Bools["prefix"] {
				return errExitMessage(2, T("--prefix needs at least one --path; without --path the whole site is set to log only."))
			}
			body["scope"] = "site"
		} else {
			match := "exact"
			if args.Bools["prefix"] {
				match = "prefix"
			}
			entries := make([]map[string]any, 0, len(paths))
			for _, path := range paths {
				entries = append(entries, map[string]any{"path": path, "match": match})
			}
			body["scope"] = "paths"
			body["paths"] = entries
		}
	default:
		return usageError()
	}

	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPut, "accounts/"+account+"/waf/mode", body, protectHeaders())
	if err != nil {
		return err
	}
	if done, err := protectEnd(resp, format, T("The WAF mode was not changed: %s")); done {
		return err
	}
	state := childMap(resp, "mode")
	detect := strval(state["mode"]) == "detect"
	until := protectLocalTime(strval(state["detect_until"]))
	daysLeft, _ := wafInt(state["days_left"])
	switch paths := arrayMap(state["paths"]); {
	case !detect:
		fmt.Println(T("The WAF blocks: a request that matches its rules is stopped."))
	case strval(state["scope"]) == "paths" && len(paths) > 0:
		fmt.Printf(T("The WAF only logs on these %d paths until %s (%d days left); it blocks everywhere else.")+"\n", len(paths), until, daysLeft)
		for _, entry := range paths {
			fmt.Printf("  %s  (%s)\n", terminalSafe(strval(entry["path"])), terminalSafe(strval(entry["match"])))
		}
	default:
		fmt.Printf(T("The WAF only logs on the whole site until %s (%d days left).")+"\n", until, daysLeft)
	}
	if detect {
		fmt.Println(T("While it only logs, attacks its rules match are not stopped; block lists, the rate limit and the bot check keep blocking. It goes back to blocking by itself at the end; `cdnctl waf mode block` ends it now."))
	}
	if deployed, _ := resp["deployed"].(bool); deployed {
		fmt.Println(T("The edges apply it within 1-2 minutes."))
	} else {
		fmt.Println(T("Nothing changed at the edge: the setting already had this value."))
	}
	return nil
}

// cmdWafMethods is `cdnctl waf methods list` and `cdnctl waf methods set ...`.
func cmdWafMethods(args parsedArgs) error {
	usageError := func() error { return protectUsage(wafMethodsUsage, wafMethodsSet) }
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return usageError()
	}
	switch args.Positionals[1] {
	case "list":
		if word := wafUnexpected(args, 2, "account", "format"); word != "" {
			return usageError()
		}
		account, err := resolveAccountE(args)
		if err != nil {
			return err
		}
		presets, resp, err := securityPresetsRead(account)
		if err != nil {
			if format == "json" && resp != nil {
				_ = printJSON(resp)
				return errExit(1)
			}
			return err
		}
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "waf_on": presets.has("Waf"), "allowed_methods": presets.Methods, "default": !presets.Stored})
		}
		for _, method := range presets.Methods {
			fmt.Println(method)
		}
		switch {
		case !presets.has("Waf"):
			fmt.Fprintln(os.Stderr, T("The WAF is off, so no method is refused. These apply once it is on (`cdnctl waf on`)."))
		case !presets.Stored:
			fmt.Fprintln(os.Stderr, T("This is the default list. A request with any other method is refused by the WAF."))
		default:
			fmt.Fprintln(os.Stderr, T("A request with any other method is refused by the WAF."))
		}
		return nil
	case "set":
	default:
		return usageError()
	}

	if word := wafUnexpected(args, 99, "account", "format", "wait", "timeout"); word != "" {
		return wafUnexpectedError(word, T("usage:")+" "+wafMethodsSet)
	}
	asked := map[string]bool{}
	for _, word := range args.Positionals[2:] {
		for _, method := range strings.Split(word, ",") {
			method = strings.ToUpper(strings.TrimSpace(method))
			if method == "" {
				continue
			}
			if !containsString(wafMethodOrder, method) {
				return errExitMessage(2, fmt.Sprintf(T("%s is not a method the WAF can allow. Choose from: %s"), terminalSafe(method), strings.Join(wafMethodOrder, " ")))
			}
			asked[method] = true
		}
	}
	if len(asked) == 0 {
		return usageError()
	}
	if !asked["GET"] {
		return errExitMessage(2, T("GET must be on the list: a site that refuses GET is a site that is down. Nothing was changed."))
	}
	methods := []string{}
	for _, method := range wafMethodOrder {
		if asked[method] {
			methods = append(methods, method)
		}
	}

	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	presets, _, err := securityPresetsRead(account)
	if err != nil {
		return err
	}
	if !presets.has("Waf") {
		return errExitMessage(1, T("The WAF is off on this account, so there is nothing to set the methods on. Turn it on first: `cdnctl waf on`"))
	}
	// The default list is stored as "no list", as the panel stores it.
	send := methods
	if strings.Join(methods, " ") == strings.Join(wafMethodDefault, " ") {
		send = []string{}
	}
	resp, err := securityPresetsWrite(account, presets.Names, map[string]any{"Waf": map[string]any{"allowed_methods": send}})
	if err != nil {
		return err
	}
	return protectSaved(resp, format, account, args, func() {
		fmt.Printf(T("The WAF now allows: %s. A request with any other method is refused.")+"\n", strings.Join(methods, ", "))
	})
}

// wafRuleIDPattern is a WAF rule id as `waf logs` and `waf insights` print it.
var wafRuleIDPattern = regexp.MustCompile(`^[0-9]{1,9}$`)

// cmdWafExclusionsAdd is `cdnctl waf exclusions add`: an exception written by
// hand, as the panel's "Add exception" form takes one, for when there is no
// blocked request to start from (`cdnctl waf exempt <ref>` starts from one).
// --dry-run asks the API what it would cover and adds nothing. An exception
// that switches the rule off for the whole site is added only with --yes.
func cmdWafExclusionsAdd(args parsedArgs) error {
	if word := wafUnexpected(args, 2, "account", "format", "rule", "path", "prefix", "field", "note", "dry_run", "yes"); word != "" {
		return wafUnexpectedError(word, wafExclusionsUsage)
	}
	format := option(args, "format", "table")
	rule, path := strings.TrimSpace(option(args, "rule", "")), strings.TrimSpace(option(args, "path", ""))
	if (format != "table" && format != "json") || path == "" || path == "true" {
		return errExitMessage(2, wafExclusionsUsage)
	}
	if !wafRuleIDPattern.MatchString(rule) {
		return errExitMessage(2, T("--rule is needed: the id of the rule to exempt, a number such as 942100. `cdnctl waf insights` and `cdnctl waf logs` show the rules that block."))
	}
	// A switch given a value is refused: whoever typed --dry-run=no must not
	// get a real exception, nor --yes=no a confirmation.
	for _, key := range []string{"dry_run", "yes", "prefix"} {
		if _, set := args.Options[key]; set && !args.Bools[key] {
			return errExitMessage(2, wafExclusionsUsage)
		}
	}
	field := option(args, "field", "")
	if field == "true" {
		return errExitMessage(2, T("--field needs a value: one request field such as ARGS:content, or \"\" for every field. Windows PowerShell 5.1 drops an empty argument: there, write --field= instead."))
	}
	note := option(args, "note", "")
	if note == "true" {
		note = ""
	}
	exemption := wafExemption{Rule: rule, Path: path, Match: "exact", Target: strings.TrimSpace(field)}
	if args.Bools["prefix"] {
		exemption.Match = "prefix"
	}

	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	if args.Bools["dry_run"] {
		return previewWafExemption(account, exemption, format)
	}
	if wafWholeSite(exemption) && !args.Bools["yes"] {
		return errExitMessage(2, fmt.Sprintf(T("This exception would switch rule %s off for the whole site: every path and every field. Add --yes to confirm, as the panel asks you to tick its confirmation; --dry-run shows what it would cover."), exemption.Rule))
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "accounts/"+account+"/waf/exclusions", map[string]any{
		"rule":   exemption.Rule,
		"path":   exemption.Path,
		"match":  exemption.Match,
		"target": exemption.Target,
		"note":   note,
	}, protectHeaders())
	if err != nil {
		return err
	}
	failed := httpStatusOf(resp) >= 400 || strval(resp["status"]) != "success"
	if format == "json" {
		if err := printJSON(resp); err != nil {
			return err
		}
		if failed {
			return errExit(1)
		}
		return nil
	}
	if failed {
		return wafAPIError(resp)
	}
	exclusion := childMap(resp, "exclusion")
	id := wafNumber(exclusion["id"])
	if deployed, _ := resp["deployed"].(bool); deployed {
		fmt.Printf(T("Added WAF exception %s. The edges apply it within 1-2 minutes.")+"\n", id)
	} else {
		fmt.Printf(T("This exception already exists (id %s); nothing changed.")+"\n", id)
	}
	renderWafExclusion(os.Stdout, exclusion)
	fmt.Printf(T("To remove it: `cdnctl waf exclusions rm %s --yes`")+"\n", id)
	return nil
}
