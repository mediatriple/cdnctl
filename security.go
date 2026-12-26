package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// cdnctl security: the account's protection that is not the WAF's rules: the
// block lists (IP addresses, countries, networks), the rate limit and HSTS.
// `show` is the one-screen answer to "what protects this site right now".
//
// Only what the edge applies account-wide has a command. An account-wide IP
// allow list, hotlink list and signed-URL switch exist as stored values, but
// the edge has never applied them (the panel says so and offers only to remove
// them): those protections are set on a delivery rule. `show` names such a
// stored value so nobody takes it for protection.
func init() {
	registerCommand("security", cmdSecurity)
	addFlags("security", "account", "format", "requests", "timeout")
	addSwitches("security", "yes", "wait")
}

var securityUsageLines = []string{
	"cdnctl security show [--account <uuid>] [--format table|json]",
	"cdnctl security rate-limit set --requests <per-second> [--wait]",
	"cdnctl security rate-limit off [--wait]",
	"cdnctl security ip list",
	"cdnctl security ip block <ip|cidr> ... [--wait]",
	"cdnctl security ip unblock <ip|cidr> ... [--wait]",
	"cdnctl security ip clear --yes",
	"cdnctl security country list",
	"cdnctl security country block <code> ... [--wait]",
	"cdnctl security country unblock <code> ... [--wait]",
	"cdnctl security country clear --yes",
	"cdnctl security asn list",
	"cdnctl security asn block <number> ... [--wait]",
	"cdnctl security asn unblock <number> ... [--wait]",
	"cdnctl security asn clear --yes",
	"cdnctl security hsts (on|off) [--wait]",
}

func securityUsage() error { return protectUsage(securityUsageLines...) }

func cmdSecurity(args parsedArgs) error {
	if len(args.Positionals) == 0 {
		return securityUsage()
	}
	switch args.Positionals[0] {
	case "show":
		return securityShow(args)
	case "rate-limit":
		return securityRateLimit(args)
	case "ip", "country", "asn":
		return securityBlockList(args, securityLists[args.Positionals[0]])
	case "hsts":
		return securityHsts(args)
	}
	return securityUsage()
}

// securityList is one block list of the account: where it is read and written,
// and how one entry is checked before anything is sent.
type securityList struct {
	readPath, readKey   string
	writePath, writeKey string
	numeric             bool // entries are sent as numbers
	clean               func(string) (string, error)
}

var securityLists = map[string]securityList{
	"ip":      {"ip_list", "ip_lists", "ip_list_update", "ips", false, securityCleanIP},
	"country": {"country_blacklist", "country_lists", "country_blacklist_update", "country_codes", false, securityCleanCountry},
	"asn":     {"asn_blacklist", "asn_lists", "asn_blacklist_update", "asns", true, securityCleanASN},
}

func securityCleanIP(value string) (string, error) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err == nil {
			return value, nil
		}
	} else if net.ParseIP(value) != nil {
		return value, nil
	}
	return "", errExitMessage(2, fmt.Sprintf(T("%s is not an IP address or a range such as 198.51.100.0/24. Nothing was changed."), terminalSafe(value)))
}

// securityWideRange stops a range that shuts most visitors out: every address
// of a family (/0) is refused, and one wider than a /8 (IPv6: /16) needs --yes.
// A mistyped prefix length is all it takes to write one.
func securityWideRange(args parsedArgs, value string) error {
	_, network, err := net.ParseCIDR(value)
	if err != nil {
		return nil // one address
	}
	ones, bits := network.Mask.Size()
	widest := 8
	if bits == 128 {
		widest = 16
	}
	switch {
	case ones == 0:
		return errExitMessage(2, fmt.Sprintf(T("%s is every address there is: blocking it would answer 403 to all visitors. Nothing was changed."), terminalSafe(value)))
	case ones < widest && !args.Bools["yes"]:
		return errExitMessage(2, fmt.Sprintf(T("%s is a very wide range: many of your visitors may be in it, and each would get 403. If you mean it, run the command again with --yes. Nothing was changed."), terminalSafe(value)))
	}
	return nil
}

var securityCountryPattern = regexp.MustCompile(`^[A-Za-z]{2}$`)

func securityCleanCountry(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !securityCountryPattern.MatchString(value) {
		return "", errExitMessage(2, fmt.Sprintf(T("%s is not a country code. Use the two-letter code, such as TR, DE or US. Nothing was changed."), terminalSafe(value)))
	}
	return strings.ToUpper(value), nil
}

func securityCleanASN(value string) (string, error) {
	text := strings.TrimSpace(value)
	if len(text) > 2 && strings.EqualFold(text[:2], "AS") {
		text = text[2:]
	}
	number, err := strconv.ParseUint(text, 10, 32)
	if err != nil || number == 0 {
		return "", errExitMessage(2, fmt.Sprintf(T("%s is not a network number (ASN). Use the number, such as 64500 or AS64500. Nothing was changed."), terminalSafe(value)))
	}
	return strconv.FormatUint(number, 10), nil
}

// securityListRead reads a block list: GET accounts/{uuid}/<readPath>, the
// blacklist of the answer. An ASN arrives as a number and is kept as its digits.
func securityListRead(account string, list securityList) ([]string, map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/"+list.readPath, nil, protectHeaders())
	if err != nil {
		return nil, nil, err
	}
	if refused, reason := protectReason(resp); refused {
		return nil, resp, errExitMessage(1, fmt.Sprintf(T("The block list could not be read: %s"), reason))
	}
	entries := []string{}
	if raw, ok := childMap(resp, list.readKey)["blacklist"].([]any); ok {
		for _, item := range raw {
			text := strings.TrimSpace(wafNumber(item))
			if text != "" && !containsString(entries, text) {
				entries = append(entries, text)
			}
		}
	}
	return entries, resp, nil
}

// securityListWrite replaces the block list with entries. The API replaces the
// whole list, which is why every change reads it first.
func securityListWrite(account string, list securityList, entries []string) (map[string]any, error) {
	var payload any = entries
	if list.numeric {
		numbers := make([]uint64, 0, len(entries))
		for _, entry := range entries {
			if number, err := strconv.ParseUint(entry, 10, 32); err == nil {
				numbers = append(numbers, number)
			}
		}
		payload = numbers
	}
	return requestJSONWithHeaders(http.MethodPost, "accounts/"+account+"/"+list.writePath,
		map[string]any{"listType": "blacklist", list.writeKey: payload}, protectHeaders())
}

// securityBlockList is list, block, unblock and clear for one of the lists.
func securityBlockList(args parsedArgs, list securityList) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return securityUsage()
	}
	action := args.Positionals[1]
	var values []string
	switch action {
	case "list", "clear":
		if len(args.Positionals) > 2 {
			return securityUsage()
		}
	case "block", "unblock":
		for _, word := range args.Positionals[2:] {
			for _, part := range strings.Split(word, ",") {
				if strings.TrimSpace(part) == "" {
					continue
				}
				value, err := list.clean(part)
				if err != nil {
					return err
				}
				if !containsString(values, value) {
					values = append(values, value)
				}
			}
		}
		if len(values) == 0 {
			return securityUsage()
		}
	default:
		return securityUsage()
	}
	if action == "block" && args.Positionals[0] == "ip" {
		for _, value := range values {
			if err := securityWideRange(args, value); err != nil {
				return err
			}
		}
	}
	if action == "clear" {
		if err := requireYes(args, T("empty the block list")); err != nil {
			return err
		}
	}

	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	current, resp, err := securityListRead(account, list)
	if err != nil {
		if format == "json" && resp != nil {
			_ = printJSON(resp)
			return errExit(1)
		}
		return err
	}

	if action == "list" {
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "blocked": current})
		}
		for _, entry := range current {
			fmt.Println(terminalSafe(entry))
		}
		if len(current) == 0 {
			fmt.Fprintln(os.Stderr, T("The block list is empty."))
		} else {
			fmt.Fprintf(os.Stderr, T("%d entries on the block list. A request from any of them gets 403 Forbidden.")+"\n", len(current))
		}
		return nil
	}

	var next, changed, untouched []string
	switch action {
	case "block":
		next = append(next, current...)
		for _, value := range values {
			if containsString(current, value) {
				untouched = append(untouched, value)
			} else {
				next = append(next, value)
				changed = append(changed, value)
			}
		}
	case "unblock":
		for _, entry := range current {
			if containsString(values, entry) {
				changed = append(changed, entry)
			} else {
				next = append(next, entry)
			}
		}
		for _, value := range values {
			if !containsString(current, value) {
				untouched = append(untouched, value)
			}
		}
	case "clear":
		changed = current
	}

	say := func() {
		switch {
		case action == "block" && len(changed) > 0:
			fmt.Printf(T("Blocked: %s")+"\n", strings.Join(changed, ", "))
		case action == "unblock" && len(changed) > 0:
			fmt.Printf(T("Unblocked: %s")+"\n", strings.Join(changed, ", "))
		case action == "clear" && len(changed) > 0:
			fmt.Printf(T("The block list was emptied: %d entries removed.")+"\n", len(changed))
		}
		if len(untouched) > 0 && action == "block" {
			fmt.Printf(T("Already on the block list: %s")+"\n", strings.Join(untouched, ", "))
		}
		if len(untouched) > 0 && action == "unblock" {
			fmt.Printf(T("Not on the block list: %s")+"\n", strings.Join(untouched, ", "))
		}
	}
	if len(changed) == 0 {
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "changed": false, "blocked": current})
		}
		say()
		fmt.Println(T("Nothing to change."))
		return nil
	}
	// Emptying a list takes a protection away: only with --yes, as `clear`.
	if action == "unblock" && len(next) == 0 {
		if err := requireYes(args, T("empty the block list (this removes its last entries)")); err != nil {
			return err
		}
	}
	if next == nil {
		next = []string{}
	}
	saved, err := securityListWrite(account, list, next)
	if err != nil {
		return err
	}
	return protectSaved(saved, format, account, args, func() {
		say()
		fmt.Printf(T("The block list now has %d entries.")+"\n", len(next))
	})
}

// securityRateLimit is `rate-limit set --requests N` and `rate-limit off`. The
// edge counts whole requests per second, for each visitor IP on each domain.
func securityRateLimit(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) != 2 {
		return securityUsage()
	}
	requests := 0
	switch args.Positionals[1] {
	case "set":
		requests, err = protectInt(args, "requests", 0)
		if err != nil {
			return err
		}
		if requests < 1 {
			return errExitMessage(2, T("--requests must be a whole number of 1 or more: the requests per second each visitor IP may make. To remove the limit: `cdnctl security rate-limit off`"))
		}
	case "off":
		if _, given := args.Options["requests"]; given {
			return securityUsage()
		}
	default:
		return securityUsage()
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	body := map[string]any{"rate_limit": requests, "rate_second": 1}
	if requests == 0 {
		body["rate_second"] = 0
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "accounts/"+account+"/rate_limit", body, protectHeaders())
	if err != nil {
		return err
	}
	return protectSaved(resp, format, account, args, func() {
		if requests == 0 {
			fmt.Println(T("Rate limit removed: the account no longer limits how many requests a visitor IP may make."))
		} else {
			fmt.Printf(T("Rate limit set: each visitor IP may make %d requests per second on each domain; requests over it are rejected.")+"\n", requests)
		}
	})
}

// securityHsts is `hsts on` and `hsts off`: the Hsts security preset, with the
// other presets (the WAF) sent back as they are.
func securityHsts(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) != 2 || (args.Positionals[1] != "on" && args.Positionals[1] != "off") {
		return securityUsage()
	}
	on := args.Positionals[1] == "on"
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, changed, err := securityPresetSwitch(account, "Hsts", on)
	if err != nil {
		return err
	}
	if !changed {
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "changed": false, "on": on})
		}
		if on {
			fmt.Println(T("HSTS is already on. Nothing was changed."))
		} else {
			fmt.Println(T("HSTS is already off. Nothing was changed."))
		}
		return nil
	}
	return protectSaved(resp, format, account, args, func() {
		if on {
			fmt.Println(T("HSTS turned on: browsers are told to use HTTPS only for the account's domains."))
		} else {
			fmt.Println(T("HSTS turned off. A browser that already saw the header keeps using HTTPS until its copy expires."))
		}
	})
}

// securityShow reads everything that protects the account and prints it on one
// screen. Its JSON is put together here: the account row it reads the rate
// limit from holds values that must not be printed.
func securityShow(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) != 1 {
		return securityUsage()
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	presets, _, err := securityPresetsRead(account)
	if err != nil {
		return err
	}
	mode, err := wafModeRead(account)
	if err != nil {
		return err
	}
	blocked := map[string][]string{}
	for _, name := range []string{"ip", "country", "asn"} {
		entries, _, err := securityListRead(account, securityLists[name])
		if err != nil {
			return err
		}
		blocked[name] = entries
	}
	shown, err := requestJSONWithHeaders(http.MethodGet, "accounts/show/"+account, nil, protectHeaders())
	if err != nil {
		return err
	}
	if refused, reason := protectReason(shown); refused {
		return errExitMessage(1, fmt.Sprintf(T("The security settings could not be read: %s"), reason))
	}
	row := childMap(shown, "account")
	rate, _ := intFrom(row["rate_limit"])
	seconds, _ := intFrom(row["rate_second"])
	perSecond := 0
	if rate > 0 && seconds > 0 {
		perSecond = (rate + seconds - 1) / seconds // the edge counts whole requests per second
	}

	// Stored account-wide, never applied at the edge: named so that nobody
	// takes them for protection.
	notApplied := []string{}
	if securityStoredList(row["ip_lists"], "whitelist") {
		notApplied = append(notApplied, "ip_allow_list")
	}
	if securityStoredList(row["hotlink_lists"], "whitelist") || securityStoredList(row["hotlink_lists"], "blacklist") {
		notApplied = append(notApplied, "hotlink_list")
	}
	if active, _ := intFrom(row["is_expiration_active"]); active == 1 || row["is_expiration_active"] == true {
		notApplied = append(notApplied, "signed_urls")
	}

	if format == "json" {
		return printJSON(map[string]any{
			"status":       "success",
			"account_uuid": account,
			"waf": map[string]any{
				"on":              presets.has("Waf"),
				"mode":            mode["mode"],
				"scope":           mode["scope"],
				"paths":           mode["paths"],
				"detect_until":    mode["detect_until"],
				"days_left":       mode["days_left"],
				"allowed_methods": presets.Methods,
			},
			"hsts":                    presets.has("Hsts"),
			"bot_check":               presets.BotCheck,
			"rate_limit_per_second":   perSecond,
			"blocked_ips":             blocked["ip"],
			"blocked_countries":       blocked["country"],
			"blocked_asns":            blocked["asn"],
			"saved_but_not_applied":   notApplied,
			"not_applied_explanation": "saved_but_not_applied lists account-wide values that are stored but that the edge does not apply; set them on a delivery rule instead",
		})
	}

	pairs := [][2]string{{"WAF", wafOnOff(presets.has("Waf"))}}
	if presets.has("Waf") {
		pairs = append(pairs, [2]string{T("Mode"), wafModeText(mode)}, [2]string{T("Allowed methods"), strings.Join(presets.Methods, ", ")})
	}
	rateText := T("off")
	if perSecond > 0 {
		rateText = fmt.Sprintf(T("%d requests per second for each visitor IP"), perSecond)
	}
	count := func(entries []string) string {
		if len(entries) == 0 {
			return T("no entries")
		}
		if len(entries) <= 8 {
			return fmt.Sprintf("%d (%s)", len(entries), terminalSafe(strings.Join(entries, ", ")))
		}
		return strconv.Itoa(len(entries))
	}
	pairs = append(pairs,
		[2]string{T("Bot check"), wafBotCheckText(presets.BotCheck)},
		[2]string{"HSTS", wafOnOff(presets.has("Hsts"))},
		[2]string{T("Rate limit"), rateText},
		[2]string{T("Blocked IP addresses"), count(blocked["ip"])},
		[2]string{T("Blocked countries"), count(blocked["country"])},
		[2]string{T("Blocked networks (ASN)"), count(blocked["asn"])},
	)
	protectPairs(os.Stdout, pairs)
	for _, name := range notApplied {
		switch name {
		case "ip_allow_list":
			fmt.Fprintln(os.Stderr, T("An account-wide IP allow list is saved, but the edge does not apply it. To let only some addresses in, add an IP allow list to a delivery rule."))
		case "hotlink_list":
			fmt.Fprintln(os.Stderr, T("An account-wide hotlink list is saved, but the edge does not apply it. To protect files, add hotlink protection to a delivery rule."))
		case "signed_urls":
			fmt.Fprintln(os.Stderr, T("Account-wide signed URLs are saved as on, but the edge does not check links for them. To require signed links, turn on signed URLs in a delivery rule."))
		}
	}
	return nil
}

// securityStoredList reports whether a list column of the account row (JSON
// text, or an object) holds entries under key.
func securityStoredList(column any, key string) bool {
	lists, _ := column.(map[string]any)
	if text, ok := column.(string); ok {
		_ = json.Unmarshal([]byte(text), &lists)
	}
	entries, _ := lists[key].([]any)
	return len(entries) > 0
}
