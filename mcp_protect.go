package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The tools `cdnctl mcp` offers for the dns, security, waf, usage, purge-saved,
// operations, notifications and activity commands. Every read is a tool. A
// write needs "confirm": true, and a DNS write previews unless "dry_run" is
// false. Not offered on purpose: waf on and off, clearing a block list, and
// the signed-URL secret (cdnctl waf off, cdnctl security ... clear and cdnctl
// security signed-urls stay in the terminal, behind --yes).
func init() {
	protectRegisterUsageTools()
	protectRegisterDnsTools()
	protectRegisterSecurityTools()
	protectRegisterWafTools()
	protectRegisterHistoryTools()
	protectRegisterLastTools()
}

// protectAccountProperty is the schema entry every tool of this family shares.
func protectAccountProperty() map[string]any {
	return mcpAccountProp
}

// protectTool registers a tool whose arguments become one command line. build
// returns the words of that line: positionals first, values as --key=value and
// bare switches last (the line is read without a switch table, so a word after
// a bare switch would be taken as its value). An error from build refuses the
// call before anything is sent.
func protectTool(name, description string, schema map[string]any, command func(parsedArgs) error, build func(args map[string]any, account string) ([]string, *rpcError)) {
	registerMcpTool(mcpTool{Name: name, Description: description, InputSchema: schema}, func(args map[string]any) (any, *rpcError) {
		account, rerr := mcpAccountArg(args)
		if rerr != nil {
			return nil, rerr
		}
		words, rerr := build(args, account)
		if rerr != nil {
			return nil, rerr
		}
		return mcpRun(func() error {
			return runChecked("", parseArgs(append(append([]string{}, words...), "--account="+account)), command)
		})
	})
}

// protectWords reads a list argument as command-line words: an array of
// strings or whole numbers. A word that starts with "-" is refused, so that no
// argument can be read as a flag (--yes above all).
func protectWords(args map[string]any, key string, required bool) ([]string, *rpcError) {
	raw, _ := args[key].([]any)
	if text, ok := args[key].(string); ok && strings.TrimSpace(text) != "" {
		raw = []any{text}
	}
	words := []string{}
	for _, item := range raw {
		word := ""
		switch value := item.(type) {
		case string:
			word = strings.TrimSpace(value)
		case float64:
			if value == float64(int64(value)) {
				word = strconv.FormatInt(int64(value), 10)
			}
		}
		if word == "" || strings.HasPrefix(word, "-") {
			return nil, protectBadArgument(fmt.Sprintf("%s must be a list of plain values; %v is not one", key, item))
		}
		words = append(words, word)
	}
	if required && len(words) == 0 {
		return nil, protectBadArgument(key + " is required: a list with at least one value")
	}
	return words, nil
}

// protectListProperty is the schema entry of a list-of-strings argument.
func protectListProperty(description string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": description}
}

// protectPlainTool is protectTool for a command that takes no account, or
// only as a filter: build gives every word.
func protectPlainTool(name, description string, schema map[string]any, command func(parsedArgs) error, build func(args map[string]any) ([]string, *rpcError)) {
	registerMcpTool(mcpTool{Name: name, Description: description, InputSchema: schema}, func(args map[string]any) (any, *rpcError) {
		words, rerr := build(args)
		if rerr != nil {
			return nil, rerr
		}
		return mcpRun(func() error { return runChecked("", parseArgs(words), command) })
	})
}

// protectBadArgument is the refusal of a malformed tool argument.
func protectBadArgument(message string) *rpcError {
	return &rpcError{Code: -32602, Message: message}
}

func protectRegisterUsageTools() {
	protectTool("usage_quota",
		"The account's monthly quota pool: the package's GB, how much is used and left, the period, and what used it (traffic, storage, image optimization, purges...). Read-only.",
		objSchema(map[string]any{"account": protectAccountProperty()}),
		cmdUsage,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"quota", "--format=json"}, nil
		})
	protectTool("usage_platform",
		"The account's platform usage history: object storage, disks, databases and traffic per hour, newest first. Read-only (it never takes a new snapshot).",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"limit":   map[string]any{"type": "integer", "description": "How many hourly snapshots, 1-168 (default 30)"},
		}),
		cmdUsage,
		func(args map[string]any, account string) ([]string, *rpcError) {
			limit := mcpInt(args, "limit", 30)
			if limit < 1 || limit > 168 {
				return nil, protectBadArgument("limit must be between 1 and 168")
			}
			return []string{"platform", "--limit=" + strconv.Itoa(limit), "--format=json"}, nil
		})

	days := func(report string) func(map[string]any, string) ([]string, *rpcError) {
		return func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag(mcpFlag([]string{report, "--format=json"}, args, "from", "from"), args, "to", "to"), nil
		}
	}
	daySchema := func() map[string]any {
		return objSchema(map[string]any{
			"account": protectAccountProperty(),
			"from":    mcpProp("string", "First day as YYYY-MM-DD (default: today; with only one of from and to, that single day)"),
			"to":      mcpProp("string", "Last day as YYYY-MM-DD, at most 366 days in all"),
		})
	}
	protectTool("usage_traffic",
		"The data the CDN delivered for the account, in bytes: by the hour for one day, by the day for a range. A period without traffic has no row. Read-only.",
		daySchema(), cmdUsage, days("traffic"))
	protectTool("usage_cache",
		"The account's cache results in requests (hit, miss, other, and the percent of hits): by the hour for one day, by the day for a range. Read-only.",
		daySchema(), cmdUsage, days("cache"))
	protectTool("usage_edge",
		"The account's traffic quality over the last 24 hours, 7 or 30 days: requests, HTTP/2, HTTP/3 and IPv6 shares, status codes, who produced the errors (edge or origin), cache and origin health, and a time series. Shares are fractions from 0 to 1. Read-only.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"period":  mcpEnum("The period, ending now (default 24h)", "24h", "7d", "30d"),
		}),
		cmdUsage,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"edge", "--format=json"}, args, "period", "period"), nil
		})
}

func protectRegisterSecurityTools() {
	protectTool("security_show",
		"What protects the account right now, in one answer: WAF on/off and its mode, allowed methods, bot check, HSTS, rate limit, and the blocked IP addresses, countries and networks (ASN). Read-only.",
		objSchema(map[string]any{"account": protectAccountProperty()}),
		cmdSecurity,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"show", "--format=json"}, nil
		})

	change := func(name, description, list, action, key, entries string) {
		protectTool(name, description,
			objSchema(map[string]any{
				"account": protectAccountProperty(),
				key:       protectListProperty(entries),
				"confirm": mcpConfirmProperty(),
			}, key),
			cmdSecurity,
			func(args map[string]any, account string) ([]string, *rpcError) {
				words, rerr := protectWords(args, key, true)
				if rerr != nil {
					return nil, rerr
				}
				if rerr := mcpConfirm(args, action+" "+strings.Join(words, ", ")+" on account "+account); rerr != nil {
					return nil, rerr
				}
				return append(append([]string{list, action}, words...), "--format=json"), nil
			})
	}
	change("security_ip_block",
		"Add IP addresses or ranges to the account's block list: every request from them gets 403. The rest of the list is kept. Changes the live site; needs confirm.",
		"ip", "block", "entries", "IP addresses or CIDR ranges, e.g. 203.0.113.7 or 198.51.100.0/24")
	change("security_ip_unblock",
		"Take IP addresses or ranges off the account's block list. The rest of the list is kept; it refuses to remove the last entries (emptying the list is done in the terminal: cdnctl security ip clear). Needs confirm.",
		"ip", "unblock", "entries", "IP addresses or CIDR ranges exactly as the list holds them")
	change("security_country_block",
		"Add countries to the account's block list: every request from them gets 403. The rest of the list is kept. Changes the live site; needs confirm.",
		"country", "block", "countries", "Two-letter country codes, e.g. RU, CN")

	protectTool("security_rate_limit",
		"Set the account's rate limit: how many requests per second each visitor IP may make on each domain (requests over it are rejected). 0 removes the limit. Changes the live site; needs confirm.",
		objSchema(map[string]any{
			"account":             protectAccountProperty(),
			"requests_per_second": map[string]any{"type": "integer", "description": "Requests per second for each visitor IP; 0 removes the limit"},
			"confirm":             mcpConfirmProperty(),
		}, "requests_per_second"),
		cmdSecurity,
		func(args map[string]any, account string) ([]string, *rpcError) {
			requests := mcpInt(args, "requests_per_second", -1)
			if requests < 0 {
				return nil, protectBadArgument("requests_per_second is required: a whole number, 0 to remove the limit")
			}
			if requests == 0 {
				if rerr := mcpConfirm(args, "remove the rate limit of account "+account); rerr != nil {
					return nil, rerr
				}
				return []string{"rate-limit", "off", "--format=json"}, nil
			}
			if rerr := mcpConfirm(args, fmt.Sprintf("limit every visitor IP of account %s to %d requests per second", account, requests)); rerr != nil {
				return nil, rerr
			}
			return []string{"rate-limit", "set", "--requests=" + strconv.Itoa(requests), "--format=json"}, nil
		})
}

func protectRegisterWafTools() {
	protectTool("waf_status",
		"The site-wide WAF of the account: on or off, whether it blocks or only logs (and on which paths, until when), the HTTP methods it lets through, and the bot check. Read-only.",
		objSchema(map[string]any{"account": protectAccountProperty()}),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"status", "--format=json"}, nil
		})

	protectTool("waf_set_mode",
		"Set whether the WAF blocks or only logs. mode \"detect\" stops the WAF's rules from blocking, on the whole site or only on the given paths, for 7, 14 or 30 days; it then blocks again by itself. mode \"block\" ends that now. It cannot turn the WAF off. Changes the live site; needs confirm.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"mode":    map[string]any{"type": "string", "enum": []string{"block", "detect"}, "description": "detect: only log for a while; block: block again now"},
			"paths":   protectListProperty("detect only: the paths that only log (the rest keeps blocking); omit for the whole site"),
			"prefix":  map[string]any{"type": "boolean", "description": "detect with paths: also everything under each path (default: the exact paths only)"},
			"days":    map[string]any{"type": "integer", "enum": []int{7, 14, 30}, "description": "detect only: how long (default 30)"},
			"confirm": mcpConfirmProperty(),
		}, "mode"),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			mode := mcpString(args, "mode")
			paths, rerr := protectWords(args, "paths", false)
			if rerr != nil {
				return nil, rerr
			}
			switch mode {
			case "block":
				if rerr := mcpConfirm(args, "set the WAF of account "+account+" back to blocking"); rerr != nil {
					return nil, rerr
				}
				return []string{"mode", "block", "--format=json"}, nil
			case "detect":
			default:
				return nil, protectBadArgument("mode must be \"block\" or \"detect\"")
			}
			days := mcpInt(args, "days", 30)
			if days != 7 && days != 14 && days != 30 {
				return nil, protectBadArgument("days must be 7, 14 or 30")
			}
			where := "the whole site"
			if len(paths) > 0 {
				where = strings.Join(paths, ", ")
			}
			if rerr := mcpConfirm(args, fmt.Sprintf("stop the WAF of account %s from blocking on %s for %d days (it only logs)", account, where, days)); rerr != nil {
				return nil, rerr
			}
			words := []string{"mode", "detect", "--days=" + strconv.Itoa(days), "--format=json"}
			for _, path := range paths {
				words = append(words, "--path="+path)
			}
			if len(paths) > 0 && mcpBool(args, "prefix", false) {
				words = append(words, "--prefix")
			}
			return words, nil
		})

	protectTool("waf_exclusion_add",
		"Add a WAF exception by hand: a rule stops applying on one path (or, with prefix, on everything under it), for one request field or for all. Previews by default (dry_run): the API says what it would cover and adds nothing. The real exception needs dry_run: false and confirm: true. An exception for the whole site is not added from here.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"rule":    map[string]any{"type": "string", "description": "The rule's id, e.g. 942100 (waf insights and waf logs show the rules that block)"},
			"path":    map[string]any{"type": "string", "description": "The path the rule stops applying on, e.g. /api/upload"},
			"prefix":  map[string]any{"type": "boolean", "description": "Also everything under the path (default: only that exact path)"},
			"field":   map[string]any{"type": "string", "description": "Only this request field, e.g. ARGS:content (default: every field)"},
			"note":    map[string]any{"type": "string", "description": "A note shown in the exceptions list"},
			"dry_run": map[string]any{"type": "boolean", "description": "Default true: only show what the exception would cover. Set false (with confirm) to add it."},
			"confirm": mcpConfirmProperty(),
		}, "rule", "path"),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			rule, path := protectText(args, "rule"), mcpString(args, "path")
			if rule == "" || path == "" {
				return nil, protectBadArgument("rule and path are required")
			}
			words := []string{"exclusions", "add", "--rule=" + rule, "--path=" + path, "--field=" + mcpString(args, "field")}
			words = protectFlag(words, args, "note", "note")
			words, rerr := protectPreviewedWrite(words, args, "stop WAF rule "+rule+" from applying on "+path+" of account "+account)
			if rerr == nil && mcpBool(args, "prefix", false) {
				words = append(words, "--prefix")
			}
			return words, rerr
		})

	protectTool("waf_methods_set",
		"Set the HTTP methods the WAF lets through (a request with any other method is refused). GET must be on the list and the WAF must be on. Changes the live site; needs confirm.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"methods": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": wafMethodOrder}, "description": "The whole list, e.g. [\"GET\",\"HEAD\",\"POST\",\"OPTIONS\"]"},
			"confirm": mcpConfirmProperty(),
		}, "methods"),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			methods, rerr := protectWords(args, "methods", true)
			if rerr != nil {
				return nil, rerr
			}
			if rerr := mcpConfirm(args, "let only "+strings.Join(methods, ", ")+" through the WAF of account "+account); rerr != nil {
				return nil, rerr
			}
			return append(append([]string{"methods", "set"}, methods...), "--format=json"), nil
		})
}

// protectText reads an argument that is a string, or a whole number written
// as one (a record id is often given as a number).
func protectText(args map[string]any, key string) string {
	if number, isNumber := args[key].(float64); isNumber && number == float64(int64(number)) {
		return strconv.FormatInt(int64(number), 10)
	}
	return mcpString(args, key)
}

// protectFlag adds --flag=value for an argument that is given.
func protectFlag(words []string, args map[string]any, key, flag string) []string {
	if value := protectText(args, key); value != "" {
		return append(words, "--"+flag+"="+value)
	}
	return words
}

// protectNumberFlag adds --flag=n for a whole-number argument that is given.
func protectNumberFlag(words []string, args map[string]any, key, flag string) []string {
	if value, given := args[key].(float64); given && value == float64(int(value)) {
		return append(words, "--"+flag+"="+strconv.Itoa(int(value)))
	}
	return words
}

// protectPreviewedWrite ends the words of a write the API can preview: a
// preview unless dry_run is false, and then only with confirm.
func protectPreviewedWrite(words []string, args map[string]any, what string, extra ...string) ([]string, *rpcError) {
	words = append(words, "--format=json")
	if mcpBool(args, "dry_run", true) {
		return append(words, "--dry-run"), nil
	}
	if rerr := mcpConfirm(args, what); rerr != nil {
		return nil, rerr
	}
	return append(words, extra...), nil
}

func protectRegisterDnsTools() {
	zone := map[string]any{"type": "string", "description": "The zone's name, e.g. example.com (dns_zones_list shows them)"}
	dryRun := map[string]any{"type": "boolean", "description": "Default true: only show what would change. On a Geo DNS zone the API checks the change; on a classic zone nothing is sent. Set false (with confirm) to make the change."}
	recordID := map[string]any{"type": "string", "description": "The record's id from dns_records_list. Or leave it out and give name with type."}

	protectTool("dns_zones_list",
		"The account's DNS zones and the DNS layer each is on (classic or geo), with record counts. Read-only.",
		objSchema(map[string]any{"account": protectAccountProperty()}),
		cmdDns,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"zones", "list", "--format=json"}, nil
		})

	protectTool("dns_records_list",
		"The records of one DNS zone: id, name, type, content, TTL and whether the name is served through the CDN. Read-only.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"zone":    zone,
			"type":    map[string]any{"type": "string", "description": "Only this record type, e.g. A"},
			"search":  map[string]any{"type": "string", "description": "Only records whose name or content contains this"},
		}, "zone"),
		cmdDns,
		func(args map[string]any, account string) ([]string, *rpcError) {
			if mcpString(args, "zone") == "" {
				return nil, protectBadArgument("zone is required")
			}
			words := []string{"records", "list", "--format=json"}
			words = protectFlag(words, args, "zone", "zone")
			words = protectFlag(words, args, "type", "type")
			return protectFlag(words, args, "search", "search"), nil
		})

	protectTool("dns_record_add",
		"Add a DNS record to a zone, or (cdn: true) serve a name through the CDN. Previews by default (dry_run); the real change needs dry_run: false and confirm: true.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"zone":    zone,
			"name":    map[string]any{"type": "string", "description": "The name inside the zone: www, or @ for the zone itself"},
			"type":    map[string]any{"type": "string", "enum": dnsTypes, "description": "The record type; not needed with cdn: true"},
			"content": map[string]any{"type": "string", "description": "What the record points at or holds (not with cdn)"},
			"ttl":     map[string]any{"type": "integer", "description": "Seconds (default 300)"},
			"prio":    map[string]any{"type": "integer", "description": "Priority, needed for MX and SRV"},
			"cdn":     map[string]any{"type": "boolean", "description": "Serve the name through the CDN; give no type or content"},
			"app":     map[string]any{"type": "string", "description": "With cdn, when the API asks which app the name goes to: that app's UUID"},
			"comment": map[string]any{"type": "string", "description": "Geo DNS zones: a note kept with the change"},
			"dry_run": dryRun,
			"confirm": mcpConfirmProperty(),
		}, "zone", "name"),
		cmdDns,
		func(args map[string]any, account string) ([]string, *rpcError) {
			if mcpString(args, "zone") == "" || mcpString(args, "name") == "" {
				return nil, protectBadArgument("zone and name are required")
			}
			words := []string{"records", "add"}
			for _, key := range []string{"zone", "name", "type", "content", "app", "comment"} {
				words = protectFlag(words, args, key, key)
			}
			words = protectNumberFlag(words, args, "ttl", "ttl")
			words = protectNumberFlag(words, args, "prio", "prio")
			words, rerr := protectPreviewedWrite(words, args, "add the DNS record "+mcpString(args, "name")+" to "+mcpString(args, "zone"))
			if rerr == nil && mcpBool(args, "cdn", false) {
				words = append(words, "--cdn")
			}
			return words, rerr
		})

	protectTool("dns_record_update",
		"Change one DNS record: its content, TTL or priority, or put its name on the CDN (cdn: true) or take it off (cdn: false). Name the record by id, or by name with type. Previews by default (dry_run); the real change needs dry_run: false and confirm: true.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"zone":    zone,
			"id":      recordID,
			"name":    map[string]any{"type": "string", "description": "The record's name, when no id is given"},
			"type":    map[string]any{"type": "string", "description": "The record's type, with name"},
			"content": map[string]any{"type": "string", "description": "The new content"},
			"ttl":     map[string]any{"type": "integer", "description": "The new TTL in seconds"},
			"prio":    map[string]any{"type": "integer", "description": "The new priority (MX, SRV)"},
			"cdn":     map[string]any{"type": "boolean", "description": "true: serve the name through the CDN. false: take it off (content then says where it points)"},
			"app":     map[string]any{"type": "string", "description": "With cdn: true, when the API asks which app the name goes to: that app's UUID"},
			"comment": map[string]any{"type": "string", "description": "Geo DNS zones: a note kept with the change"},
			"dry_run": dryRun,
			"confirm": mcpConfirmProperty(),
		}, "zone"),
		cmdDns,
		func(args map[string]any, account string) ([]string, *rpcError) {
			if mcpString(args, "zone") == "" || (protectText(args, "id") == "" && mcpString(args, "name") == "") {
				return nil, protectBadArgument("zone is required, and the record: id, or name with type")
			}
			words := []string{"records", "update"}
			for _, key := range []string{"zone", "id", "name", "type", "content", "app", "comment"} {
				words = protectFlag(words, args, key, key)
			}
			words = protectNumberFlag(words, args, "ttl", "ttl")
			words = protectNumberFlag(words, args, "prio", "prio")
			words, rerr := protectPreviewedWrite(words, args, "change a DNS record of "+mcpString(args, "zone"))
			if cdn, given := args["cdn"].(bool); rerr == nil && given {
				if cdn {
					words = append(words, "--cdn")
				} else {
					words = append(words, "--no-cdn")
				}
			}
			return words, rerr
		})

	protectTool("dns_record_delete",
		"Delete one DNS record. Name it by id, or by name with type. Previews by default (dry_run); the real delete needs dry_run: false and confirm: true.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"zone":    zone,
			"id":      recordID,
			"name":    map[string]any{"type": "string", "description": "The record's name, when no id is given"},
			"type":    map[string]any{"type": "string", "description": "The record's type, with name"},
			"comment": map[string]any{"type": "string", "description": "Geo DNS zones: a note kept with the change"},
			"dry_run": dryRun,
			"confirm": mcpConfirmProperty(),
		}, "zone"),
		cmdDns,
		func(args map[string]any, account string) ([]string, *rpcError) {
			if mcpString(args, "zone") == "" || (protectText(args, "id") == "" && mcpString(args, "name") == "") {
				return nil, protectBadArgument("zone is required, and the record: id, or name with type")
			}
			words := []string{"records", "rm"}
			for _, key := range []string{"zone", "id", "name", "type", "comment"} {
				words = protectFlag(words, args, key, key)
			}
			return protectPreviewedWrite(words, args, "delete a DNS record of "+mcpString(args, "zone"), "--yes")
		})
}

func protectRegisterHistoryTools() {
	protectTool("purge_saved_list",
		"The purge paths the account saved (purge --save), each with its id. Read-only.",
		objSchema(map[string]any{"account": protectAccountProperty()}),
		cmdPurgeSaved,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"saved", "list", "--format=json"}, nil
		})

	protectPlainTool("operations_list",
		"The long-running operations of the user's accounts (account setup, app deploys...), running ones first, then newest first: type, account, status, progress and id. Read-only.",
		objSchema(map[string]any{
			"account": map[string]any{"type": "string", "description": "Only this account's operations (its UUID); default: every account"},
			"status":  map[string]any{"type": "string", "enum": []string{"running", "failed", "done"}, "description": "Only the operations in this state (default: all)"},
			"limit":   map[string]any{"type": "integer", "description": "How many, 1-500 (default 25)"},
		}),
		cmdOperations,
		func(args map[string]any) ([]string, *rpcError) {
			words := []string{"list", "--format=json"}
			words = protectFlag(words, args, "account", "account")
			words = protectFlag(words, args, "status", "status")
			return protectNumberFlag(words, args, "limit", "limit"), nil
		})

	protectPlainTool("operation_show",
		"One operation by its id: type, account, status, step, progress, times and its error when it failed. Read-only.",
		objSchema(map[string]any{
			"id": map[string]any{"type": "string", "description": "The operation's id (operations_list shows it)"},
		}, "id"),
		cmdOperations,
		func(args map[string]any) ([]string, *rpcError) {
			id := mcpString(args, "id")
			if !operationIDPattern.MatchString(id) {
				return nil, protectBadArgument("id is required: the operation's id from operations_list")
			}
			return []string{"show", id, "--format=json"}, nil
		})

	protectPlainTool("notifications_list",
		"The signed-in user's notifications (the panel's bell): failed deploys, certificate and quota notices, newest first. Read-only; it marks nothing as read.",
		objSchema(map[string]any{
			"unread": map[string]any{"type": "boolean", "description": "Only the unread ones"},
			"limit":  map[string]any{"type": "integer", "description": "How many, 1-500 (default 20)"},
		}),
		cmdNotifications,
		func(args map[string]any) ([]string, *rpcError) {
			words := protectNumberFlag([]string{"list", "--format=json"}, args, "limit", "limit")
			if mcpBool(args, "unread", false) {
				words = append(words, "--unread")
			}
			return words, nil
		})

	protectTool("activity_list",
		"The account's activity log: who changed what and when (settings, rules, DNS, purges...), newest first. Read-only.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"action":  map[string]any{"type": "string", "description": "Only this action type (the answer's action_types lists them)"},
			"limit":   map[string]any{"type": "integer", "description": "How many, 1-100 (default 25)"},
			"page":    map[string]any{"type": "integer", "description": "The page, from 1"},
		}),
		cmdActivity,
		func(args map[string]any, account string) ([]string, *rpcError) {
			words := protectFlag([]string{"list", "--format=json"}, args, "action", "action")
			words = protectNumberFlag(words, args, "limit", "limit")
			return protectNumberFlag(words, args, "page", "page"), nil
		})
}

// protectRegisterLastTools: access-log delivery, the bot check and the WAF
// rows. Turning delivery or the check off is left to a person at a terminal.
// Reading the delivery state is the logs_status tool of the tools for the
// commands that existed before (not registered here: a name is taken once).
func protectRegisterLastTools() {
	protectTool("logs_enable",
		"Turn on delivery of the account's access logs (a file per edge about every 5 minutes; stored files count as storage in the package). mask_ip true masks visitor IP addresses, false writes them in full, omitted keeps the stored choice. It cannot turn delivery off. Needs confirm.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"mask_ip": map[string]any{"type": "boolean", "description": "Mask visitor IP addresses in the logs; omit to keep the stored choice"},
			"confirm": mcpConfirmProperty(),
		}),
		cmdLogs,
		func(args map[string]any, account string) ([]string, *rpcError) {
			if rerr := mcpConfirm(args, "turn on access-log delivery for account "+account); rerr != nil {
				return nil, rerr
			}
			words := []string{"enable", "--format=json"}
			if _, given := args["mask_ip"]; given {
				if mcpBool(args, "mask_ip", false) {
					words = append(words, "--mask-ip=true")
				} else {
					words = append(words, "--no-mask-ip=true")
				}
			}
			return words, nil
		})

	protectTool("waf_bot_check_status",
		"The bot check (a short JavaScript verification for browsers): its mode (off, risk, all) and what it did in the range: checks shown and passed, the pass rate, why visitors were checked and the networks checked most. Read-only.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"range":   map[string]any{"type": "string", "enum": []string{"1h", "1d", "7d", "30d"}, "description": "Default 1d"},
		}),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			return protectFlag([]string{"bot-check", "status", "--format=json"}, args, "range", "range"), nil
		})

	protectTool("waf_bot_check_set",
		"Set the bot check: \"risk\" checks only visitors that look risky (datacenter and proxy networks, anonymous clients, fake search engines); \"all\" checks every visitor and stops any tool that loads pages without running JavaScript, so it is for the time of an attack. It cannot turn the check off. Changes the live site; needs confirm.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"mode":    map[string]any{"type": "string", "enum": []string{"risk", "all"}, "description": "risk: only visitors that look risky; all: every visitor"},
			"confirm": mcpConfirmProperty(),
		}, "mode"),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			mode := mcpString(args, "mode")
			if mode != "risk" && mode != "all" {
				return nil, protectBadArgument("mode must be risk or all")
			}
			if rerr := mcpConfirm(args, "set the bot check of account "+account+" to "+mode); rerr != nil {
				return nil, rerr
			}
			return []string{"bot-check", mode, "--format=json", "--yes=true"}, nil
		})

	protectTool("waf_log_rows",
		"The requests the WAF matched, one row each, newest first: reference id, time, client IP, country, method, URL, rule and response code. total says how many matched in all. Read-only.",
		objSchema(map[string]any{
			"account": protectAccountProperty(),
			"range":   map[string]any{"type": "string", "enum": []string{"1h", "1d", "7d", "30d"}, "description": "Default 1h"},
			"show":    map[string]any{"type": "string", "enum": []string{"blocked", "log-only", "all"}, "description": "Blocked requests (default), requests only logged, or both"},
			"limit":   map[string]any{"type": "integer", "description": "How many rows, 1-500 (default 50)"},
		}),
		cmdWaf,
		func(args map[string]any, account string) ([]string, *rpcError) {
			limit := mcpInt(args, "limit", 50)
			if limit < 1 || limit > 500 {
				return nil, protectBadArgument("limit must be between 1 and 500")
			}
			words := []string{"logs", "export", "--format=json", fmt.Sprintf("--limit=%d", limit)}
			words = protectFlag(words, args, "range", "range")
			return protectFlag(words, args, "show", "show"), nil
		})
}
