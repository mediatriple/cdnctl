package main

// cdnctl cdn redirects: send every request for a domain to another domain (the
// panel's Redirects tab).
//
//	list    GET    /api/advanced_managements/{uuid}/get_redirects
//	add     POST   /api/advanced_managements/{uuid}/add_redirect
//	update  POST   /api/advanced_managements/{uuid}/update_redirect/{id}
//	rm      DELETE /api/advanced_managements/{uuid}/delete_redirect/{id}
//
// Body of add and update: requests[] (the domains), requests_types[] (http,
// https), target, maintain_protocol, include_subpaths. The target is a domain,
// never a page: the edge appends the visitor's path and query to it. The API
// has no partial update, so update reads the stored redirect and sends it
// back with what the flags change. include_subpaths is sent as it is stored
// (true for a new redirect), as the panel does: the edge keeps the path either
// way.

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

const cdnRedirectsUsage = "cdnctl cdn redirects list|add|update|rm ... (see cdnctl help cdn redirects)"

var cdnRedirectScheme = regexp.MustCompile(`^(?i)(https?)://(.*)$`)

func init() {
	registerCdnSubcommand("redirects", cmdCdnRedirects)
	addFlags("cdn", "id", "host", "to", "protocol")
	addSwitches("cdn", "keep_protocol", "no_keep_protocol")
}

func cmdCdnRedirects(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	if len(args.Positionals) > 1 {
		return cdnUsage(cdnRedirectsUsage)
	}
	switch action {
	case "list":
		return cdnRedirectsList(args)
	case "add":
		return cdnRedirectsSave(args, false)
	case "update":
		return cdnRedirectsSave(args, true)
	case "rm":
		return cdnRedirectsRemove(args)
	}
	return cdnUsage(cdnRedirectsUsage)
}

// cdnTruthy reads a boolean the API sends as true, 1 or "1".
func cdnTruthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case float64:
		return v != 0
	case string:
		return v == "1" || strings.EqualFold(v, "true")
	}
	return false
}

func cdnRedirectRows(account string) (map[string]any, []map[string]any, error) {
	resp, err := cdnCall(http.MethodGet, "advanced_managements/"+account+"/get_redirects", nil, T("The redirects could not be read"))
	if err != nil {
		return nil, nil, err
	}
	return resp, arrayMap(resp["redirects"]), nil
}

func cdnRedirectsList(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, rows, err := cdnRedirectRows(account)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	if len(rows) == 0 {
		fmt.Println(T("This account has no redirects. Add one with `cdnctl cdn redirects add`."))
		return nil
	}
	table := [][]string{{"ID", T("FROM"), T("PROTOCOLS"), T("TO")}}
	for _, row := range rows {
		to := cdnDash(strval(row["target"]))
		if cdnTruthy(row["maintain_protocol"]) {
			to += " " + T("(same protocol)")
		}
		table = append(table, []string{
			cdnID(row["id"]),
			cdnDash(strings.Join(cdnStringList(row["requests"]), ",")),
			cdnDash(strings.Join(cdnStringList(row["requests_types"]), ",")),
			to,
		})
	}
	cdnTable(table)
	return nil
}

// cdnRedirectID reads --id: the redirect's number from the list.
func cdnRedirectID(args parsedArgs) (string, error) {
	id := option(args, "id", "")
	if !cdnDigits.MatchString(id) {
		return "", errExitMessage(2, T("--id is required: the redirect's ID, from `cdnctl cdn redirects list`."))
	}
	return id, nil
}

// cdnListFlag collects a flag that repeats and takes comma lists:
// --host a.example.com --host b.example.com,c.example.com.
func cdnListFlag(args parsedArgs, key string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range args.Multi[key] {
		for _, value := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			value = cdnHostArg(value)
			if value != "" && value != "true" && !seen[value] {
				seen[value] = true
				out = append(out, value)
			}
		}
	}
	return out
}

// cdnRedirectTarget reads --to into what the API stores. keepFlag is +1 for
// --keep-protocol, -1 for --no-keep-protocol, 0 for neither: then the form of
// --to decides (a bare domain keeps the visitor's protocol, one with http://
// or https:// in front names it).
func cdnRedirectTarget(raw string, keepFlag int) (string, bool, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	scheme, host := "", raw
	if parts := cdnRedirectScheme.FindStringSubmatch(raw); parts != nil {
		scheme, host = strings.ToLower(parts[1]), parts[2]
	}
	host = strings.ToLower(host)
	if !hostnamePattern.MatchString(host) {
		return "", false, errExitMessage(2, T("--to takes a domain, e.g. --to https://www.example.com (no path, query or port: the visitor's path and query are kept)."))
	}
	switch {
	case scheme != "" && keepFlag > 0:
		return "", false, errExitMessage(2, T("--keep-protocol keeps the visitor's protocol, so give --to without http:// or https://."))
	case scheme == "" && keepFlag < 0:
		return "", false, errExitMessage(2, T("Without --keep-protocol the target names its protocol: give --to with https:// or http:// in front."))
	case scheme == "":
		return host, true, nil
	}
	return scheme + "://" + host, false, nil
}

func cdnRedirectsSave(args parsedArgs, update bool) error {
	usage := "cdnctl cdn redirects add --host <domain> [--host <domain> ...] --to <target> [--protocol http|https] [--wait] [--account <uuid>]"
	if update {
		usage = "cdnctl cdn redirects update --id <id> [--host <domain> ...] [--to <target>] [--protocol http|https] [--keep-protocol|--no-keep-protocol] [--wait] [--account <uuid>]"
	}
	id := ""
	var err error
	if update {
		if id, err = cdnRedirectID(args); err != nil {
			return err
		}
	}
	hosts := cdnListFlag(args, "host")
	protocols := cdnListFlag(args, "protocol")
	to := option(args, "to", "")
	if to == "true" {
		return cdnUsage(usage)
	}
	keepFlag := 0
	switch {
	case args.Bools["keep_protocol"] && args.Bools["no_keep_protocol"]:
		return cdnUsage(usage)
	case args.Bools["keep_protocol"]:
		keepFlag = 1
	case args.Bools["no_keep_protocol"]:
		keepFlag = -1
	}
	for _, host := range hosts {
		if !hostnamePattern.MatchString(host) {
			return errExitMessage(2, fmt.Sprintf(T("%s is not a valid domain name."), terminalSafe(host)))
		}
	}
	for _, protocol := range protocols {
		if protocol != "http" && protocol != "https" {
			return errExitMessage(2, T("--protocol is http or https; give it twice for both."))
		}
	}
	if !update && (len(hosts) == 0 || to == "") {
		return cdnUsage(usage)
	}
	if update && len(hosts) == 0 && len(protocols) == 0 && to == "" && keepFlag == 0 {
		return errExitMessage(2, T("Nothing to change: give at least one of --host, --to, --protocol, --keep-protocol, --no-keep-protocol."))
	}

	body := map[string]any{"include_subpaths": true}
	if !update {
		target, keep, err := cdnRedirectTarget(to, keepFlag)
		if err != nil {
			return err
		}
		if len(protocols) == 0 {
			protocols = []string{"http", "https"}
		}
		body["requests"], body["requests_types"] = hosts, protocols
		body["target"], body["maintain_protocol"] = target, keep
	} else if to != "" {
		// Checked before any request; the stored values are merged below.
		if _, _, err := cdnRedirectTarget(to, keepFlag); err != nil {
			return err
		}
	}

	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	route, what := "advanced_managements/"+account+"/add_redirect", T("The redirect was not added")
	if update {
		_, rows, err := cdnRedirectRows(account)
		if err != nil {
			return err
		}
		var stored map[string]any
		for _, row := range rows {
			if cdnID(row["id"]) == id {
				stored = row
			}
		}
		if stored == nil {
			return errExitMessage(1, fmt.Sprintf(T("No redirect with ID %s on this account. See its redirects with `cdnctl cdn redirects list`."), id))
		}
		// Every field no flag named goes back as it is stored.
		if len(hosts) == 0 {
			hosts = cdnStringList(stored["requests"])
		}
		if len(protocols) == 0 {
			protocols = cdnStringList(stored["requests_types"])
		}
		target, keep := strval(stored["target"]), cdnTruthy(stored["maintain_protocol"])
		switch {
		case to != "":
			if target, keep, err = cdnRedirectTarget(to, keepFlag); err != nil {
				return err
			}
		case keepFlag > 0 && !keep:
			// The stored target names a protocol; keeping the visitor's drops it.
			if parts := cdnRedirectScheme.FindStringSubmatch(target); parts != nil {
				target = parts[2]
			}
			keep = true
		case keepFlag < 0 && keep:
			return errExitMessage(2, T("Without --keep-protocol the target names its protocol: give --to with https:// or http:// in front."))
		}
		body["requests"], body["requests_types"] = hosts, protocols
		body["target"], body["maintain_protocol"] = target, keep
		body["include_subpaths"] = cdnTruthy(stored["include_subpaths"])
		route, what = "advanced_managements/"+account+"/update_redirect/"+id, T("The redirect was not changed")
	}

	resp, err := cdnCall(http.MethodPost, route, body, what)
	if err != nil {
		return err
	}
	from := terminalSafe(strings.Join(toStringSlice(anySlice(body["requests"])), ", "))
	target := terminalSafe(strval(body["target"]))
	done := fmt.Sprintf(T("Redirect saved: %s now goes to %s."), from, target)
	if body["maintain_protocol"] == true {
		done = fmt.Sprintf(T("Redirect saved: %s now goes to %s, over the protocol the visitor used."), from, target)
	}
	return cdnFinishWrite(args, account, resp, "", done)
}

// anySlice turns a []string into the []any the JSON helpers read.
func anySlice(value any) []any {
	switch v := value.(type) {
	case []any:
		return v
	case []string:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, item)
		}
		return out
	}
	return nil
}

func cdnRedirectsRemove(args parsedArgs) error {
	id, err := cdnRedirectID(args)
	if err != nil {
		return err
	}
	if err := requireYes(args, T("delete a redirect")); err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodDelete, "advanced_managements/"+account+"/delete_redirect/"+id, nil, T("The redirect was not deleted"))
	if err != nil {
		return err
	}
	return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(T("Redirect %s deleted."), id))
}
