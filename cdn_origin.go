package main

// cdnctl cdn origin: the server the CDN fetches the account's content from
// (the panel's Origin page).
//
//	show   GET  /api/accounts/pull-cdn/{uuid}/show
//	set    POST /api/accounts/pull-cdn/{uuid}/update
//	check  GET  /api/accounts/origin_check?origin=
//
// The update route takes the whole form (address, both ports, host header,
// path, protocol, timeout) and writes every field, so set reads the current
// values and sends them back with what the flags change. The show answer
// carries the whole account; only the origin fields are printed.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

const cdnOriginUsage = "cdnctl cdn origin show|set|check|tls ... (see cdnctl help cdn origin)"

// cdnOriginFields are the account fields that describe the origin, in the
// order they are shown.
var cdnOriginFields = []string{
	"cache_origin_address", "cache_origin_http_port", "cache_origin_https_port",
	"cache_origin_host_header", "cache_origin_file_path", "only_protocol", "timeout", "cdn_method_type",
}

func init() {
	registerCdnSubcommand("origin", cmdCdnOrigin)
	addFlags("cdn", "address", "http_port", "https_port", "host_header", "path", "timeout")
	addSwitches("cdn", "keep_host_header", "https_only", "http_only", "both_protocols", "force")
}

func cmdCdnOrigin(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	if action == "tls" {
		return cmdCdnOriginTls(args)
	}
	if len(args.Positionals) > 1 {
		return cdnUsage(cdnOriginUsage)
	}
	switch action {
	case "show":
		return cdnOriginShow(args)
	case "set":
		return cdnOriginSet(args)
	case "check":
		return cdnOriginCheck(args)
	}
	return cdnUsage(cdnOriginUsage)
}

// cdnOriginRead returns the origin fields of the account and its origin DNS rows.
func cdnOriginRead(account string) (map[string]any, []map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/pull-cdn/"+account+"/show", nil, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, nil, err
	}
	stored := childMap(resp, "account")
	if refused, _ := apiRefused(resp); refused || stored == nil {
		return nil, nil, cdnRefusal(T("The origin could not be read"), resp)
	}
	origin := map[string]any{}
	for _, field := range cdnOriginFields {
		origin[field] = stored[field]
	}
	return origin, arrayMap(resp["origin_dns"]), nil
}

func cdnOriginShow(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	origin, dns, err := cdnOriginRead(account)
	if err != nil {
		return err
	}
	if jsonOut {
		rows := make([]any, 0, len(dns))
		for _, row := range dns {
			rows = append(rows, row)
		}
		return printJSON(map[string]any{"status": "success", "origin": origin, "origin_dns": rows})
	}
	if strval(origin["cache_origin_address"]) == "" {
		fmt.Println(T("This account has no origin yet. Set one with `cdnctl cdn origin set --address <host>`."))
		return nil
	}
	hostHeader := strval(origin["cache_origin_host_header"])
	if hostHeader == "" {
		hostHeader = T("the visitor's (the domain that was asked for)")
	}
	protocol := T("the visitor's (HTTP to the HTTP port, HTTPS to the HTTPS port)")
	switch strval(origin["only_protocol"]) {
	case "https":
		protocol = T("always HTTPS")
	case "http":
		protocol = T("always HTTP")
	}
	cdnTable([][]string{
		{T("ADDRESS"), cdnDash(strval(origin["cache_origin_address"]))},
		{T("HTTP PORT"), cdnDash(cdnID(origin["cache_origin_http_port"]))},
		{T("HTTPS PORT"), cdnDash(cdnID(origin["cache_origin_https_port"]))},
		{T("HOST HEADER"), terminalSafe(hostHeader)},
		{T("PATH"), cdnDash(strval(origin["cache_origin_file_path"]))},
		{T("PROTOCOL"), protocol},
		{T("TIMEOUT"), fmt.Sprintf(T("%s seconds"), cdnDash(cdnID(origin["timeout"])))},
	})
	for _, row := range dns {
		if message := strval(row["message"]); message != "" {
			fmt.Println(T("Warning:") + " " + terminalSafe(message))
		}
	}
	return nil
}

// cdnPortFlag reads a port flag: the stored value when the flag is absent,
// the fallback when nothing is stored.
func cdnPortFlag(args parsedArgs, key string, stored any, fallback int) (int, error) {
	raw, given := args.Options[key]
	if !given {
		if port := intOf(stored); port > 0 {
			return port, nil
		}
		return fallback, nil
	}
	port, ok := intFrom(raw)
	if !ok || port < 1 || port > 65535 {
		return 0, errExitMessage(2, fmt.Sprintf(T("--%s must be a port number between 1 and 65535."), strings.ReplaceAll(key, "_", "-")))
	}
	return port, nil
}

// cdnOriginAsk runs the API's origin check. A 422 is an address the API will
// not take; warnings is what it found in DNS (the name does not resolve, or it
// points back to the CDN).
func cdnOriginAsk(address string) (map[string]any, []string, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/origin_check?origin="+url.QueryEscape(address), nil, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, nil, err
	}
	if valid, _ := resp["valid"].(bool); !valid {
		message := firstString(resp, "message", "")
		if httpStatusOf(resp) != http.StatusUnprocessableEntity || message == "" {
			return resp, nil, cdnRefusal(T("The origin could not be checked"), resp)
		}
		return resp, nil, errExitMessage(1, fmt.Sprintf(T("%s cannot be used as an origin: %s"), terminalSafe(address), terminalSafe(message)))
	}
	delete(resp, "_http_status")
	return resp, cdnWarningLines(resp), nil
}

// cdnWarningLines are the sentences of an answer's warnings[].
func cdnWarningLines(resp map[string]any) []string {
	var lines []string
	for _, warning := range arrayMap(resp["warnings"]) {
		if message := strval(warning["message"]); message != "" {
			lines = append(lines, terminalSafe(message))
		}
	}
	return lines
}

func cdnOriginCheck(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	address := strings.TrimSpace(option(args, "address", ""))
	if address == "" || address == "true" {
		return cdnUsage("cdnctl cdn origin check --address <host or IP> [--format table|json]")
	}
	if err := needSession(); err != nil {
		return err
	}
	resp, warnings, err := cdnOriginAsk(address)
	if err != nil {
		return err
	}
	if jsonOut {
		if err := printJSON(resp); err != nil {
			return err
		}
	}
	if len(warnings) > 0 {
		if jsonOut {
			return errExit(1)
		}
		return errExitMessage(1, strings.Join(warnings, "\n"))
	}
	if !jsonOut {
		dns := childMap(resp, "dns")
		if addresses := cdnStringList(dns["addresses"]); len(addresses) > 0 && strval(dns["host"]) != "" {
			fmt.Printf(T("%s can be used as an origin: it resolves to %s.")+"\n", terminalSafe(address), terminalSafe(strings.Join(addresses, ", ")))
		} else {
			fmt.Printf(T("%s can be used as an origin.")+"\n", terminalSafe(address))
		}
	}
	return nil
}

func cdnOriginSet(args parsedArgs) error {
	const usage = "cdnctl cdn origin set [--address <host or IP>] [--http-port <n>] [--https-port <n>] [--host-header <name>|--keep-host-header] [--https-only|--http-only|--both-protocols] [--path </dir/>] [--timeout <seconds>] [--force] [--wait] [--account <uuid>]"
	protocolFlags := 0
	for _, key := range []string{"https_only", "http_only", "both_protocols"} {
		if args.Bools[key] {
			protocolFlags++
		}
	}
	hostHeader, hostHeaderGiven := args.Options["host_header"]
	if protocolFlags > 1 || (hostHeaderGiven && args.Bools["keep_host_header"]) || hostHeader == "true" {
		return cdnUsage(usage)
	}
	named := protocolFlags > 0 || hostHeaderGiven || args.Bools["keep_host_header"]
	for _, key := range []string{"address", "http_port", "https_port", "path"} {
		if value, given := args.Options[key]; given {
			if value == "true" || strings.TrimSpace(value) == "" {
				return cdnUsage(usage)
			}
			named = true
		}
	}
	// --timeout is also how long --wait waits; here it is the origin's.
	timeoutRaw, timeoutGiven := args.Options["timeout"]
	if !named && !timeoutGiven {
		return errExitMessage(2, T("Nothing to change: give at least one flag, e.g. --address. See what is set with `cdnctl cdn origin show`."))
	}
	path, pathGiven := args.Options["path"]
	if pathGiven && (!strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/")) {
		return errExitMessage(2, T("--path must start and end with a slash, e.g. --path /site/ (or / for the whole origin)."))
	}

	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	stored, _, err := cdnOriginRead(account)
	if err != nil {
		return err
	}

	// Every field no flag named goes back as it is stored.
	address := strings.TrimSpace(strval(stored["cache_origin_address"]))
	changedAddress := false
	if value, given := args.Options["address"]; given {
		changedAddress = strings.TrimSpace(value) != address
		address = strings.TrimSpace(value)
	}
	if address == "" {
		return errExitMessage(2, T("This account has no origin yet: --address is required."))
	}
	httpPort, err := cdnPortFlag(args, "http_port", stored["cache_origin_http_port"], 80)
	if err != nil {
		return err
	}
	httpsPort, err := cdnPortFlag(args, "https_port", stored["cache_origin_https_port"], 443)
	if err != nil {
		return err
	}
	if !pathGiven {
		if path = strval(stored["cache_origin_file_path"]); path == "" {
			path = "/"
		}
	}
	timeout := intOf(stored["timeout"])
	if timeoutGiven {
		seconds, ok := intFrom(timeoutRaw)
		if !ok || seconds < 1 || seconds > 3600 {
			return errExitMessage(2, fmt.Sprintf(T("--timeout must be between 1 and %d seconds."), 3600))
		}
		timeout = seconds
	} else if timeout <= 0 {
		timeout = 60
	}
	var header any // null: the visitor's Host header goes to the origin
	if value := strval(stored["cache_origin_host_header"]); value != "" {
		header = value
	}
	switch {
	case args.Bools["keep_host_header"]:
		header = nil
	case hostHeaderGiven:
		header = strings.TrimSpace(hostHeader)
	}
	protocol := strval(stored["only_protocol"])
	switch {
	case args.Bools["https_only"]:
		protocol = "https"
	case args.Bools["http_only"]:
		protocol = "http"
	case args.Bools["both_protocols"]:
		protocol = ""
	}
	body := map[string]any{
		"cache_origin_address":     address,
		"cache_origin_http_port":   httpPort,
		"cache_origin_https_port":  httpsPort,
		"cache_origin_host_header": header,
		"cache_origin_file_path":   path,
		"only_https":               protocol == "https",
		"only_http":                protocol == "http",
		"timeout":                  timeout,
	}

	// A new address is checked before it is saved: the save itself accepts a
	// name that does not resolve, or one that points back to the CDN.
	if changedAddress {
		_, warnings, err := cdnOriginAsk(address)
		if err != nil {
			return err
		}
		if len(warnings) > 0 && !args.Bools["force"] {
			return errExitMessage(1, T("Not saved:")+" "+strings.Join(warnings, "\n")+"\n"+T("To save this address anyway, run the command again with --force."))
		}
	}

	// The save answers no receipt; the mark taken before it is what --wait follows.
	mark, err := cdnMarkBeforeSave(args, account)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "accounts/pull-cdn/"+account+"/update", body, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return err
	}
	// status warning with saved: true is a save that went through with
	// something to say about the origin; without saved it is a refusal.
	if saved, _ := resp["saved"].(bool); !saved {
		if refused, _ := apiRefused(resp); refused || strval(resp["status"]) != "success" {
			return cdnRefusal(T("The origin was not changed"), resp)
		}
	}
	delete(resp, "_http_status")
	if jsonOut, _ := cdnJSONOut(args); !jsonOut {
		for _, warning := range cdnWarningLines(resp) {
			fmt.Fprintln(os.Stderr, T("Warning:")+" "+warning)
		}
	}
	// --timeout was the origin's here: the wait keeps its own default.
	waitArgs := args
	if timeoutGiven {
		waitArgs.Options = map[string]string{}
		for key, value := range args.Options {
			if key != "timeout" {
				waitArgs.Options[key] = value
			}
		}
	}
	done := fmt.Sprintf(T("Origin saved: %s (HTTP port %d, HTTPS port %d)."), terminalSafe(address), httpPort, httpsPort)
	return cdnFinishWrite(waitArgs, account, resp, mark, done)
}
