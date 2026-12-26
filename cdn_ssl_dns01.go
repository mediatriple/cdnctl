package main

// cdnctl cdn ssl dns01: an edge certificate for a domain that does not point
// to the CDN yet, proven with TXT records at the domain's DNS provider.
//
//	start   POST /api/certificates/{uuid}/dns01/init   {domain, sans}
//	status  GET  /api/certificates/{uuid}/dns01/status?domain=
//	finish  POST .../dns01/check-propagation, POST .../dns01/validate,
//	        GET  .../dns01/poll, POST .../dns01/finalize, POST .../dns01/deploy
//
// The request moves PENDING -> DNS_READY -> VALIDATING -> VALIDATED -> ISSUED
// -> DEPLOYED (or FAILED). finish reads where it stands and does the steps
// that are left, so it can be run again after any stop. These routes answer
// {error: "..."} with HTTP 404, 422 or 500, not the status/message pair of the
// rest of the API.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const cdnDns01Usage = "cdnctl cdn ssl dns01 start|status|finish --domain <domain> ... (see cdnctl help cdn ssl dns01)"

func init() {
	addFlags("cdn", "domain", "san")
}

func cmdCdnSslDns01(args parsedArgs) error {
	if len(args.Positionals) != 2 {
		return cdnUsage(cdnDns01Usage)
	}
	verb := args.Positionals[1]
	if verb != "start" && verb != "status" && verb != "finish" {
		return cdnUsage(cdnDns01Usage)
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	domain := cdnHostArg(option(args, "domain", ""))
	if !hostnamePattern.MatchString(domain) {
		return cdnUsage("cdnctl cdn ssl dns01 " + verb + " --domain <domain> [--account <uuid>]")
	}
	sans := cdnListFlag(args, "san")
	for _, san := range sans {
		if !hostnamePattern.MatchString(strings.TrimPrefix(san, "*.")) {
			return errExitMessage(2, fmt.Sprintf(T("%s is not a valid domain name."), terminalSafe(san)))
		}
	}
	timeout, err := cdnTimeout(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	switch verb {
	case "start":
		return cdnDns01Start(args, account, domain, sans, jsonOut)
	case "status":
		return cdnDns01Status(account, domain, jsonOut)
	}
	return cdnDns01Finish(account, domain, timeout, jsonOut)
}

// cdnDns01Call sends one request of the DNS-01 routes. Their refusal is an
// HTTP status with {error}; what is the sentence that says what was not done.
func cdnDns01Call(method, account, route, domain string, payload map[string]any, what string) (map[string]any, error) {
	path := "certificates/" + account + "/dns01/" + route
	if method == http.MethodGet {
		path += "?domain=" + url.QueryEscape(domain)
		payload = nil
	}
	resp, err := requestJSONWithHeaders(method, path, payload, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, err
	}
	code := httpStatusOf(resp)
	if code == http.StatusUnauthorized || code == http.StatusForbidden || code == 0 {
		return resp, cdnRefusal(what, resp)
	}
	if code >= 400 {
		return resp, errExitMessage(1, what+": "+terminalSafe(firstString(resp, "error", "message", T("unexpected response from the API"))))
	}
	delete(resp, "_http_status")
	return resp, nil
}

// cdnDns01Challenge reads the open request of a domain; nil when there is none.
func cdnDns01Challenge(account, domain string) (map[string]any, error) {
	resp, err := cdnDns01Call(http.MethodGet, account, "status", domain, nil, T("The certificate request could not be read"))
	if err != nil {
		return nil, err
	}
	return childMap(resp, "challenge"), nil
}

// cdnDns01Records prints the TXT records a request asks for.
func cdnDns01Records(challenge map[string]any) {
	table := [][]string{{T("TYPE"), T("NAME"), T("VALUE")}}
	for _, record := range arrayMap(challenge["txt_records"]) {
		table = append(table, []string{"TXT", cdnDash(strval(record["name"])), cdnDash(strval(record["value"]))})
	}
	cdnTable(table)
}

func cdnDns01Start(args parsedArgs, account, domain string, sans []string, jsonOut bool) error {
	// A new request replaces the open one and its TXT values: an open request
	// is shown as it is unless --force asks for a new one.
	challenge, err := cdnDns01Challenge(account, domain)
	if err != nil {
		return err
	}
	fresh := challenge == nil || args.Bools["force"]
	if fresh {
		payload := map[string]any{"domain": domain}
		if len(sans) > 0 {
			payload["sans"] = append([]string{domain}, sans...)
		}
		if challenge, err = cdnDns01Call(http.MethodPost, account, "init", domain, payload, T("The certificate request was not started")); err != nil {
			return err
		}
	}
	if jsonOut {
		return printJSON(map[string]any{"challenge": challenge, "started": fresh})
	}
	names := terminalSafe(strings.Join(cdnStringList(challenge["sans"]), ", "))
	if fresh {
		fmt.Printf(T("A certificate request for %s is open. Add these records at the DNS provider of the domain:")+"\n", names)
	} else {
		fmt.Printf(T("A certificate request for %s is already open (%s). These are its records; --force starts a new request with new values:")+"\n", names, terminalSafe(strval(challenge["status"])))
	}
	cdnDns01Records(challenge)
	fmt.Printf(T("When the records are in place, run: cdnctl cdn ssl dns01 finish --domain %s")+"\n", domain)
	return nil
}

func cdnDns01Status(account, domain string, jsonOut bool) error {
	challenge, err := cdnDns01Challenge(account, domain)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(map[string]any{"challenge": challenge})
	}
	if challenge == nil {
		fmt.Printf(T("No certificate request is open for %s. A finished one is in `cdnctl cdn ssl list`; start one with `cdnctl cdn ssl dns01 start`.")+"\n", domain)
		return nil
	}
	fmt.Printf(T("Certificate request for %s: %s")+"\n", terminalSafe(strings.Join(cdnStringList(challenge["sans"]), ", ")), cdnDns01StateSentence(strval(challenge["status"])))
	if message := strval(challenge["error_message"]); message != "" {
		fmt.Println(terminalSafe(message))
	}
	if status := strval(challenge["status"]); status == "PENDING" || status == "DNS_READY" {
		cdnDns01Records(challenge)
	}
	return nil
}

func cdnDns01StateSentence(status string) string {
	switch status {
	case "PENDING":
		return T("waiting for the TXT records to appear in DNS")
	case "DNS_READY":
		return T("the TXT records are in DNS; ready to be validated")
	case "VALIDATING":
		return T("the certificate authority is checking the records")
	case "VALIDATED":
		return T("validated; the certificate is ready to be issued")
	case "ISSUED":
		return T("the certificate is issued; ready to be installed")
	case "DEPLOYED":
		return T("the certificate is issued and installed")
	}
	return terminalSafe(status)
}

// cdnDns01Finish does the steps that are left, one request each, and stops
// with exit 1 at the first that does not go through, naming it.
func cdnDns01Finish(account, domain string, timeoutSeconds int, jsonOut bool) error {
	challenge, err := cdnDns01Challenge(account, domain)
	if err != nil {
		return err
	}
	if challenge == nil {
		return errExitMessage(1, fmt.Sprintf(T("No certificate request is open for %s. Start one with `cdnctl cdn ssl dns01 start`."), domain))
	}
	say := func(line string) {
		if !jsonOut {
			fmt.Println(line)
		}
	}
	stopped := func(step string) string {
		return fmt.Sprintf(T("The certificate request stopped at step %s"), step)
	}
	payload := map[string]any{"domain": domain}
	deadline := clock().Add(time.Duration(timeoutSeconds) * time.Second)
	var steps []any
	// Each state has one step; the loop ends when the certificate is installed.
	for guard := 0; guard < 12; guard++ {
		status := strval(challenge["status"])
		var resp map[string]any
		switch status {
		case "PENDING":
			steps = append(steps, "check-propagation")
			if resp, err = cdnDns01Call(http.MethodPost, account, "check-propagation", domain, payload, stopped("check-propagation")); err != nil {
				return err
			}
			if propagated, _ := resp["propagated"].(bool); !propagated {
				if jsonOut {
					_ = printJSON(map[string]any{"challenge": childMap(resp, "challenge"), "steps": steps, "finished": false})
					return errExit(1)
				}
				cdnDns01Records(challenge)
				return errExitMessage(1, T("These TXT records are not visible in DNS yet. Add them at the DNS provider of the domain, give DNS a few minutes, and run the command again."))
			}
			say(T("The TXT records are in DNS."))
		case "DNS_READY":
			steps = append(steps, "validate")
			if resp, err = cdnDns01Call(http.MethodPost, account, "validate", domain, payload, stopped("validate")); err != nil {
				return err
			}
			say(T("Validation was requested."))
		case "VALIDATING":
			steps = append(steps, "poll")
			if resp, err = cdnDns01Call(http.MethodGet, account, "poll", domain, nil, stopped("poll")); err != nil {
				return err
			}
			if strval(resp["validation_status"]) == "pending" {
				if !cdnPauseBeforeNextLook(deadline) {
					return errExitMessage(1, fmt.Sprintf(T("The certificate authority did not answer within %d seconds. Nothing is lost: run the command again."), timeoutSeconds))
				}
				guard-- // waiting is not a step
			}
		case "VALIDATED":
			steps = append(steps, "finalize")
			if resp, err = cdnDns01Call(http.MethodPost, account, "finalize", domain, payload, stopped("finalize")); err != nil {
				return err
			}
			say(T("The certificate is issued."))
		case "ISSUED":
			steps = append(steps, "deploy")
			if resp, err = cdnDns01Call(http.MethodPost, account, "deploy", domain, payload, stopped("deploy")); err != nil {
				return err
			}
		case "DEPLOYED":
			if jsonOut {
				return printJSON(map[string]any{"challenge": challenge, "steps": steps, "finished": true})
			}
			fmt.Printf(T("The certificate for %s is installed and is being published to the edge. It ends on %s; see it with `cdnctl cdn ssl list`.")+"\n",
				terminalSafe(strings.Join(cdnStringList(challenge["sans"]), ", ")), cdnDash(strval(challenge["cert_expires_at"])))
			return nil
		default:
			// FAILED, or a state this version does not know.
			reason := firstString(challenge, "error_message", status)
			return errExitMessage(1, fmt.Sprintf(T("The certificate request failed: %s. Start a new one with `cdnctl cdn ssl dns01 start`."), terminalSafe(reason)))
		}
		if next := childMap(resp, "challenge"); next != nil {
			challenge = next
		}
	}
	return errExitMessage(1, T("The certificate request did not move on. Look at it with `cdnctl cdn ssl dns01 status` and run the command again."))
}
