package main

// cdnctl cdn origin tls: how the edge and the origin prove themselves to each
// other over HTTPS (the panel's Origin security card).
//
//	show  GET /api/accounts/{uuid}/origin-tls
//	set   PUT /api/accounts/{uuid}/origin-tls  {client_cert, verify, verify_ca, verify_name, custom_ca_pem}
//
// client_cert: off | shared | account (the certificate the edge presents to
// the origin). verify: the edge checks the origin's certificate, against the
// public CAs (system) or the customer's own (custom). Both routes are behind
// the origin_tls feature switch: off, they answer the panel's 404 page. The
// PUT takes the whole form and treats a field left out as off, so set reads
// the state first and sends it back with what the flags change.

import (
	"fmt"
	"net/http"
	"strings"
)

func init() {
	addFlags("cdn", "client_cert", "verify", "verify_ca", "verify_name", "ca_file")
}

func cmdCdnOriginTls(args parsedArgs) error {
	const usage = "cdnctl cdn origin tls show|set ... (see cdnctl help cdn origin tls)"
	if len(args.Positionals) != 2 {
		return cdnUsage(usage)
	}
	switch args.Positionals[1] {
	case "show":
		return cdnOriginTlsShow(args)
	case "set":
		return cdnOriginTlsSet(args)
	}
	return cdnUsage(usage)
}

// cdnOriginTlsCall sends one request of the two routes; a switched-off
// feature is its own sentence.
func cdnOriginTlsCall(method, account string, payload map[string]any, what string) (map[string]any, error) {
	resp, err := requestJSONWithHeaders(method, "accounts/"+account+"/origin-tls", payload, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, err
	}
	if featureOff(resp) {
		return nil, errFeatureOff()
	}
	if refused, _ := apiRefused(resp); refused {
		return resp, cdnRefusal(what, resp)
	}
	delete(resp, "_http_status")
	return resp, nil
}

// cdnOriginTlsReason is the sentence for a reason the API gives as a code.
func cdnOriginTlsReason(code string) string {
	switch code {
	case "origin_tls_not_pull":
		return T("These settings apply to an account whose content comes from an origin server (pull).")
	case "origin_tls_needs_https_origin":
		return T("These settings need an origin reached over HTTPS: see `cdnctl cdn origin show`.")
	}
	return terminalSafe(code)
}

func cdnOnOff(on bool) string {
	if on {
		return T("on")
	}
	return T("off")
}

func cdnOriginTlsShow(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnOriginTlsCall(http.MethodGet, account, nil, T("The origin TLS settings could not be read"))
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	state := childMap(resp, "origin_tls")
	edge := childMap(state, "edge")
	verify, _ := state["verify"].(bool)
	edgeVerify, _ := edge["verify"].(bool)
	atEdge := func(requested, live string) string {
		if requested == live {
			return requested
		}
		return requested + " " + fmt.Sprintf(T("(at the edge now: %s)"), live)
	}
	ca := "-"
	if verify {
		ca = terminalSafe(firstString(state, "verify_ca", "system"))
	}
	cdnTable([][]string{
		{T("CLIENT CERTIFICATE"), atEdge(terminalSafe(firstString(state, "client_cert", "off")), terminalSafe(firstString(edge, "client_cert", "off")))},
		{T("VERIFY ORIGIN"), atEdge(cdnOnOff(verify), cdnOnOff(edgeVerify))},
		{T("VERIFY AGAINST"), ca},
		{T("VERIFY NAME"), cdnDash(strval(state["verify_name"]))},
		{T("EDGE CERTIFICATE NAME"), cdnDash(strval(state["pin_cn"]))},
		{T("CA TO TRUST AT THE ORIGIN"), cdnDash(strval(state["ca_bundle_url"]))},
	})
	for _, reason := range cdnStringList(state["reasons"]) {
		fmt.Println(cdnOriginTlsReason(reason))
	}
	return nil
}

func cdnOriginTlsSet(args parsedArgs) error {
	const usage = "cdnctl cdn origin tls set [--client-cert off|shared|account] [--verify on|off] [--verify-ca system|custom] [--verify-name <name>] [--ca-file ca.pem] [--wait] [--account <uuid>]"
	given := 0
	for _, key := range []string{"client_cert", "verify", "verify_ca", "verify_name", "ca_file"} {
		if value, ok := args.Options[key]; ok {
			if value == "true" || strings.TrimSpace(value) == "" {
				return cdnUsage(usage)
			}
			given++
		}
	}
	if given == 0 {
		return cdnUsage(usage)
	}
	clientCert := strings.ToLower(option(args, "client_cert", ""))
	if clientCert != "" && clientCert != "off" && clientCert != "shared" && clientCert != "account" {
		return errExitMessage(2, T("--client-cert is off, shared (the certificate every account can use) or account (a certificate of this account alone)."))
	}
	verifyFlag := strings.ToLower(option(args, "verify", ""))
	if verifyFlag != "" && verifyFlag != "on" && verifyFlag != "off" {
		return errExitMessage(2, T("--verify is on or off."))
	}
	verifyCA := strings.ToLower(option(args, "verify_ca", ""))
	if verifyCA != "" && verifyCA != "system" && verifyCA != "custom" {
		return errExitMessage(2, T("--verify-ca is system (the public certificate authorities) or custom (your own, given with --ca-file)."))
	}
	caPem := ""
	if path := option(args, "ca_file", ""); path != "" {
		var err error
		if caPem, err = cdnPemFile(path, "CERTIFICATE", T("%s is not a certificate in PEM form. --ca-file takes the CA certificates your origin's certificate is signed by.")); err != nil {
			return err
		}
		if verifyCA == "" {
			verifyCA = "custom"
		}
	}

	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	current, err := cdnOriginTlsCall(http.MethodGet, account, nil, T("The origin TLS settings could not be read"))
	if err != nil {
		return err
	}
	state := childMap(current, "origin_tls")
	// Every field no flag named goes back as it is stored.
	body := map[string]any{
		"client_cert": firstString(state, "client_cert", "off"),
		"verify":      state["verify"] == true,
		"verify_ca":   firstString(state, "verify_ca", "system"),
		"verify_name": state["verify_name"],
	}
	if clientCert != "" {
		body["client_cert"] = clientCert
	}
	if verifyFlag != "" {
		body["verify"] = verifyFlag == "on"
	}
	if verifyCA != "" {
		body["verify_ca"] = verifyCA
	}
	if name, ok := args.Options["verify_name"]; ok {
		body["verify_name"] = cdnHostArg(name)
	} else if childMap(state, "origin")["is_ip"] == false {
		// The API takes a name to check only for an origin given by its IP
		// address; one stored from before would have the whole save refused.
		delete(body, "verify_name")
	}
	if caPem != "" {
		body["custom_ca_pem"] = caPem // left out, the stored CA is kept
	}

	mark, err := cdnMarkBeforeSave(args, account)
	if err != nil {
		return err
	}
	resp, err := cdnOriginTlsCall(http.MethodPut, account, body, T("The origin TLS settings were not changed"))
	if err != nil {
		return err
	}
	saved := childMap(resp, "origin_tls")
	pending := childMap(saved, "pending")
	done := fmt.Sprintf(T("Origin TLS saved: client certificate %s, origin certificate check %s."), terminalSafe(firstString(saved, "client_cert", "off")), cdnOnOff(saved["verify"] == true))
	if deployed, _ := resp["deployed"].(bool); !deployed {
		if pending["cert"] == true || pending["ca"] == true {
			// Saved, and waiting for the certificate or the CA to be in place
			// on every edge; the API publishes it by itself then.
			done += "\n" + T("It takes effect when the certificate is ready on every edge; that happens by itself. See where it stands with `cdnctl cdn origin tls show`.")
			if jsonOut, _ := cdnJSONOut(args); jsonOut {
				return printJSON(resp)
			}
			fmt.Println(done)
			return nil
		}
		resp["deploy"] = map[string]any{"queued": false, "reason": "unchanged"}
	}
	return cdnFinishWrite(args, account, resp, mark, done)
}
