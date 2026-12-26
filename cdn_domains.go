package main

// cdnctl cdn domains: the hostnames an account serves (the panel's Domains tab).
//
//	list           GET  /api/cname/{uuid}
//	add            POST /api/cname/{uuid}/domainStore        {domain, certificate_creation_status}
//	add-subdomain  POST /api/cname/{uuid}/addSubdomain       {parent_id, sub, certificate_creation_status}
//	verify         POST /api/cname/{uuid}/check_verify_domain {cname_id}
//	connect-dns    POST /api/cname/{uuid}/connectHostnameDns  {cname_id}
//	retry-cert     POST /api/cname/{uuid}/tryCertificateNow   {cname_id}
//	  --after-dns-fix   .../restartCertificateAfterDnsFix     {cname_id}
//	set-cert       POST /api/cname/{uuid}/setCertificate      {cname_id, auto_cert_create | certificate_id}
//	http3          POST /api/cname/{uuid}/http3               {id, enabled}
//	serve          POST /api/cname/{uuid}/serve               {id}
//	rm             POST /api/cname/{uuid}/cnameDelete         {id, confirm_on_apps}
//	target         GET  /api/cname/{uuid}/getServiceDomain
//
// A domain is named by its name; the id the API wants is read from the list.

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const cdnDomainsUsage = "cdnctl cdn domains list|add|add-subdomain|verify|connect-dns|retry-cert|set-cert|http3|serve|rm|target|destinations|route|verify-route ... (see cdnctl help cdn domains)"

var cdnDigits = regexp.MustCompile(`^[0-9]{1,18}$`)

func init() {
	registerCdnSubcommand("domains", cmdCdnDomains)
	addFlags("cdn", "parent", "name", "certificate")
	addSwitches("cdn", "no_auto_cert", "after_dns_fix", "auto", "confirm_on_apps")
}

func cmdCdnDomains(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	switch action {
	case "list":
		return cdnDomainsList(args)
	case "add":
		return cdnDomainsAdd(args)
	case "add-subdomain":
		return cdnDomainsAddSubdomain(args)
	case "verify":
		return cdnDomainsVerify(args)
	case "connect-dns":
		return cdnDomainsConnectDNS(args)
	case "retry-cert":
		return cdnDomainsRetryCert(args)
	case "set-cert":
		return cdnDomainsSetCert(args)
	case "http3":
		return cdnDomainsHTTP3(args)
	case "serve":
		return cdnDomainsServe(args)
	case "rm":
		return cdnDomainsRemove(args)
	case "target":
		return cdnDomainsTarget(args)
	case "destinations":
		return cdnDestinationsList(args)
	case "route":
		return cdnDestinationsRoute(args)
	case "verify-route":
		return cdnDestinationsVerify(args)
	}
	return cdnUsage(cdnDomainsUsage)
}

// cdnHostArg is a hostname given on the command line: lower case, no trailing dot.
func cdnHostArg(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// cdnDomainArg reads the one domain a verb takes (the word after the verb).
// extra is how many more words the verb takes after it.
func cdnDomainArg(args parsedArgs, usage string, extra int) (string, error) {
	if len(args.Positionals) != 2+extra {
		return "", cdnUsage(usage)
	}
	name := cdnHostArg(args.Positionals[1])
	if name == "" {
		return "", cdnUsage(usage)
	}
	return name, nil
}

// cdnDomainRows reads the account's hostnames as one flat list: each domain,
// then the subdomains under it. stored asks for the answer the API already
// holds (no live DNS check), which is enough to find an id.
func cdnDomainRows(account string, stored bool) (map[string]any, []map[string]any, error) {
	path := "cname/" + account
	if stored {
		path += "?dns=stored"
	}
	resp, err := cdnCall(http.MethodGet, path, nil, T("The domains could not be read"))
	if err != nil {
		return nil, nil, err
	}
	var rows []map[string]any
	for _, domain := range arrayMap(resp["domains"]) {
		rows = append(rows, domain)
		for _, sub := range arrayMap(domain["subdomains"]) {
			sub["parent_domain"] = domain["domain"]
			rows = append(rows, sub)
		}
	}
	return resp, rows, nil
}

// cdnFindDomain resolves a name (or an ID from the list) to its row.
func cdnFindDomain(account, name string) (map[string]any, []map[string]any, error) {
	_, rows, err := cdnDomainRows(account, true)
	if err != nil {
		return nil, nil, err
	}
	var matches []map[string]any
	for _, row := range rows {
		if cdnDigits.MatchString(name) {
			if id, ok := intFrom(row["id"]); ok && fmt.Sprint(id) == name {
				matches = append(matches, row)
			}
			continue
		}
		if cdnHostArg(strval(row["domain"])) == name {
			matches = append(matches, row)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], rows, nil
	case 0:
		return nil, rows, errExitMessage(1, fmt.Sprintf(T("No domain named %s on this account. See its domains with `cdnctl cdn domains list`."), terminalSafe(name)))
	}
	ids := make([]string, 0, len(matches))
	for _, row := range matches {
		ids = append(ids, cdnID(row["id"]))
	}
	return nil, rows, errExitMessage(1, fmt.Sprintf(T("Several domains match %s (IDs: %s). Give the ID instead of the name."), terminalSafe(name), strings.Join(ids, ", ")))
}

// cdnID prints an id the API sent as a number or as a string.
func cdnID(value any) string {
	if id, ok := intFrom(value); ok {
		return fmt.Sprint(id)
	}
	return terminalSafe(strval(value))
}

// cdnIDValue is an id as the API takes it back: a number when it is one.
func cdnIDValue(value any) any {
	if id, ok := intFrom(value); ok {
		return id
	}
	return value
}

// ---- list ----

func cdnDomainDNSCell(row map[string]any) string {
	if required, _ := row["is_verification_required"].(bool); required {
		return T("not verified")
	}
	dns := childMap(row, "dns")
	state := firstString(dns, "verdict", "state", "")
	switch state {
	case "pointed":
		return T("pointed to the CDN")
	case "not_pointed":
		return T("not pointed")
	case "not_connected":
		return T("not connected")
	case "by_design":
		return T("as intended")
	}
	return T("unknown")
}

func cdnDomainCertCell(row map[string]any) string {
	state := childMap(row, "certificate_state")
	if state == nil {
		return cdnDash(strval(row["certificate_creation_status"]))
	}
	cell := ""
	if strval(state["https"]) == "working" {
		until := strval(state["valid_until"])
		if len(until) >= 10 {
			until = until[:10]
		}
		if until == "" {
			cell = T("valid")
		} else {
			cell = fmt.Sprintf(T("valid until %s"), terminalSafe(until))
		}
	} else {
		switch strval(state["https_reason"]) {
		case "expired":
			cell = T("expired")
		case "https_off":
			cell = T("HTTPS off in the rules")
		default:
			cell = T("none")
		}
	}
	switch strval(state["automation"]) {
	case "preparing":
		cell += ", " + T("being issued")
	case "waiting_dns":
		cell += ", " + T("waiting for DNS")
	case "failed":
		cell += ", " + T("last attempt failed")
	case "paused":
		cell += ", " + T("attempts stopped")
	}
	return cell
}

func cdnDomainHTTP3Cell(row map[string]any) string {
	http3 := childMap(row, "http3")
	if http3 == nil {
		return "-"
	}
	if off, _ := http3["off"].(bool); off {
		return "off"
	}
	if https, _ := http3["https"].(bool); !https {
		return "-"
	}
	return "on"
}

func cdnDomainsList(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn domains list [--account <uuid>] [--format table|json]")
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, rows, err := cdnDomainRows(account, false)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	if len(rows) == 0 {
		fmt.Println(T("This account has no domains yet. Add one with `cdnctl cdn domains add <domain>`."))
		return nil
	}
	target := cdnDash(strval(resp["account_server_name"]))
	unserved := map[string]bool{}
	if list, ok := resp["unserved"].([]any); ok {
		for _, id := range list {
			unserved[cdnID(id)] = true
		}
	}
	canServe, _ := resp["can_create_default_rule"].(bool)

	table := [][]string{{"ID", T("DOMAIN"), "DNS", T("CERTIFICATE"), "HTTP/3", T("CNAME TARGET")}}
	var unverified, ruleless []string
	for _, row := range rows {
		name := terminalSafe(strval(row["domain"]))
		table = append(table, []string{cdnID(row["id"]), name, cdnDomainDNSCell(row), cdnDomainCertCell(row), cdnDomainHTTP3Cell(row), target})
		if required, _ := row["is_verification_required"].(bool); required {
			unverified = append(unverified, name)
		} else if unserved[cdnID(row["id"])] && canServe {
			ruleless = append(ruleless, name)
		}
	}
	cdnTable(table)
	if len(unverified) > 0 {
		fmt.Printf(T("Not verified: %s. Prove the domain is yours with `cdnctl cdn domains verify <domain>`; until then nothing is served for it.")+"\n", strings.Join(unverified, ", "))
	}
	if len(ruleless) > 0 {
		fmt.Printf(T("No delivery rule serves: %s. Create the default rule with `cdnctl cdn domains serve <domain>`.")+"\n", strings.Join(ruleless, ", "))
	}
	return nil
}

// ---- add ----

func cdnDomainsAdd(args parsedArgs) error {
	const usage = "cdnctl cdn domains add <domain> [--no-auto-cert] [--wait] [--account <uuid>]"
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	if !hostnamePattern.MatchString(domain) || len(domain) > 253 {
		return errExitMessage(2, fmt.Sprintf(T("%s is not a valid domain name."), terminalSafe(domain)))
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodPost, "cname/"+account+"/domainStore", map[string]any{
		"domain":                      domain,
		"certificate_creation_status": !args.Bools["no_auto_cert"],
	}, T("The domain was not added"))
	if err != nil {
		return err
	}
	done := fmt.Sprintf(T("Added %s."), domain)
	if target := cdnServiceDomain(account); target != "" {
		done += "\n" + fmt.Sprintf(T("To send its visitors through the CDN, point %s to %s with a CNAME record at your DNS provider."), domain, target)
	}
	return cdnFinishWrite(args, account, resp, "", done)
}

// cdnServiceDomain is the name a domain's CNAME record points to; "" when it cannot be read.
func cdnServiceDomain(account string) string {
	resp, err := requestJSON(http.MethodGet, "cname/"+account+"/getServiceDomain", nil)
	if err != nil {
		return ""
	}
	if refused, _ := apiRefused(resp); refused {
		return ""
	}
	return terminalSafe(strval(resp["service_domain"]))
}

func cdnDomainsAddSubdomain(args parsedArgs) error {
	const usage = "cdnctl cdn domains add-subdomain --parent <domain> --name <label> [--no-auto-cert] [--wait] [--account <uuid>]"
	parent := cdnHostArg(option(args, "parent", ""))
	label := strings.ToLower(strings.TrimSpace(option(args, "name", "")))
	if len(args.Positionals) != 1 || parent == "" || parent == "true" || label == "" || label == "true" {
		return cdnUsage(usage)
	}
	if strings.Contains(label, ".") {
		return errExitMessage(2, T("--name is one label without dots (img for img.example.com). For a deeper name use `cdnctl cdn domains add <domain>`."))
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, parent)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodPost, "cname/"+account+"/addSubdomain", map[string]any{
		"parent_id":                   cdnIDValue(row["id"]),
		"sub":                         label,
		"certificate_creation_status": !args.Bools["no_auto_cert"],
	}, T("The subdomain was not added"))
	if err != nil {
		return err
	}
	return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(T("Added %s."), label+"."+cdnHostArg(strval(row["domain"]))))
}

// ---- verify ----

func cdnDomainsVerify(args parsedArgs) error {
	const usage = "cdnctl cdn domains verify <domain> [--wait] [--account <uuid>] [--format table|json]"
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, rows, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "cname/"+account+"/check_verify_domain", map[string]any{"cname_id": cdnIDValue(row["id"])}, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return err
	}
	if strval(resp["code"]) != "not_verified" {
		if refused, _ := apiRefused(resp); refused {
			return cdnRefusal(T("The domain could not be checked"), resp)
		}
		delete(resp, "_http_status")
		// A subdomain follows its domain: the answer names the one that was checked.
		checked := firstString(resp, "domain", domain)
		return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(T("%s is verified."), terminalSafe(checked)))
	}

	// Not verified yet: say what to put where. The subdomain's own row has no
	// values; its domain's row has them.
	checked := firstString(resp, "domain", domain)
	txt, meta := "", ""
	for _, candidate := range rows {
		if cdnHostArg(strval(candidate["domain"])) == cdnHostArg(checked) {
			if values := childMap(candidate, "verification"); values != nil {
				txt, meta = strval(values["txt"]), strval(values["meta"])
			}
		}
	}
	if txt == "" {
		data, dataErr := requestJSON(http.MethodPost, "domain_verification/getVerificationData", map[string]any{"account_uuid": option(args, "account", readConfig().Account), "domain": checked})
		if dataErr == nil {
			if values := childMap(data, "data"); values != nil {
				txt, meta = strval(values["txt_verification"]), strval(values["meta_verification"])
			}
		}
	}
	if jsonOut {
		delete(resp, "_http_status")
		resp["verification"] = map[string]any{"host": checked, "txt": txt, "meta": meta}
		if err := printJSON(resp); err != nil {
			return err
		}
		return errExit(1)
	}
	fmt.Printf(T("%s is not verified yet. Prove that the domain is yours in one of these two ways, then run this command again:")+"\n", terminalSafe(checked))
	if txt != "" {
		fmt.Printf(T("  DNS:      add a TXT record on %s with the value %s")+"\n", terminalSafe(checked), terminalSafe(txt))
	}
	if meta != "" {
		fmt.Printf(T("  Web page: put this tag in the <head> of http://%s/ : %s")+"\n", terminalSafe(checked), terminalSafe(meta))
	}
	if txt == "" && meta == "" {
		fmt.Println(T("The verification values could not be read; the panel's Domains page shows them."))
	}
	return errExit(1)
}

// ---- DNS and certificate of one domain ----

// cdnDomainWrite is the common body of a verb that posts {key: id} for one
// domain and answers a receipt.
func cdnDomainWrite(args parsedArgs, usage, route, idKey string, extra map[string]any, what, done string) error {
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	payload := map[string]any{idKey: cdnIDValue(row["id"])}
	for key, value := range extra {
		payload[key] = value
	}
	resp, err := cdnCall(http.MethodPost, "cname/"+account+"/"+route, payload, what)
	if err != nil {
		return err
	}
	return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(done, terminalSafe(strval(row["domain"]))))
}

func cdnDomainsConnectDNS(args parsedArgs) error {
	return cdnDomainWrite(args,
		"cdnctl cdn domains connect-dns <domain> [--wait] [--account <uuid>]",
		"connectHostnameDns", "cname_id", nil,
		T("The DNS record was not written"),
		T("The DNS record of %s now points to the CDN (in the DNS zone this account hosts)."))
}

func cdnDomainsServe(args parsedArgs) error {
	return cdnDomainWrite(args,
		"cdnctl cdn domains serve <domain> [--wait] [--account <uuid>]",
		"serve", "id", nil,
		T("The default rule was not created"),
		T("%s has a default delivery rule."))
}

func cdnDomainsRetryCert(args parsedArgs) error {
	const usage = "cdnctl cdn domains retry-cert <domain> [--after-dns-fix] [--account <uuid>] [--format table|json]"
	if args.Bools["after_dns_fix"] {
		return cdnDomainWrite(args, usage, "restartCertificateAfterDnsFix", "cname_id", nil,
			T("The certificate attempts were not restarted"),
			T("The certificate attempts for %s were restarted. Follow them with `cdnctl cdn domains list`."))
	}
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	// No receipt here: an attempt is started (or not), nothing is saved.
	resp, err := cdnCall(http.MethodPost, "cname/"+account+"/tryCertificateNow", map[string]any{"cname_id": cdnIDValue(row["id"])}, T("No certificate attempt was started"))
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	if strval(resp["status"]) == "success" {
		fmt.Printf(T("A certificate attempt for %s has started. Follow it with `cdnctl cdn domains list`.")+"\n", terminalSafe(strval(row["domain"])))
		return nil
	}
	// status info: an attempt is running already, or its check rule is still being published.
	fmt.Println(terminalSafe(firstString(resp, "message", strval(resp["code"]))))
	return nil
}

func cdnDomainsSetCert(args parsedArgs) error {
	const usage = "cdnctl cdn domains set-cert <domain> (--auto | --certificate <id>) [--wait] [--account <uuid>]"
	certificate := option(args, "certificate", "")
	auto := args.Bools["auto"]
	if auto == (certificate != "") {
		return cdnUsage(usage)
	}
	if !auto && !cdnDigits.MatchString(certificate) {
		return errExitMessage(2, T("--certificate takes the ID of an uploaded certificate; cdnctl cdn ssl list shows them."))
	}
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	payload := map[string]any{"cname_id": cdnIDValue(row["id"]), "auto_cert_create": auto}
	done := fmt.Sprintf(T("Automatic certificates are on for %s."), terminalSafe(strval(row["domain"])))
	if !auto {
		id, _ := intFrom(certificate)
		payload["certificate_id"] = id
		done = fmt.Sprintf(T("%s now uses certificate %s."), terminalSafe(strval(row["domain"])), certificate)
	}
	resp, err := cdnCall(http.MethodPost, "cname/"+account+"/setCertificate", payload, T("The certificate setting was not changed"))
	if err != nil {
		if needsDNS, _ := resp["requires_on_cloud"].(bool); needsDNS {
			exit, _ := isExitError(err)
			return errExitMessage(1, exit.message+"\n"+T("Connect its DNS record first with `cdnctl cdn domains connect-dns <domain>`, then run this again."))
		}
		return err
	}
	return cdnFinishWrite(args, account, resp, "", done)
}

func cdnDomainsHTTP3(args parsedArgs) error {
	const usage = "cdnctl cdn domains http3 <domain> (on|off) [--wait] [--account <uuid>]"
	domain, err := cdnDomainArg(args, usage, 1)
	if err != nil {
		return err
	}
	var enabled bool
	switch args.Positionals[2] {
	case "on":
		enabled = true
	case "off":
	default:
		return cdnUsage(usage)
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "cname/"+account+"/http3", map[string]any{"id": cdnIDValue(row["id"]), "enabled": enabled}, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return err
	}
	// The route answers 404 while the HTTP/3 setting is switched off on the installation.
	if httpStatusOf(resp) == http.StatusNotFound {
		return errFeatureOff()
	}
	if refused, _ := apiRefused(resp); refused {
		return cdnRefusal(T("The HTTP/3 setting was not changed"), resp)
	}
	delete(resp, "_http_status")
	name := terminalSafe(strval(row["domain"]))
	done := fmt.Sprintf(T("HTTP/3 is on for %s."), name)
	if !enabled {
		done = fmt.Sprintf(T("HTTP/3 is off for %s. A browser that already used HTTP/3 for it may keep doing so for up to an hour."), name)
	}
	return cdnFinishWrite(args, account, resp, "", done)
}

// ---- rm ----

func cdnDomainsRemove(args parsedArgs) error {
	const usage = "cdnctl cdn domains rm <domain> --yes [--confirm-on-apps] [--wait] [--account <uuid>]"
	domain, err := cdnDomainArg(args, usage, 0)
	if err != nil {
		return err
	}
	if err := requireYes(args, T("delete a domain and the subdomains under it")); err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, _, err := cdnFindDomain(account, domain)
	if err != nil {
		return err
	}
	what := T("The domain was not deleted")
	payload := map[string]any{"id": cdnIDValue(row["id"])}
	headers := map[string]string{"Accept-Language": resolveLang()}
	resp, err := requestJSONWithHeaders(http.MethodPost, "cname/"+account+"/cnameDelete", payload, headers)
	if err != nil {
		return err
	}
	// A domain an app serves is deleted only with the token of the list the API
	// answered: the owner sees which app loses which name first.
	if strval(resp["status"]) == "confirm" {
		var served []string
		for _, entry := range arrayMap(resp["on_apps"]) {
			served = append(served, "  "+terminalSafe(strval(entry["host"]))+" -> "+terminalSafe(strval(entry["app"])))
		}
		if !args.Bools["confirm_on_apps"] {
			return errExitMessage(1, T("Not deleted: an app serves these names right now.")+"\n"+strings.Join(served, "\n")+"\n"+T("To delete them anyway, run the command again with --confirm-on-apps."))
		}
		payload["confirm_on_apps"] = resp["confirm_token"]
		resp, err = requestJSONWithHeaders(http.MethodPost, "cname/"+account+"/cnameDelete", payload, headers)
		if err != nil {
			return err
		}
	}
	if refused, _ := apiRefused(resp); refused {
		return cdnRefusal(what, resp)
	}
	delete(resp, "_http_status")
	name := cdnHostArg(strval(row["domain"]))
	done := fmt.Sprintf(T("Deleted %s."), terminalSafe(name))
	var also []string
	for removed := range childMap(resp, "cleanup") {
		if cdnHostArg(removed) != name {
			also = append(also, terminalSafe(removed))
		}
	}
	if len(also) > 0 {
		sort.Strings(also)
		done += "\n" + fmt.Sprintf(T("Deleted with it: %s."), strings.Join(also, ", "))
	}
	return cdnFinishWrite(args, account, resp, "", done)
}

// ---- target ----

func cdnDomainsTarget(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return cdnUsage("cdnctl cdn domains target [--account <uuid>] [--format table|json]")
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodGet, "cname/"+account+"/getServiceDomain", nil, T("The CNAME target could not be read"))
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	fmt.Printf(T("Point each of your domains to this name with a CNAME record: %s")+"\n", terminalSafe(strval(resp["service_domain"])))
	return nil
}
