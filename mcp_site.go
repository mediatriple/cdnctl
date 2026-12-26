package main

// The MCP tools of the cdn family and of the cert verbs added with it. Every
// read is a tool; a tool that changes something needs "confirm": true and says
// so in its description; nothing here returns a secret.

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
)

func init() {
	account := mcpAccountProp

	registerMcpTool(mcpTool{
		Name:        "cdn_status",
		Description: "Where the account's saved CDN configuration stands at the edge: live, publishing, failed (with the reason), paused, unpublished or unknown. With since (the saved_at a save returned) the answer says whether that save is at the edge (covers). Read-only.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"since":   map[string]any{"type": "string", "description": "saved_at of a save, as its answer gave it"},
		}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"status"}, siteMcpOpt(args, "since"), nil)
	})
	registerMcpTool(mcpTool{
		Name:        "cdn_publish",
		Description: "Publish the account's CDN configuration as it is saved, for a publish that failed or never started. With wait it follows the publish until it is live at the edge. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"wait":    map[string]any{"type": "boolean", "description": "Follow the publish until it is live at the edge (up to 300 seconds)"},
			"confirm": mcpConfirmProperty(),
		}),
	}, func(args map[string]any) (any, *rpcError) {
		if rerr := mcpConfirm(args, "publish the account's saved configuration to the edge"); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"publish"}, nil, siteMcpSwitches(args, "wait"))
	})

	// ---- domains ----
	domain := map[string]any{"type": "string", "description": "The domain name, e.g. www.example.com (or its ID from domains_list)"}
	wait := map[string]any{"type": "boolean", "description": "Follow the publish until the change is live at the edge (up to 300 seconds)"}

	registerMcpTool(mcpTool{
		Name:        "domains_list",
		Description: "List the domains and subdomains the account serves: ID, whether DNS points to the CDN (dns.verdict), the certificate state, HTTP/3, the CNAME target (account_server_name), and for an unverified domain the TXT value and page tag that prove ownership (verification). Read-only.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"domains", "list"}, nil, nil)
	})
	registerMcpTool(mcpTool{
		Name:        "domain_add",
		Description: "Add a domain to the account. A name under a domain the account has becomes its subdomain. A certificate is issued automatically unless auto_cert is false. A new domain serves nothing until it is verified (domain_verify). Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":   account,
			"domain":    map[string]any{"type": "string", "description": "The domain to add, e.g. www.example.com"},
			"auto_cert": map[string]any{"type": "boolean", "description": "Issue and renew its certificate automatically (default true)"},
			"wait":      wait,
			"confirm":   mcpConfirmProperty(),
		}, "domain"),
	}, func(args map[string]any) (any, *rpcError) {
		name := mcpString(args, "domain")
		if rerr := mcpConfirm(args, "add the domain "+name+" to the account"); rerr != nil {
			return nil, rerr
		}
		switches := siteMcpSwitches(args, "wait")
		if !mcpBool(args, "auto_cert", true) {
			switches = append(switches, "--no-auto-cert")
		}
		return siteMcpCdn(args, []string{"domains", "add", name}, nil, switches)
	})
	registerMcpTool(mcpTool{
		Name:        "domain_verify",
		Description: "Check the proof that a domain belongs to the account's owner. When the proof is found the domain's hostnames get their delivery rule and are published. When it is missing the answer is an error that carries the TXT record value and the page tag, either of which proves it. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{"account": account, "domain": domain, "wait": wait, "confirm": mcpConfirmProperty()}, "domain"),
	}, func(args map[string]any) (any, *rpcError) {
		name := mcpString(args, "domain")
		if rerr := mcpConfirm(args, "check the ownership of "+name+" and, once it is proven, publish its hostnames"); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"domains", "verify", name}, nil, siteMcpSwitches(args, "wait"))
	})
	registerMcpTool(mcpTool{
		Name:        "domain_http3",
		Description: "Turn HTTP/3 (QUIC) on or off for one domain. Not available on every installation. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"domain":  domain,
			"enabled": map[string]any{"type": "boolean", "description": "true: on, false: off"},
			"wait":    wait,
			"confirm": mcpConfirmProperty(),
		}, "domain", "enabled"),
	}, func(args map[string]any) (any, *rpcError) {
		name := mcpString(args, "domain")
		enabled, given := args["enabled"].(bool)
		if !given {
			return nil, &rpcError{Code: -32602, Message: "enabled is required: true or false"}
		}
		state := "off"
		if enabled {
			state = "on"
		}
		if rerr := mcpConfirm(args, "turn HTTP/3 "+state+" for "+name); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"domains", "http3", name, state}, nil, siteMcpSwitches(args, "wait"))
	})
	registerMcpTool(mcpTool{
		Name:        "domain_delete",
		Description: "Delete a domain of the account, with the subdomains under it. A domain that an app serves is refused with the list of apps unless confirm_on_apps is true. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":         account,
			"domain":          domain,
			"confirm_on_apps": map[string]any{"type": "boolean", "description": "Delete even when an app serves the domain. Ask the user first, naming the apps the refusal listed."},
			"wait":            wait,
			"confirm":         mcpConfirmProperty(),
		}, "domain"),
	}, func(args map[string]any) (any, *rpcError) {
		name := mcpString(args, "domain")
		if rerr := mcpConfirm(args, "delete the domain "+name+" and the subdomains under it"); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"domains", "rm", name}, nil, append(siteMcpSwitches(args, "confirm_on_apps", "wait"), "--yes"))
	})

	// ---- delivery rules ----
	registerMcpTool(mcpTool{
		Name:        "rule_show",
		Description: "One delivery rule as JSON, in the rule file form that rule_validate and rule_save take (where the installation does not offer that form: the rule as it is stored, and the answer says so). A stored secret reads \"(set)\", and so does the value of a header sent to the origin (masked_headers names them): sent back unchanged with an update it keeps what is stored. The list of rules with their ids: rules_list. Read-only.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"id":      map[string]any{"type": "string", "description": "Rule ID, from rules_list"},
		}, "id"),
	}, func(args map[string]any) (any, *rpcError) {
		id := siteMcpID(args, "id")
		if id == "" {
			return nil, &rpcError{Code: -32602, Message: "id is required: the rule's ID, from rules_list"}
		}
		answer, rerr := siteMcpCdn(args, []string{"advanced-rules", "show"}, []string{"--id=" + id}, nil)
		return mcpMaskRules(answer), rerr
	})
	registerMcpTool(mcpTool{
		Name:        "rule_options",
		Description: "What a delivery rule may name on this account: its domains (server_domain_names), the apps usable as an origin (origin_container_app_uuid), the cache and security presets. Read-only.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"advanced-rules", "options"}, nil, nil)
	})
	ruleProps := func(extra map[string]any) map[string]any {
		props := map[string]any{
			"account": account,
			"rule":    map[string]any{"type": "object", "description": "The rule, in the shape the rule file has (type, path_regex, server_domain_names, ...); rule_show answers an existing rule in this shape"},
			"file":    map[string]any{"type": "string", "description": "Path of a rule JSON file on this computer, in place of rule"},
		}
		for key, prop := range extra {
			props[key] = prop
		}
		return props
	}
	// ruleCall runs validate, create or update on a rule given inline or as a file.
	ruleCall := func(args map[string]any, verb, id string, switches []string) (any, *rpcError) {
		file := mcpString(args, "file")
		if rule, inline := args["rule"].(map[string]any); inline {
			temp, err := siteMcpTempJSON(rule)
			if err != nil {
				return nil, &rpcError{Code: -32603, Message: "the rule could not be written to a temporary file: " + err.Error()}
			}
			defer os.Remove(temp)
			file = temp
		}
		if file == "" {
			return nil, &rpcError{Code: -32602, Message: "rule (an object) or file (a path) is required"}
		}
		options := []string{"--file=" + file}
		if id != "" {
			options = append(options, "--id="+id)
		}
		return siteMcpCdn(args, []string{"advanced-rules", verb}, options, switches)
	}
	registerMcpTool(mcpTool{
		Name:        "rule_validate",
		Description: "Would this delivery rule be accepted? Runs the validation the save runs, on a rule given inline (rule) or as a JSON file (file), and writes nothing. With id it is the check of an update of that rule: its own path is no collision and its stored secrets pass as \"(set)\". Read-only.",
		InputSchema: objSchema(ruleProps(map[string]any{
			"id": map[string]any{"type": "string", "description": "Rule ID when the rule is a change of an existing rule; omit for a new rule"},
		})),
	}, func(args map[string]any) (any, *rpcError) {
		return ruleCall(args, "validate", siteMcpID(args, "id"), nil)
	})
	registerMcpTool(mcpTool{
		Name:        "rule_save",
		Description: "Create a delivery rule, or with id update that rule, from a rule given inline (rule) or as a JSON file (file). The rule is validated first and saved only when it passes; to check it without saving use rule_validate. A change that would leave a domain with no rule is refused with the list of those domains unless confirm_uncovered is true. Needs confirm: true.",
		InputSchema: objSchema(ruleProps(map[string]any{
			"id":                map[string]any{"type": "string", "description": "Rule ID to update; omit to create a rule"},
			"confirm_uncovered": map[string]any{"type": "boolean", "description": "Save even when a domain is left with no rule. Ask the user first, naming the domains the refusal listed."},
			"wait":              wait,
			"confirm":           mcpConfirmProperty(),
		})),
	}, func(args map[string]any) (any, *rpcError) {
		id := siteMcpID(args, "id")
		what := "create a delivery rule"
		verb := "create"
		if id != "" {
			what = "change delivery rule " + id
			verb = "update"
		}
		if rerr := mcpConfirm(args, what); rerr != nil {
			return nil, rerr
		}
		return ruleCall(args, verb, id, siteMcpSwitches(args, "confirm_uncovered", "wait"))
	})
	registerMcpTool(mcpTool{
		Name:        "rule_delete",
		Description: "Delete one delivery rule. When it is the last rule that serves a domain the delete is refused with the list of those domains unless confirm_uncovered is true. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":           account,
			"id":                map[string]any{"type": "string", "description": "Rule ID, from rules_list"},
			"confirm_uncovered": map[string]any{"type": "boolean", "description": "Delete even when a domain is left with no rule. Ask the user first, naming the domains the refusal listed."},
			"wait":              wait,
			"confirm":           mcpConfirmProperty(),
		}, "id"),
	}, func(args map[string]any) (any, *rpcError) {
		id := siteMcpID(args, "id")
		if id == "" {
			return nil, &rpcError{Code: -32602, Message: "id is required: the rule's ID, from rules_list"}
		}
		if rerr := mcpConfirm(args, "delete delivery rule "+id); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"advanced-rules", "delete"}, []string{"--id=" + id}, append(siteMcpSwitches(args, "confirm_uncovered", "wait"), "--yes"))
	})

	// ---- redirects ----
	registerMcpTool(mcpTool{
		Name:        "redirects_list",
		Description: "The account's domain redirects: id, requests (the domains), requests_types (http, https), target, maintain_protocol. Read-only.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"redirects", "list"}, nil, nil)
	})
	registerMcpTool(mcpTool{
		Name:        "redirect_add",
		Description: "Send every request for one or more of the account's domains to another domain. to is a domain, not a page (the visitor's path and query are kept): https://www.example.com names the protocol, www.example.com keeps the one the visitor used. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":   account,
			"hosts":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "The domains to redirect; each must be a domain the account serves"},
			"to":        map[string]any{"type": "string", "description": "Target domain, e.g. https://www.example.com"},
			"protocols": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"http", "https"}}, "description": "Which requests are redirected; both when omitted"},
			"wait":      wait,
			"confirm":   mcpConfirmProperty(),
		}, "hosts", "to"),
	}, func(args map[string]any) (any, *rpcError) {
		hosts := siteMcpList(args, "hosts")
		to := mcpString(args, "to")
		if len(hosts) == 0 || to == "" {
			return nil, &rpcError{Code: -32602, Message: "hosts (a list of domains) and to are required"}
		}
		if rerr := mcpConfirm(args, "redirect "+strings.Join(hosts, ", ")+" to "+to); rerr != nil {
			return nil, rerr
		}
		options := []string{"--to=" + to}
		for _, host := range hosts {
			options = append(options, "--host="+host)
		}
		for _, protocol := range siteMcpList(args, "protocols") {
			options = append(options, "--protocol="+protocol)
		}
		return siteMcpCdn(args, []string{"redirects", "add"}, options, siteMcpSwitches(args, "wait"))
	})
	registerMcpTool(mcpTool{
		Name:        "redirect_delete",
		Description: "Delete one domain redirect by its id (from redirects_list). Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"id":      map[string]any{"type": "string", "description": "Redirect ID, from redirects_list"},
			"wait":    wait,
			"confirm": mcpConfirmProperty(),
		}, "id"),
	}, func(args map[string]any) (any, *rpcError) {
		id := siteMcpID(args, "id")
		if id == "" {
			return nil, &rpcError{Code: -32602, Message: "id is required: the redirect's ID, from redirects_list"}
		}
		if rerr := mcpConfirm(args, "delete redirect "+id); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"redirects", "rm"}, []string{"--id=" + id}, append(siteMcpSwitches(args, "wait"), "--yes"))
	})

	// ---- edge certificates ----
	registerMcpTool(mcpTool{
		Name:        "ssl_list",
		Description: "The certificates the edge serves for the account's domains (not the certificates for the origin server, which are the cert commands): id, name, subdomain, create_type (manual = uploaded), dns_names, expire_time, mapped_domains. With id: that one certificate. Never returns a private key. Read-only.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"id":      map[string]any{"type": "string", "description": "Certificate ID; omit to list all"},
		}),
	}, func(args map[string]any) (any, *rpcError) {
		if id := siteMcpID(args, "id"); id != "" {
			return siteMcpCdn(args, []string{"ssl", "show"}, []string{"--id=" + id}, nil)
		}
		return siteMcpCdn(args, []string{"ssl", "list"}, nil, nil)
	})
	registerMcpTool(mcpTool{
		Name:        "ssl_upload",
		Description: "Upload the user's own certificate for a domain from two PEM files on this machine: cert_file (the certificate followed by its chain) and key_file (its private key). The key is read from the file and sent to the API; it is never returned. Domains the certificate covers that have no working certificate start using it. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":   account,
			"host":      map[string]any{"type": "string", "description": "A domain the certificate covers, e.g. www.example.com"},
			"cert_file": map[string]any{"type": "string", "description": "Path of the certificate and chain (fullchain.pem)"},
			"key_file":  map[string]any{"type": "string", "description": "Path of the private key (privkey.pem)"},
			"name":      map[string]any{"type": "string", "description": "A label for the certificate"},
			"wait":      wait,
			"confirm":   mcpConfirmProperty(),
		}, "host", "cert_file", "key_file"),
	}, func(args map[string]any) (any, *rpcError) {
		host, cert, key := mcpString(args, "host"), mcpString(args, "cert_file"), mcpString(args, "key_file")
		if host == "" || cert == "" || key == "" {
			return nil, &rpcError{Code: -32602, Message: "host, cert_file and key_file are required"}
		}
		if rerr := mcpConfirm(args, "upload a certificate for "+host); rerr != nil {
			return nil, rerr
		}
		options := append([]string{"--host=" + host, "--cert=" + cert, "--key=" + key}, siteMcpOpt(args, "name")...)
		return siteMcpCdn(args, []string{"ssl", "upload"}, options, siteMcpSwitches(args, "wait"))
	})
	registerMcpTool(mcpTool{
		Name:        "ssl_recreate",
		Description: "Ask for a new automatic certificate in place of the one with this id. Refused while the domain does not point to the CDN; answers that a request is already waiting when one is. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"id":      map[string]any{"type": "string", "description": "Certificate ID, from ssl_list"},
			"confirm": mcpConfirmProperty(),
		}, "id"),
	}, func(args map[string]any) (any, *rpcError) {
		id := siteMcpID(args, "id")
		if id == "" {
			return nil, &rpcError{Code: -32602, Message: "id is required: the certificate's ID, from ssl_list"}
		}
		if rerr := mcpConfirm(args, "request a new automatic certificate in place of certificate "+id); rerr != nil {
			return nil, rerr
		}
		return siteMcpCdn(args, []string{"ssl", "recreate"}, []string{"--id=" + id}, nil)
	})

	// ---- origin ----
	registerMcpTool(mcpTool{
		Name:        "origin_show",
		Description: "The server the CDN fetches the account's content from: address, ports, Host header (null: the domain the visitor asked for), path, protocol, timeout, and what DNS says about the address. Read-only.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"origin", "show"}, nil, nil)
	})
	registerMcpTool(mcpTool{
		Name:        "origin_check",
		Description: "Would this address work as an origin? Checks its form and its DNS. Fails when it is not valid, does not resolve, or points back to the CDN. Changes nothing.",
		InputSchema: objSchema(map[string]any{
			"address": map[string]any{"type": "string", "description": "Host name or IP address of the origin server"},
		}, "address"),
	}, func(args map[string]any) (any, *rpcError) {
		address := mcpString(args, "address")
		if address == "" || strings.HasPrefix(address, "-") {
			return nil, &rpcError{Code: -32602, Message: "address is required: a host name or an IP address"}
		}
		return mcpRun(func() error {
			return runChecked("cdn", parseArgsWithSwitches([]string{"origin", "check", "--address=" + address, "--format=json"}, commandSwitches["cdn"]), cmdCdn)
		})
	})
	registerMcpTool(mcpTool{
		Name:        "origin_set",
		Description: "Change the account's origin. Only the fields given change; the rest stays as stored. A new address is checked first and is not saved when it does not resolve or points back to the CDN, unless force is true. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account":          account,
			"address":          map[string]any{"type": "string", "description": "Host name or IP address of the origin server"},
			"http_port":        map[string]any{"type": "integer", "description": "Port for HTTP requests to the origin"},
			"https_port":       map[string]any{"type": "integer", "description": "Port for HTTPS requests to the origin"},
			"host_header":      map[string]any{"type": "string", "description": "Host header sent to the origin"},
			"keep_host_header": map[string]any{"type": "boolean", "description": "Send the origin the domain the visitor asked for (in place of host_header)"},
			"protocol":         map[string]any{"type": "string", "enum": []string{"https", "http", "both"}, "description": "How the CDN connects to the origin: always https, always http, or both (as the visitor did)"},
			"path":             map[string]any{"type": "string", "description": "Directory on the origin to serve from; starts and ends with /"},
			"timeout":          map[string]any{"type": "integer", "description": "Seconds the CDN waits for the origin"},
			"force":            map[string]any{"type": "boolean", "description": "Save an address the check warned about. Ask the user first, quoting the warning."},
			"wait":             wait,
			"confirm":          mcpConfirmProperty(),
		}),
	}, func(args map[string]any) (any, *rpcError) {
		if rerr := mcpConfirm(args, "change the origin of the account"); rerr != nil {
			return nil, rerr
		}
		options := siteMcpOpt(args, "address", "host_header", "path")
		for _, key := range []string{"http_port", "https_port", "timeout"} {
			if value := siteMcpID(args, key); value != "" {
				options = append(options, "--"+strings.ReplaceAll(key, "_", "-")+"="+value)
			}
		}
		switches := siteMcpSwitches(args, "keep_host_header", "force", "wait")
		switch mcpString(args, "protocol") {
		case "https":
			switches = append(switches, "--https-only")
		case "http":
			switches = append(switches, "--http-only")
		case "both":
			switches = append(switches, "--both-protocols")
		}
		return siteMcpCdn(args, []string{"origin", "set"}, options, switches)
	})

	// ---- origin server certificates ----
	registerMcpTool(mcpTool{
		Name:        "cert_renew",
		Description: "Issue an origin server certificate again now (the certificates of the cert commands, for the user's own server; not the edge certificates of ssl_list). The API accepts one that failed or is inside its renewal window and refuses one that is not due. Name it by id or by domain. Needs confirm: true.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"id":      map[string]any{"type": "string", "description": "Certificate ID"},
			"domain":  map[string]any{"type": "string", "description": "A name the certificate holds, in place of id"},
			"confirm": mcpConfirmProperty(),
		}),
	}, func(args map[string]any) (any, *rpcError) {
		id, domain := siteMcpID(args, "id"), mcpString(args, "domain")
		if (id == "") == (domain == "") {
			return nil, &rpcError{Code: -32602, Message: "give id or domain (one of them)"}
		}
		if rerr := mcpConfirm(args, "issue origin server certificate "+id+domain+" again"); rerr != nil {
			return nil, rerr
		}
		account, rerr := mcpAccountArg(args)
		if rerr != nil {
			return nil, rerr
		}
		words := []string{"renew", "--account=" + account, "--json"}
		if id != "" {
			words = append(words, "--id="+id)
		} else {
			words = append(words, "--domain="+domain)
		}
		return mcpRun(func() error {
			return runChecked("cert", parseArgsWithSwitches(words, certSwitches), cmdCert)
		})
	})

	// ---- content source, images ----
	registerMcpTool(mcpTool{
		Name:        "source_preview",
		Description: "What would change if the account's content source became pull (an origin server), push (uploaded files) or hosting (an app on the platform): for each domain, where it is served from now and after. Changes nothing. Changing the source itself is not a tool: it is the command cdnctl cdn source set, run by the user.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"to":      map[string]any{"type": "string", "enum": []string{"pull", "push", "hosting"}, "description": "The content source to preview"},
		}, "to"),
	}, func(args map[string]any) (any, *rpcError) {
		to := mcpString(args, "to")
		if cdnSourceNames[to] == "" {
			return nil, &rpcError{Code: -32602, Message: "to is pull, push or hosting"}
		}
		return siteMcpCdn(args, []string{"source", "set", to}, nil, []string{"--dry-run"})
	})
	registerMcpTool(mcpTool{
		Name:        "images_status",
		Description: "Whether image optimization is on for the account and whether AVIF is delivered next to WebP. Read-only.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"images", "status"}, nil, nil)
	})
	registerMcpTool(mcpTool{
		Name:        "images_check",
		Description: "Fetch the home page of one of the account's domains and report in which format its images arrive (AVIF, WebP or the original only). Read-only; limited to a few checks a minute.",
		InputSchema: objSchema(map[string]any{
			"account": account,
			"host":    map[string]any{"type": "string", "description": "A domain of the account, e.g. www.example.com"},
		}, "host"),
	}, func(args map[string]any) (any, *rpcError) {
		host := mcpString(args, "host")
		if host == "" {
			return nil, &rpcError{Code: -32602, Message: "host is required: a domain of the account"}
		}
		return siteMcpCdn(args, []string{"images", "check"}, []string{"--host=" + host}, nil)
	})

	registerMcpTool(mcpTool{
		Name:        "domain_destinations",
		Description: "Where each domain of the account is served from (the account's content source or an app), what a route still waits for (DNS, certificate), and the apps a domain can be routed to. Read-only. Routing a domain is not a tool: it is the command cdnctl cdn domains route, run by the user.",
		InputSchema: objSchema(map[string]any{"account": account}),
	}, func(args map[string]any) (any, *rpcError) {
		return siteMcpCdn(args, []string{"domains", "destinations"}, nil, nil)
	})
}

// siteMcpList reads an argument that is a list of strings.
func siteMcpList(args map[string]any, key string) []string {
	var out []string
	items, _ := args[key].([]any)
	for _, item := range items {
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			out = append(out, strings.TrimSpace(text))
		}
	}
	return out
}

// siteMcpID reads an ID argument given as a string or as a number.
func siteMcpID(args map[string]any, key string) string {
	if id := mcpString(args, key); id != "" {
		return id
	}
	if number, ok := args[key].(float64); ok && number == float64(int64(number)) {
		return strconv.FormatInt(int64(number), 10)
	}
	return ""
}

// siteMcpTempJSON writes an inline object to a private temporary file and
// returns its path; the caller removes it.
func siteMcpTempJSON(value map[string]any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp("", "cdnctl-rule-*.json")
	if err != nil {
		return "", err
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// siteMcpOpt turns string arguments of a call into --key=value words; an
// absent or empty argument adds nothing. The argument name is the flag name
// with underscores.
func siteMcpOpt(args map[string]any, keys ...string) []string {
	var words []string
	for _, key := range keys {
		if value := mcpString(args, key); value != "" {
			words = append(words, "--"+strings.ReplaceAll(key, "_", "-")+"="+value)
		}
	}
	return words
}

// siteMcpSwitches turns boolean arguments that are true into bare switches.
func siteMcpSwitches(args map[string]any, keys ...string) []string {
	var words []string
	for _, key := range keys {
		if mcpBool(args, key, false) {
			words = append(words, "--"+strings.ReplaceAll(key, "_", "-"))
		}
	}
	return words
}

// siteMcpWords builds a command line for a tool: the positionals (none may
// look like a flag), the account, JSON output, the options, then the switches.
func siteMcpWords(args map[string]any, positionals, options, switches []string) ([]string, *rpcError) {
	for _, word := range positionals {
		if word == "" || strings.HasPrefix(word, "-") {
			return nil, &rpcError{Code: -32602, Message: "an argument is missing or starts with a dash"}
		}
	}
	account, rerr := mcpAccountArg(args)
	if rerr != nil {
		return nil, rerr
	}
	words := append([]string{}, positionals...)
	words = append(words, "--account="+account, "--format=json")
	words = append(words, options...)
	return append(words, switches...), nil
}

// siteMcpCdn runs `cdnctl cdn <positionals> ...` inside the server.
func siteMcpCdn(args map[string]any, positionals, options, switches []string) (any, *rpcError) {
	words, rerr := siteMcpWords(args, positionals, options, switches)
	if rerr != nil {
		return nil, rerr
	}
	return mcpRun(func() error {
		return runChecked("cdn", parseArgsWithSwitches(words, commandSwitches["cdn"]), cmdCdn)
	})
}
