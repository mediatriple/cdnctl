package main

// cdnctl cdn ssl: the certificates the edge serves for the account's domains
// (the panel's SSL page). Not `cdnctl cert`: that one issues certificates for
// the customer's own origin server.
//
//	list      GET  /api/certificates/{uuid}
//	show      GET  /api/certificates/{uuid}              (the row of the list: it carries more than .../{id}/show)
//	upload    POST /api/certificates/{uuid}/store        {subdomain, ssl_crt, ssl_key, record_type, name}
//	replace   POST /api/certificates/{uuid}/{id}/update  {ssl_crt, ssl_key, + the stored subdomain, name, record_type, uuid}
//	recreate  POST /api/certificates/{uuid}/{id}/recreate-auto-ssl
//	rm        GET  /api/certificates/{uuid}/{id}/destroy (a GET that deletes)
//
// The private key is read from the file and sent; it is never printed, and
// ssl_key is removed from anything this file prints.

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

const cdnSslUsage = "cdnctl cdn ssl list|show|upload|replace|recreate|rm|dns01 ... (see cdnctl help cdn ssl)"

func init() {
	registerCdnSubcommand("ssl", cmdCdnSsl)
	addFlags("cdn", "id", "host", "cert", "key", "name")
	addSwitches("cdn", "in_use")
}

func cmdCdnSsl(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	if action == "dns01" {
		return cmdCdnSslDns01(args)
	}
	if len(args.Positionals) > 1 {
		return cdnUsage(cdnSslUsage)
	}
	switch action {
	case "list":
		return cdnSslList(args)
	case "show":
		return cdnSslShow(args)
	case "upload":
		return cdnSslSave(args, false)
	case "replace":
		return cdnSslSave(args, true)
	case "recreate":
		return cdnSslRecreate(args)
	case "rm":
		return cdnSslRemove(args)
	}
	return cdnUsage(cdnSslUsage)
}

// cdnScrubKey removes every private key from an answer before it is printed.
func cdnScrubKey(value any) {
	switch v := value.(type) {
	case map[string]any:
		for _, key := range []string{"ssl_key", "private_key", "key_pem"} {
			delete(v, key)
		}
		for _, child := range v {
			cdnScrubKey(child)
		}
	case []any:
		for _, child := range v {
			cdnScrubKey(child)
		}
	}
}

func cdnSslRows(account string) (map[string]any, []map[string]any, error) {
	resp, err := cdnCall(http.MethodGet, "certificates/"+account, nil, T("The certificates could not be read"))
	if err != nil {
		return nil, nil, err
	}
	cdnScrubKey(resp)
	return resp, arrayMap(resp["certificates"]), nil
}

// cdnSslID reads --id: the certificate's number from the list.
func cdnSslID(args parsedArgs) (string, error) {
	id := option(args, "id", "")
	if !cdnDigits.MatchString(id) {
		return "", errExitMessage(2, T("--id is required: the certificate's ID, from `cdnctl cdn ssl list`."))
	}
	return id, nil
}

func cdnSslFind(account, id string) (map[string]any, error) {
	_, rows, err := cdnSslRows(account)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if cdnID(row["id"]) == id {
			return row, nil
		}
	}
	return nil, errExitMessage(1, fmt.Sprintf(T("No certificate with ID %s on this account. See its certificates with `cdnctl cdn ssl list`."), id))
}

// cdnSslKind says where a certificate came from.
func cdnSslKind(row map[string]any) string {
	switch strings.ToLower(strval(row["create_type"])) {
	case "", "manual":
		return T("uploaded")
	}
	return T("automatic")
}

// cdnSslExpiry is the day a certificate ends ("2027-03-01 12:00:00" in the API).
func cdnSslExpiry(row map[string]any) string {
	expires := strval(row["expire_time"])
	if len(expires) >= 10 {
		expires = expires[:10]
	}
	return cdnDash(expires)
}

func cdnSslUsedBy(row map[string]any) []string {
	var names []string
	for _, mapped := range arrayMap(row["mapped_domains"]) {
		if name := strval(mapped["domain"]); name != "" {
			names = append(names, terminalSafe(name))
		}
	}
	return names
}

func cdnSslList(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	resp, rows, err := cdnSslRows(account)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	if len(rows) == 0 {
		fmt.Println(T("This account has no certificates yet. A domain gets one automatically once it points to the CDN; upload your own with `cdnctl cdn ssl upload`."))
		return nil
	}
	table := [][]string{{"ID", T("NAME"), T("HOST"), T("TYPE"), T("EXPIRES"), T("USED BY")}}
	for _, row := range rows {
		table = append(table, []string{
			cdnID(row["id"]),
			cdnDash(strval(row["name"])),
			cdnDash(strval(row["subdomain"])),
			cdnSslKind(row),
			cdnSslExpiry(row),
			cdnDash(strings.Join(cdnSslUsedBy(row), ",")),
		})
	}
	cdnTable(table)
	return nil
}

func cdnSslShow(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	id, err := cdnSslID(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	row, err := cdnSslFind(account, id)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(map[string]any{"status": "success", "certificate": row})
	}
	scope := strval(row["actual_record_type"])
	if scope == "" {
		scope = strval(row["record_type"])
	}
	table := [][]string{
		{"ID", cdnID(row["id"])},
		{T("NAME"), cdnDash(strval(row["name"]))},
		{T("HOST"), cdnDash(strval(row["subdomain"]))},
		{T("TYPE"), cdnSslKind(row)},
		{T("SCOPE"), cdnDash(scope)},
		{T("COVERS"), cdnDash(strings.Join(cdnStringList(row["dns_names"]), ", "))},
		{T("EXPIRES"), cdnDash(strval(row["expire_time"]))},
		{T("USED BY"), cdnDash(strings.Join(cdnSslUsedBy(row), ", "))},
	}
	cdnTable(table)
	return nil
}

// cdnPemFile reads a PEM file named by a flag. marker is the text its first
// block must carry, so that a certificate given as the key (or the reverse) is
// caught here and never sent.
func cdnPemFile(path, marker string, wrongKind string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf(T("cannot read %s: %w"), path, err)
	}
	text := strings.TrimSpace(strings.ReplaceAll(string(data), "\r", ""))
	if !strings.HasPrefix(text, "-----BEGIN ") || !strings.Contains(strings.SplitN(text, "\n", 2)[0], marker) {
		return "", errExitMessage(2, fmt.Sprintf(wrongKind, path))
	}
	return text, nil
}

func cdnSslSave(args parsedArgs, replace bool) error {
	usage := "cdnctl cdn ssl upload --host <domain> --cert fullchain.pem --key privkey.pem [--name <text>] [--wait] [--account <uuid>]"
	if replace {
		usage = "cdnctl cdn ssl replace --id <id> --cert fullchain.pem --key privkey.pem [--wait] [--account <uuid>]"
	}
	id, host := "", cdnHostArg(option(args, "host", ""))
	var err error
	if replace {
		if id, err = cdnSslID(args); err != nil {
			return err
		}
	} else if !hostnamePattern.MatchString(host) {
		return cdnUsage(usage)
	}
	certPath, keyPath := option(args, "cert", ""), option(args, "key", "")
	if certPath == "" || certPath == "true" || keyPath == "" || keyPath == "true" {
		return cdnUsage(usage)
	}
	chain, err := cdnPemFile(certPath, "CERTIFICATE", T("%s is not a certificate in PEM form. --cert takes the certificate followed by its chain (fullchain.pem)."))
	if err != nil {
		return err
	}
	key, err := cdnPemFile(keyPath, "PRIVATE KEY", T("%s is not a private key in PEM form. --key takes the key of the certificate (privkey.pem)."))
	if err != nil {
		return err
	}

	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	body := map[string]any{"ssl_crt": chain, "ssl_key": key, "record_type": "standard"}
	route, what := "certificates/"+account+"/store", T("The certificate was not uploaded")
	if replace {
		// The update route writes these four from the request, so they go
		// back as they are stored: a field left out would be emptied.
		stored, err := cdnSslFind(account, id)
		if err != nil {
			return err
		}
		body["subdomain"], body["name"], body["uuid"] = stored["subdomain"], stored["name"], stored["uuid"]
		if kind := strval(stored["record_type"]); kind != "" {
			body["record_type"] = kind
		}
		host = cdnHostArg(strval(stored["subdomain"]))
		route, what = "certificates/"+account+"/"+id+"/update", T("The certificate was not replaced")
	} else {
		body["subdomain"] = host
		if name := option(args, "name", ""); name != "" && name != "true" {
			body["name"] = name
		}
	}

	// These saves answer no receipt; the mark taken before the save is what
	// --wait follows.
	mark, err := cdnMarkBeforeSave(args, account)
	if err != nil {
		return err
	}
	resp, err := cdnCall(http.MethodPost, route, body, what)
	if err != nil {
		return err
	}
	cdnScrubKey(resp)
	if stored := childMap(resp, "certificate"); stored != nil {
		// The chain is what the caller sent; the answer keeps what is new.
		delete(stored, "ssl_crt")
		if id == "" {
			id = cdnID(stored["id"])
		}
	}
	done := fmt.Sprintf(T("Certificate %s uploaded for %s."), id, terminalSafe(host))
	if replace {
		done = fmt.Sprintf(T("Certificate %s replaced."), id)
	} else if mapped := cdnStringList(resp["mapped_hostnames"]); len(mapped) > 0 {
		done += "\n" + fmt.Sprintf(T("It now serves: %s."), terminalSafe(strings.Join(mapped, ", ")))
	} else {
		done += "\n" + fmt.Sprintf(T("No domain uses it yet. Give it to one with: cdnctl cdn domains set-cert <domain> --certificate %s"), id)
	}
	return cdnFinishWrite(args, account, resp, mark, done)
}

func cdnSslRecreate(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	id, err := cdnSslID(args)
	if err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	// status info (a request is already waiting) is an answer; warning (DNS
	// does not point here yet) and error mean nothing was requested.
	resp, err := cdnCall(http.MethodPost, "certificates/"+account+"/"+id+"/recreate-auto-ssl", map[string]any{}, T("A new certificate was not requested"))
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(resp)
	}
	if strval(resp["status"]) == "success" {
		fmt.Printf(T("A new automatic certificate was requested for %s. It replaces this one when it is issued; see `cdnctl cdn ssl list`.")+"\n", terminalSafe(firstString(resp, "domain", "-")))
		return nil
	}
	fmt.Println(terminalSafe(firstString(resp, "message", "-")))
	return nil
}

func cdnSslRemove(args parsedArgs) error {
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	id, err := cdnSslID(args)
	if err != nil {
		return err
	}
	if err := requireYes(args, T("delete a certificate")); err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	stored, err := cdnSslFind(account, id)
	if err != nil {
		return err
	}
	usedBy := cdnSslUsedBy(stored)
	if len(usedBy) > 0 && !args.Bools["in_use"] {
		// The API deletes a certificate that domains still use, and HTTPS on
		// them stops with it.
		return errExitMessage(1, fmt.Sprintf(T("Certificate %s is in use by: %s. Without it HTTPS stops working on them. Give each another certificate first with `cdnctl cdn domains set-cert`, or add --in-use to delete it anyway. Nothing was deleted."), id, strings.Join(usedBy, ", ")))
	}
	resp, err := cdnCall(http.MethodGet, "certificates/"+account+"/"+id+"/destroy", nil, T("The certificate was not deleted"))
	if err != nil {
		return err
	}
	if jsonOut {
		resp["was_used_by"] = usedBy
		return printJSON(resp)
	}
	fmt.Printf(T("Certificate %s deleted.")+"\n", id)
	if len(usedBy) > 0 {
		fmt.Printf(T("It was the certificate of: %s. Give each another one with `cdnctl cdn domains set-cert`, then `cdnctl cdn publish`.")+"\n", strings.Join(usedBy, ", "))
	}
	return nil
}
