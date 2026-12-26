package main

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// The classic DNS layer: GET domain/{account}/{zone} for a zone's records and
// one POST dns_settings/record_* per change. These routes answer HTTP 200 with
// "status": "error" for a refusal, "choose_app" when the name can go to more
// than one app, and "warning" when the record was saved but sending the name
// to the app failed.

// dnsClassicRecords reads a classic zone's records and its id.
func dnsClassicRecords(account string, zone *dnsZone, recordType, search string) ([]dnsRecord, map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "domain/"+account+"/"+url.PathEscape(zone.Name), nil, protectHeaders())
	if err != nil {
		return nil, nil, err
	}
	if refused, reason := protectReason(resp); refused {
		// HTTP 200 with a warning is this route's "the account has no such zone".
		if httpStatusOf(resp) < 400 {
			return nil, resp, dnsNoZone(zone.Name)
		}
		return nil, resp, errExitMessage(1, fmt.Sprintf(T("The records could not be read: %s"), reason))
	}
	zone.ID, _ = intFrom(childMap(resp, "domain")["id"])
	search = strings.ToLower(strings.TrimSpace(search))
	records := []dnsRecord{}
	shown := []any{}
	for _, row := range arrayMap(resp["records"]) {
		if visible, has := intFrom(row["visible"]); has && visible == 0 {
			continue
		}
		record := dnsRecord{
			ID:      wafNumber(row["id"]),
			Name:    dnsCleanZone(strval(row["name"])),
			Type:    strings.ToUpper(strval(row["type"])),
			Content: strval(row["content"]),
			TTL:     wafNumber(row["ttl"]),
			Raw:     row,
		}
		if record.Type == "SOA" {
			continue
		}
		if record.Type == "MX" || record.Type == "SRV" {
			record.Prio = wafNumber(row["prio"])
		}
		if onCloud, _ := intFrom(row["on_cloud"]); onCloud == 1 {
			record.CDN = true
		}
		if recordType != "" && record.Type != recordType {
			continue
		}
		if search != "" && !strings.Contains(record.Name, search) && !strings.Contains(strings.ToLower(record.Content), search) {
			continue
		}
		records = append(records, record)
		shown = append(shown, row)
	}
	// --format json prints what the table shows: the zone and the records left.
	return records, map[string]any{"status": "success", "zone": map[string]any{"id": zone.ID, "name": zone.Name, "layer": "classic"}, "records": shown}, nil
}

// dnsClassicZoneID reads the zone's id, which every write names.
func dnsClassicZoneID(account string, zone *dnsZone) error {
	if zone.ID != 0 {
		return nil
	}
	_, _, err := dnsClassicRecords(account, zone, "", "")
	return err
}

// dnsClassicSend sends one classic write. err is nil when the record was
// written and nothing went wrong; otherwise it is the worded ending: exit 2
// when an app must be chosen first, exit 1 for a refusal or for a record that
// was saved while sending its name to the app failed.
func dnsClassicSend(path string, body map[string]any, args parsedArgs, failed string) (map[string]any, error) {
	if app := option(args, "app", ""); app != "" && app != "true" {
		body["app_uuid"] = app
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, "dns_settings/"+path, body, protectHeaders())
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strval(resp["status"])) {
	case "choose_app":
		lines := []string{T("More than one app can serve this name. Run the command again with --app <uuid>:")}
		for _, app := range arrayMap(resp["apps"]) {
			lines = append(lines, "  "+terminalSafe(strval(app["uuid"]))+"  "+terminalSafe(strval(app["name"])))
		}
		return resp, errExitMessage(2, strings.Join(lines, "\n"))
	case "warning":
		// Only the "sent to an app" answers use it: the DNS change is in.
		if httpStatusOf(resp) < 400 {
			return resp, errExitMessage(1, fmt.Sprintf(T("The DNS record is saved, but: %s"), terminalText(strval(resp["message"]), "")))
		}
	}
	if refused, reason := protectReason(resp); refused {
		return resp, errExitMessage(1, fmt.Sprintf(failed, reason))
	}
	return resp, nil
}

// dnsClassicEnd ends a classic write for --format json: the API's answer, and
// the exit code of the error without its sentence. done is false when the
// caller goes on to print its own sentences.
func dnsClassicEnd(resp map[string]any, err error, format string) (done bool, out error) {
	if format != "json" || resp == nil {
		return err != nil, err
	}
	if printErr := printJSON(resp); printErr != nil {
		return true, printErr
	}
	if exit, ok := isExitError(err); ok {
		return true, errExit(exit.code)
	}
	return true, err
}

// dnsClassicDryRun says what a classic write would send. The classic layer
// has no preview on the server, and the text says so.
func dnsClassicDryRun(format string, action string, body map[string]any, line string) error {
	if format == "json" {
		return printJSON(map[string]any{"status": "success", "dry_run": true, "would_send": map[string]any{"action": action, "body": body}})
	}
	fmt.Println(line)
	fmt.Println(T("Dry run: nothing was sent. This zone has no preview on the server, so the API has not checked the change."))
	return nil
}

func dnsClassicAdd(account string, zone dnsZone, edit dnsEdit, args parsedArgs, format string) error {
	if err := dnsClassicZoneID(account, &zone); err != nil {
		return err
	}
	full := dnsFullName(edit.Name, zone.Name)
	record := map[string]any{"name": full, "on_cloud": 0}
	if edit.CDN {
		// The API turns it into the record that points at the CDN: an A at the
		// zone itself, a CNAME below it.
		recordType := edit.Type
		if recordType == "" {
			recordType = "A"
		}
		record["type"], record["on_cloud"] = recordType, 1
	} else {
		record["type"], record["content"], record["ttl"], record["prio"] = edit.Type, edit.Content, edit.TTL, edit.Prio
	}
	body := map[string]any{"account_uuid": account, "domain_id": zone.ID, "record": record}
	wanted := dnsRecord{Name: full, Type: edit.Type, Content: edit.Content, CDN: edit.CDN}
	if edit.HasPrio {
		wanted.Prio = strconv.Itoa(edit.Prio)
	}
	if args.Bools["dry_run"] {
		return dnsClassicDryRun(format, "record_add", body, fmt.Sprintf(T("Would add: %s"), wanted.text()))
	}
	resp, err := dnsClassicSend("record_add", body, args, T("The record was not added: %s"))
	if done, err := dnsClassicEnd(resp, err, format); done {
		return err
	}
	created := childMap(resp, "record")
	if len(created) > 0 {
		wanted.Name, wanted.Type, wanted.Content = dnsCleanZone(strval(created["name"])), strings.ToUpper(strval(created["type"])), strval(created["content"])
	}
	if reused, _ := resp["reused"].(bool); reused {
		fmt.Printf(T("%s is already served through the CDN. Nothing was added.")+"\n", terminalSafe(full))
		return nil
	}
	fmt.Printf(T("Added: %s")+"\n", wanted.text())
	if id := wafNumber(created["id"]); id != "" {
		fmt.Printf(T("Its id is %s.")+"\n", terminalSafe(id))
	}
	dnsClassicAfter(resp, edit.CDN)
	return nil
}

// dnsClassicAfter says where the change is now.
func dnsClassicAfter(resp map[string]any, cdn bool) {
	if routed := childMap(resp, "routed_to"); len(routed) > 0 {
		fmt.Println(terminalText(strval(resp["message"]), ""))
	}
	fmt.Println(T("The change is on the nameservers. A resolver that holds the old answer keeps it until its TTL runs out."))
	if cdn {
		fmt.Println(T("The edges start serving the name within 1-2 minutes."))
	}
}

// dnsHostPattern is a host name a CNAME can point at (a label may start with
// an underscore, and the last one is not only digits).
var dnsHostPattern = regexp.MustCompile(`^(?i)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\.?$`)

// dnsLiteralType is the type of a record that points at content: A or AAAA for
// an IP address, CNAME for a host name.
func dnsLiteralType(content string) (string, error) {
	v4, v6 := dnsLooksLikeIP(content)
	switch {
	case v4:
		return "A", nil
	case v6:
		return "AAAA", nil
	case dnsHostPattern.MatchString(content):
		return "CNAME", nil
	}
	return "", errExitMessage(2, fmt.Sprintf(T("--content %s is neither an IP address nor a host name. Nothing was changed."), terminalSafe(content)))
}

func dnsClassicUnchanged(format, sentence, name string) error {
	if format == "json" {
		return printJSON(map[string]any{"status": "success", "changed": false})
	}
	fmt.Printf(sentence+"\n", terminalSafe(name))
	return nil
}

func dnsClassicUpdate(account string, zone dnsZone, record dnsRecord, edit dnsEdit, args parsedArgs, format string) error {
	dryRun := args.Bools["dry_run"]
	values := edit.HasContent || edit.HasTTL || edit.HasPrio
	switch {
	case edit.CDN && record.CDN:
		return dnsClassicUnchanged(format, T("%s is already served through the CDN. Nothing was changed."), record.Name)
	case edit.NoCDN && !record.CDN && !values:
		return dnsClassicUnchanged(format, T("%s is not served through the CDN. Nothing was changed."), record.Name)
	case record.CDN && !edit.NoCDN:
		return errExitMessage(1, T("This record is served through the CDN: the platform sets what it holds. Take it off the CDN with --no-cdn first; --content in the same command says where it points then."))
	}

	leaving := edit.NoCDN && record.CDN
	newType := record.Type
	if leaving && edit.HasContent {
		// The stored type is the CDN's (a CNAME below the zone, an A at the
		// zone itself); the new one follows from the new content. Checked
		// before the first of the two writes: a refusal of the second would
		// leave the name off the CDN and still pointing at it.
		var err error
		if newType, err = dnsLiteralType(edit.Content); err != nil {
			return err
		}
		if newType == "CNAME" && record.Name == zone.Name {
			return errExitMessage(2, fmt.Sprintf(T("%s is the zone itself, and a CNAME cannot be there: give --content an IP address. Nothing was changed."), terminalSafe(zone.Name)))
		}
	}

	if (edit.CDN && !record.CDN) || leaving {
		// The route flips the value it is sent: it gets the record's current one.
		current := 0
		if record.CDN {
			current = 1
		}
		body := map[string]any{"account_uuid": account, "record": map[string]any{"domain_id": zone.ID, "id": dnsID(record.ID), "on_cloud": current}}
		line := fmt.Sprintf(T("Would serve through the CDN: %s"), terminalSafe(record.Name))
		if edit.NoCDN {
			line = fmt.Sprintf(T("Would take off the CDN: %s"), terminalSafe(record.Name))
		}
		switch {
		case dryRun && !values:
			return dnsClassicDryRun(format, "set_on_cloud", body, line)
		case dryRun:
			fmt.Fprintln(protectNotes(format), line)
		default:
			resp, err := dnsClassicSend("set_on_cloud", body, args, T("The record was not changed: %s"))
			if err != nil || !values {
				if done, err := dnsClassicEnd(resp, err, format); done {
					return err
				}
			}
			if edit.CDN {
				fmt.Printf(T("%s is now served through the CDN.")+"\n", terminalSafe(record.Name))
				dnsClassicAfter(resp, true)
				return nil
			}
			fmt.Fprintf(protectNotes(format), T("%s is no longer served through the CDN.")+"\n", terminalSafe(record.Name))
			if !values {
				// The record keeps the content the CDN gave it.
				fmt.Println(T("The record still holds the CDN's address. Say where it should point: run update again with --content."))
				return nil
			}
		}
	}

	// record_update wants all five fields: the ones not given stay as they are.
	fields := map[string]any{"id": dnsID(record.ID), "name": record.Name, "type": newType, "content": record.Content, "ttl": record.Raw["ttl"], "prio": record.Raw["prio"]}
	if fields["ttl"] == nil {
		fields["ttl"] = 300
	}
	if fields["prio"] == nil {
		fields["prio"] = 0
	}
	after := record
	after.CDN, after.Type = false, newType
	if edit.HasContent {
		fields["content"], after.Content = edit.Content, edit.Content
	}
	if edit.HasTTL {
		fields["ttl"] = edit.TTL
	}
	if edit.HasPrio {
		fields["prio"] = edit.Prio
		if after.Prio != "" {
			after.Prio = strconv.Itoa(edit.Prio)
		}
	}
	body := map[string]any{"account_uuid": account, "record": fields}
	if dryRun {
		return dnsClassicDryRun(format, "record_update", body, fmt.Sprintf(T("Would change %s to: %s"), terminalSafe(record.Name), after.text()))
	}
	failed := T("The record was not changed: %s")
	if leaving {
		failed = T("The name is off the CDN, but its record was not changed and still holds the CDN's address: %s\nRun update again with --content.")
	}
	resp, err := dnsClassicSend("record_update", body, args, failed)
	if done, err := dnsClassicEnd(resp, err, format); done {
		return err
	}
	fmt.Printf(T("Changed: %s")+"\n", after.text())
	dnsClassicAfter(resp, false)
	return nil
}

func dnsClassicRemove(account string, record dnsRecord, args parsedArgs, format string) error {
	body := map[string]any{"account_uuid": account, "record": map[string]any{"id": dnsID(record.ID)}}
	if args.Bools["dry_run"] {
		return dnsClassicDryRun(format, "record_delete", body, fmt.Sprintf(T("Would delete: %s"), record.text()))
	}
	resp, err := dnsClassicSend("record_delete", body, args, T("The record was not deleted: %s"))
	if done, err := dnsClassicEnd(resp, err, format); done {
		return err
	}
	fmt.Printf(T("Deleted: %s")+"\n", record.text())
	fmt.Println(T("The record is off the nameservers. A resolver that holds the old answer keeps it until its TTL runs out."))
	return nil
}
