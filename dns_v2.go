package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// The Geo DNS layer: accounts/{uuid}/dns/zones. Every write is a list of ops.
// The API plays them on the zone first (changes/preview) and says what would
// change or why it cannot; only then are they applied (changes) as one new
// version of the zone, on the version the preview was made on. The key sent
// with it makes a retried request return the change already made.

// dnsNewKey makes the idempotency key of one apply. A variable: the tests pin it.
var dnsNewKey = func() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "cdnctl-" + strconv.FormatInt(clock().UnixNano(), 16)
	}
	return "cdnctl-" + hex.EncodeToString(raw)
}

func dnsGeoBase(account string, zone dnsZone) string {
	return "accounts/" + account + "/dns/zones/" + strconv.Itoa(zone.ID)
}

// dnsRowMatches is the API's own filter, for a row it does not filter.
func dnsRowMatches(row map[string]any, recordType, search string) bool {
	if recordType != "" && !strings.EqualFold(strval(row["type"]), recordType) {
		return false
	}
	search = strings.ToLower(strings.TrimSpace(search))
	return search == "" || strings.Contains(strings.ToLower(strval(row["name"])+" "+strval(row["fqdn"])), search)
}

// dnsApexAnswer is what the zone's own name on the CDN answers: its content,
// or the addresses the API lists under answer.
func dnsApexAnswer(row map[string]any) any {
	if strval(row["content"]) != "" {
		return row["content"]
	}
	answer := childMap(row, "answer")
	addresses := append(toStringSlice(answer["a"]), toStringSlice(answer["aaaa"])...)
	if len(addresses) == 0 {
		return row["content"]
	}
	return strings.Join(addresses, " ")
}

// dnsGeoRecords reads every page of a Geo DNS zone's records.
func dnsGeoRecords(account string, zone *dnsZone, recordType, search string) ([]dnsRecord, map[string]any, error) {
	var first map[string]any
	rows := []any{}
	for page := 1; page <= 100; page++ {
		path := dnsGeoBase(account, *zone) + "/records?per_page=200&page=" + strconv.Itoa(page)
		if recordType != "" {
			path += "&type=" + url.QueryEscape(recordType)
		}
		if strings.TrimSpace(search) != "" {
			path += "&q=" + url.QueryEscape(strings.TrimSpace(search))
		}
		resp, err := requestJSONWithHeaders(http.MethodGet, path, nil, protectHeaders())
		if err != nil {
			return nil, nil, err
		}
		if refused, reason := protectReason(resp); refused {
			return nil, resp, errExitMessage(1, fmt.Sprintf(T("The records could not be read: %s"), reason))
		}
		if first == nil {
			first = resp
			// The zone's own name on the CDN is among the rows the platform
			// pins, on every page and whatever the filter: it is a record of the
			// zone like the others.
			for _, row := range arrayMap(resp["platform"]) {
				if strval(row["kind"]) == "cdn" && dnsRowMatches(row, recordType, search) {
					row["content"] = dnsApexAnswer(row)
					rows = append(rows, row)
				}
			}
		}
		list, _ := resp["records"].([]any)
		rows = append(rows, list...)
		if last, _ := intFrom(childMap(resp, "meta")["last_page"]); page >= last {
			break
		}
	}
	if version, ok := intFrom(childMap(first, "zone")["version"]); ok {
		zone.Version = version
	}
	first["records"] = rows
	delete(first, "meta")

	records := make([]dnsRecord, 0, len(rows))
	for _, row := range arrayMap(rows) {
		record := dnsRecord{
			ID:      wafNumber(row["id"]),
			Name:    dnsCleanZone(strval(row["fqdn"])),
			Type:    strings.ToUpper(strval(row["type"])),
			Content: strval(row["content"]),
			TTL:     wafNumber(row["ttl"]),
			CDN:     strval(row["kind"]) == "cdn",
			Raw:     row,
		}
		if record.Name == "" {
			record.Name = dnsFullName(strval(row["name"]), zone.Name)
		}
		if record.Type == "MX" || record.Type == "SRV" {
			record.Prio = wafNumber(childMap(row, "data")["priority"])
		}
		records = append(records, record)
	}
	return records, first, nil
}

// dnsGeoData turns --content (and --prio) into the typed data the API takes.
// base is the record's present data: a field that is not given keeps its value.
func dnsGeoData(recordType string, edit dnsEdit, base map[string]any) (map[string]any, error) {
	data := map[string]any{}
	for key, value := range base {
		data[key] = value
	}
	bad := func(example string) error {
		return errExitMessage(2, fmt.Sprintf(T("--content of a %s record is written like this: %s"), recordType, example))
	}
	content := edit.Content
	switch recordType {
	case "A", "AAAA":
		if edit.HasContent {
			data["address"] = content
		}
	case "CNAME", "NS":
		if edit.HasContent {
			data["host"] = content
		}
	case "TXT":
		if edit.HasContent {
			if len(content) >= 2 && strings.HasPrefix(content, `"`) && strings.HasSuffix(content, `"`) {
				content = content[1 : len(content)-1]
			}
			data["text"] = content
		}
	case "MX":
		if edit.HasContent {
			data["exchange"] = content
		}
		if edit.HasPrio {
			data["priority"] = edit.Prio
		}
	case "SRV":
		if edit.HasContent {
			fields := strings.Fields(content)
			weight, errWeight := strconv.Atoi(firstField(fields, 0))
			port, errPort := strconv.Atoi(firstField(fields, 1))
			if len(fields) != 3 || errWeight != nil || errPort != nil {
				return nil, bad("--prio 10 --content \"5 5060 sip.example.com\"")
			}
			data["weight"], data["port"], data["target"] = weight, port, fields[2]
		}
		if edit.HasPrio {
			data["priority"] = edit.Prio
		}
	case "CAA":
		if edit.HasContent {
			fields := strings.SplitN(content, " ", 3)
			flags, err := strconv.Atoi(firstField(fields, 0))
			if len(fields) != 3 || err != nil {
				return nil, bad("--content \"0 issue letsencrypt.org\"")
			}
			data["flags"], data["tag"], data["value"] = flags, fields[1], strings.Trim(strings.TrimSpace(fields[2]), `"`)
		}
	}
	return data, nil
}

func firstField(fields []string, at int) string {
	if at < len(fields) {
		return fields[at]
	}
	return ""
}

func dnsGeoAdd(account string, zone dnsZone, edit dnsEdit, args parsedArgs, format string) error {
	name := dnsRelativeName(edit.Name, zone.Name)
	if edit.CDN {
		return dnsGeoChange(account, zone, []map[string]any{{"op": "set_target", "name": name, "target": map[string]any{"kind": "cdn"}}}, args, format)
	}
	data, err := dnsGeoData(edit.Type, edit, nil)
	if err != nil {
		return err
	}
	return dnsGeoChange(account, zone, []map[string]any{{"op": "create", "name": name, "type": edit.Type, "ttl": edit.TTL, "data": data}}, args, format)
}

func dnsGeoUpdate(account string, zone dnsZone, record dnsRecord, edit dnsEdit, args parsedArgs, format string) error {
	name := dnsRelativeName(record.Name, zone.Name)
	values := edit.HasContent || edit.HasTTL || edit.HasPrio
	switch {
	case edit.CDN:
		return dnsGeoChange(account, zone, []map[string]any{{"op": "set_target", "name": name, "target": map[string]any{"kind": "cdn"}}}, args, format)
	case record.CDN && !edit.NoCDN:
		return errExitMessage(1, T("This record is served through the CDN: the platform sets what it holds. Take it off the CDN with --no-cdn first; --content in the same command says where it points then."))
	case edit.NoCDN && record.CDN && !edit.HasContent:
		// Back to what the name pointed at before it went on the CDN.
		return dnsGeoChange(account, zone, []map[string]any{{"op": "set_target", "name": name, "target": map[string]any{"kind": "literal", "restore": "prior"}}}, args, format)
	case edit.NoCDN && record.CDN:
		// Off the CDN and to the given address or host: the type follows from it.
		literal, key := "CNAME", "host"
		if v4, v6 := dnsLooksLikeIP(edit.Content); v4 {
			literal, key = "A", "address"
		} else if v6 {
			literal, key = "AAAA", "address"
		}
		entry := map[string]any{"type": literal, "data": map[string]any{key: edit.Content}}
		if edit.HasTTL {
			entry["ttl"] = edit.TTL
		}
		return dnsGeoChange(account, zone, []map[string]any{{"op": "set_target", "name": name, "target": map[string]any{"kind": "literal", "records": []any{entry}}}}, args, format)
	case !values:
		if format == "json" {
			return printJSON(map[string]any{"status": "success", "changed": false})
		}
		fmt.Printf(T("%s is not served through the CDN. Nothing was changed.")+"\n", terminalSafe(record.Name))
		return nil
	}
	op := map[string]any{"op": "update", "id": dnsID(record.ID)}
	if edit.HasTTL {
		op["ttl"] = edit.TTL
	}
	if edit.HasContent || edit.HasPrio {
		data, err := dnsGeoData(record.Type, edit, childMap(record.Raw, "data"))
		if err != nil {
			return err
		}
		op["data"] = data
	}
	return dnsGeoChange(account, zone, []map[string]any{op}, args, format)
}

// dnsGeoRow is one side of a previewed change on one line.
func dnsGeoRow(row map[string]any) string {
	parts := []string{strval(row["fqdn"]), strval(row["type"])}
	if content := strval(row["content"]); content != "" {
		parts = append(parts, content)
	}
	if strval(row["kind"]) == "cdn" {
		parts = append(parts, "(CDN)")
	}
	if ttl := wafNumber(row["ttl"]); ttl != "" && strval(row["kind"]) != "cdn" {
		parts = append(parts, "TTL "+ttl)
	}
	return terminalSafe(strings.Join(parts, " "))
}

// dnsGeoPrintDiff prints what a previewed change does: + added, - deleted,
// ~ changed, one line per record.
func dnsGeoPrintDiff(preview map[string]any) {
	for _, entry := range arrayMap(preview["diff"]) {
		before, after := childMap(entry, "before"), childMap(entry, "after")
		switch strval(entry["action"]) {
		case "create":
			fmt.Println("+ " + dnsGeoRow(after))
		case "delete":
			fmt.Println("- " + dnsGeoRow(before))
		case "update":
			fmt.Println("~ " + dnsGeoRow(before) + "  ->  " + dnsGeoRow(after))
		}
	}
	for _, warning := range arrayMap(preview["warnings"]) {
		if text := strval(warning["message"]); text != "" {
			fmt.Fprintf(os.Stderr, T("Warning: %s")+"\n", terminalSafe(text))
		}
	}
}

// dnsGeoErrors words the errors of a preview that cannot be applied.
func dnsGeoErrors(preview map[string]any) string {
	var lines []string
	for _, item := range arrayMap(preview["errors"]) {
		text := terminalSafe(strval(item["message"]))
		if text == "" {
			text = terminalSafe(strval(item["code"]))
		}
		lines = append(lines, text)
	}
	if len(lines) == 0 {
		return T("unexpected response from the API")
	}
	return strings.Join(lines, "\n  ")
}

// dnsGeoChange previews ops on the zone and, unless --dry-run, applies them.
func dnsGeoChange(account string, zone dnsZone, ops []map[string]any, args parsedArgs, format string) error {
	comment := option(args, "comment", "")
	if comment == "true" {
		comment = ""
	}
	if len([]rune(comment)) > 500 {
		return errExitMessage(2, T("--comment can hold at most 500 characters."))
	}
	preview, err := requestJSONWithHeaders(http.MethodPost, dnsGeoBase(account, zone)+"/changes/preview",
		map[string]any{"base_version": zone.Version, "ops": ops}, protectHeaders())
	if err != nil {
		return err
	}
	refused, reason := protectReason(preview)
	if ok, _ := preview["ok"].(bool); refused || !ok {
		if format == "json" {
			_ = printJSON(preview)
			return errExit(1)
		}
		if !refused {
			reason = dnsGeoErrors(preview)
		}
		return errExitMessage(1, fmt.Sprintf(T("The change was refused, nothing was changed: %s"), reason))
	}
	changed, _ := preview["changed"].(bool)
	if args.Bools["dry_run"] || !changed {
		if format == "json" {
			return printJSON(preview)
		}
		dnsGeoPrintDiff(preview)
		if !changed {
			fmt.Println(T("Nothing to change: the zone already is this way."))
		}
		if args.Bools["dry_run"] {
			fmt.Println(T("Dry run: the API checked the change and nothing was changed."))
		}
		return nil
	}

	body := map[string]any{"base_version": zone.Version, "ops": ops, "idempotency_key": dnsNewKey(), "source": "api"}
	if comment != "" {
		body["comment"] = comment
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, dnsGeoBase(account, zone)+"/changes", body, protectHeaders())
	if err != nil {
		return err
	}
	if httpStatusOf(resp) == http.StatusConflict {
		if format == "json" {
			_ = printJSON(resp)
			return errExit(1)
		}
		return errExitMessage(1, T("The zone changed while this ran, so nothing was applied. Run the command again."))
	}
	if done, err := protectEnd(resp, format, T("The change was refused, nothing was changed: %s")); done {
		return err
	}
	dnsGeoPrintDiff(preview)
	version, _ := intFrom(resp["version"])
	fmt.Printf(T("Applied: the zone is at version %d now. Its nameservers get it shortly; `cdnctl dns zones list` shows when it is published everywhere.")+"\n", version)
	return nil
}

// cmd: cdnctl dns records apply
func dnsRecordsApply(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	name, err := dnsNeedZone(args)
	if err != nil {
		return err
	}
	file := option(args, "file", "")
	if file == "" || file == "true" {
		return errExitMessage(2, T("--file is needed: a JSON file with the list of changes."))
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return errExitMessage(2, fmt.Sprintf(T("%s could not be read: %v"), file, err))
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err == nil {
		if wrapped, isObject := decoded.(map[string]any); isObject {
			decoded = wrapped["ops"]
		}
	}
	list, _ := decoded.([]any)
	ops := arrayMap(list)
	if len(ops) == 0 || len(ops) != len(list) {
		return errExitMessage(2, fmt.Sprintf(T("%s must hold a JSON list of changes, such as: %s"), file, `[{"op":"create","name":"www","type":"A","ttl":300,"data":{"address":"203.0.113.10"}}]`))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	zone, err := dnsFindZone(account, name)
	if err != nil {
		return err
	}
	if !zone.Geo {
		return errExitMessage(1, fmt.Sprintf(T("%s is a classic zone: a list of changes works on Geo DNS zones only. Use add, update and rm for it."), terminalSafe(zone.Name)))
	}
	return dnsGeoChange(account, zone, ops, args, format)
}
