package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// cdnctl dns: the account's DNS zones and their records.
//
// An account's zones live on one of two DNS layers, and the command line is the
// same for both: cdnctl reads which one a zone is on and calls that layer's API.
//
//   - classic: one request per record (dns_classic.go). No preview on the
//     server, so --dry-run only shows what would be sent.
//   - Geo DNS: every write is a list of changes that the API previews first and
//     then applies as one version of the zone (dns_v2.go).
//
// The account is always the one named with --account (or the saved one): the
// panel's selected account is never read and never changed.
func init() {
	registerCommand("dns", cmdDns)
	addFlags("dns", "account", "format", "zone", "type", "search", "name", "content", "ttl", "prio", "id", "file", "comment", "app")
	addSwitches("dns", "cdn", "no_cdn", "dry_run", "yes")
}

var dnsUsageLines = []string{
	"cdnctl dns zones list [--account <uuid>] [--format table|json]",
	"cdnctl dns records list --zone <zone> [--type <type>] [--search <text>]",
	"cdnctl dns records add --zone <zone> --name <name> --type <type> --content <value> [--ttl 300] [--prio <n>] [--dry-run]",
	"cdnctl dns records add --zone <zone> --name <name> --cdn [--app <uuid>] [--dry-run]",
	"cdnctl dns records update --zone <zone> (--id <id> | --name <name> --type <type>) [--content <value>] [--ttl <seconds>] [--prio <n>] [--cdn | --no-cdn] [--dry-run]",
	"cdnctl dns records rm --zone <zone> (--id <id> | --name <name> --type <type>) --yes [--dry-run]",
	"cdnctl dns records apply --zone <zone> --file <ops.json> [--comment <text>] [--dry-run]",
}

func dnsUsage() error { return protectUsage(dnsUsageLines...) }

// dnsTypes is what both layers accept from a customer.
var dnsTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}

func cmdDns(args parsedArgs) error {
	if len(args.Positionals) != 2 {
		return dnsUsage()
	}
	switch args.Positionals[0] + " " + args.Positionals[1] {
	case "zones list":
		return dnsZonesList(args)
	case "records list":
		return dnsRecordsList(args)
	case "records add":
		return dnsRecordsAdd(args)
	case "records update":
		return dnsRecordsUpdate(args)
	case "records rm":
		return dnsRecordsRemove(args)
	case "records apply":
		return dnsRecordsApply(args)
	}
	return dnsUsage()
}

// dnsZone is a zone of the account and the layer it is on.
type dnsZone struct {
	Name    string
	Geo     bool
	ID      int // Geo DNS: the zone's id. Classic: the domain's id, known once its records are read.
	Version int // Geo DNS: the version a change is made on
}

// dnsRecord is one record of either layer, as the commands show and pick it.
type dnsRecord struct {
	ID      string
	Name    string // fully qualified, lower case, no trailing dot
	Type    string
	Content string
	TTL     string
	Prio    string // "" when the type has none
	CDN     bool
	Raw     map[string]any
}

// text is the record on one line, for a result sentence.
func (r dnsRecord) text() string {
	parts := []string{r.Name, r.Type}
	if r.Prio != "" {
		parts = append(parts, r.Prio)
	}
	if r.Content != "" {
		parts = append(parts, r.Content)
	}
	if r.CDN {
		parts = append(parts, "(CDN)")
	}
	return terminalSafe(strings.Join(parts, " "))
}

func dnsCleanZone(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// dnsFullName is the record name as the DNS has it: "www" and "@" are read
// inside the zone, a name that already ends with the zone stays.
func dnsFullName(name, zone string) string {
	name = dnsCleanZone(name)
	if name == "" || name == "@" || name == zone {
		return zone
	}
	if strings.HasSuffix(name, "."+zone) {
		return name
	}
	return name + "." + zone
}

// dnsRelativeName is the name inside the zone: "@" for the zone itself.
func dnsRelativeName(name, zone string) string {
	full := dnsFullName(name, zone)
	if full == zone {
		return "@"
	}
	return strings.TrimSuffix(full, "."+zone)
}

// dnsGeoZones reads the account's zones from the Geo DNS API. available is
// false when the account is not on Geo DNS (or the installation has none):
// its zones are classic ones then.
func dnsGeoZones(account string) (resp map[string]any, available bool, err error) {
	resp, err = requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/dns/zones", nil, protectHeaders())
	if err != nil {
		return nil, false, err
	}
	if httpStatusOf(resp) == http.StatusNotFound && strval(resp["error_code"]) != "account_not_found" {
		return resp, false, nil
	}
	if refused, reason := protectReason(resp); refused {
		return resp, false, errExitMessage(1, fmt.Sprintf(T("The DNS zones could not be read: %s"), reason))
	}
	return resp, true, nil
}

// dnsClassicZoneList reads the classic zones of an account that is not on Geo
// DNS. The route answers for the account the request names; an installation
// from before that answers for the account selected in the panel instead, so
// the first zone is checked against the named account before anything is shown.
func dnsClassicZoneList(account string) (map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "dns_settings?account_uuid="+url.QueryEscape(account), nil, protectHeaders())
	if err != nil {
		return nil, err
	}
	if refused, reason := protectReason(resp); refused {
		return resp, errExitMessage(1, fmt.Sprintf(T("The DNS zones could not be read: %s"), reason))
	}
	domains := arrayMap(resp["domains"])
	if len(domains) == 0 {
		return resp, nil
	}
	first := dnsCleanZone(strval(domains[0]["name"]))
	check, err := requestJSONWithHeaders(http.MethodGet, "domain/"+account+"/"+url.PathEscape(first), nil, protectHeaders())
	if err != nil {
		return nil, err
	}
	if refused, _ := apiRefused(check); refused || dnsCleanZone(strval(childMap(check, "domain")["name"])) != first {
		return nil, errExitMessage(1, T("This installation cannot list the zones of this account yet. A zone you name still works: `cdnctl dns records list` with --zone <zone>."))
	}
	return resp, nil
}

// cmd: cdnctl dns zones list
func dnsZonesList(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, geo, err := dnsGeoZones(account)
	if err == nil && !geo {
		resp, err = dnsClassicZoneList(account)
	}
	if err != nil {
		if format == "json" && resp != nil {
			_ = printJSON(resp)
			return errExit(1)
		}
		return err
	}
	if format == "json" {
		return printJSON(resp)
	}

	rows := [][]string{{T("ZONE"), "DNS", T("RECORDS"), T("STATUS"), T("PUBLISHED")}}
	for _, zone := range arrayMap(resp["zones"]) {
		counts := childMap(zone, "records")
		customer, _ := intFrom(counts["customer"])
		cdn, _ := intFrom(counts["cdn"])
		published := T("no")
		if complete, _ := childMap(zone, "publication")["complete"].(bool); complete {
			published = T("yes")
		}
		rows = append(rows, []string{terminalSafe(dnsCleanZone(strval(zone["name"]))), "geo", strconv.Itoa(customer + cdn), terminalSafe(strval(zone["status"])), published})
	}
	for _, zone := range arrayMap(resp["classic_zones"]) {
		rows = append(rows, []string{terminalSafe(dnsCleanZone(strval(zone["name"]))), "classic", "-", "-", "-"})
	}
	for _, zone := range arrayMap(resp["domains"]) {
		rows = append(rows, []string{terminalSafe(dnsCleanZone(strval(zone["name"]))), "classic", strconv.Itoa(len(arrayMap(zone["records"]))), "-", "-"})
	}
	if len(rows) == 1 {
		fmt.Fprintln(os.Stderr, T("This account has no DNS zones."))
		return nil
	}
	protectTable(rows)
	return nil
}

// dnsNeedZone reads --zone.
func dnsNeedZone(args parsedArgs) (string, error) {
	zone := dnsCleanZone(option(args, "zone", ""))
	if zone == "" || zone == "true" {
		return "", errExitMessage(2, T("--zone is needed: the zone's name, as `cdnctl dns zones list` shows it."))
	}
	return zone, nil
}

// dnsFindZone tells which layer the named zone is on. A zone of an account
// that is not on Geo DNS is taken as classic: reading its records says whether
// it exists.
func dnsFindZone(account, name string) (dnsZone, error) {
	resp, geo, err := dnsGeoZones(account)
	if err != nil {
		return dnsZone{}, err
	}
	if !geo {
		return dnsZone{Name: name}, nil
	}
	for _, zone := range arrayMap(resp["zones"]) {
		if dnsCleanZone(strval(zone["name"])) == name {
			id, _ := intFrom(zone["id"])
			version, _ := intFrom(zone["version"])
			return dnsZone{Name: name, Geo: true, ID: id, Version: version}, nil
		}
	}
	for _, zone := range arrayMap(resp["classic_zones"]) {
		if dnsCleanZone(strval(zone["name"])) == name {
			return dnsZone{Name: name}, nil
		}
	}
	return dnsZone{}, dnsNoZone(name)
}

func dnsNoZone(name string) error {
	return errExitMessage(1, fmt.Sprintf(T("No DNS zone named %s on this account. `cdnctl dns zones list` shows the account's zones."), terminalSafe(name)))
}

// dnsRecords reads the zone's records from its layer. resp is the API's answer
// (for --format json); zone gets its id and, on Geo DNS, its current version.
func dnsRecords(account string, zone *dnsZone, recordType, search string) ([]dnsRecord, map[string]any, error) {
	if zone.Geo {
		return dnsGeoRecords(account, zone, recordType, search)
	}
	return dnsClassicRecords(account, zone, recordType, search)
}

// cmd: cdnctl dns records list
func dnsRecordsList(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	name, err := dnsNeedZone(args)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	zone, err := dnsFindZone(account, name)
	if err != nil {
		return err
	}
	records, resp, err := dnsRecords(account, &zone, strings.ToUpper(option(args, "type", "")), option(args, "search", ""))
	if err != nil {
		if format == "json" && resp != nil {
			_ = printJSON(resp)
			return errExit(1)
		}
		return err
	}
	if format == "json" {
		return printJSON(resp)
	}
	if len(records) == 0 {
		fmt.Fprintln(os.Stderr, T("No records match."))
		return nil
	}
	rows := [][]string{{"ID", T("NAME"), T("TYPE"), T("CONTENT"), "TTL", "PRIO", "CDN"}}
	for _, record := range records {
		prio, cdn := record.Prio, "-"
		if prio == "" {
			prio = "-"
		}
		if record.CDN {
			cdn = T("yes")
		}
		rows = append(rows, []string{terminalSafe(record.ID), terminalSafe(record.Name), terminalSafe(record.Type), terminalSafe(record.Content), terminalSafe(record.TTL), terminalSafe(prio), cdn})
	}
	protectTable(rows)
	return nil
}

// dnsPick finds the one record a command names: --id, or --name with --type.
func dnsPick(records []dnsRecord, args parsedArgs, zone string) (dnsRecord, error) {
	id, name, recordType := option(args, "id", ""), option(args, "name", ""), strings.ToUpper(option(args, "type", ""))
	var matches []dnsRecord
	for _, record := range records {
		switch {
		case id != "":
			if record.ID == id {
				matches = append(matches, record)
			}
		case record.Name == dnsFullName(name, zone) && (recordType == "" || record.Type == recordType):
			matches = append(matches, record)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return dnsRecord{}, errExitMessage(1, fmt.Sprintf(T("No such record in %s. `cdnctl dns records list` shows the zone's records and their ids."), terminalSafe(zone)))
	}
	lines := []string{T("Several records match. Name one with --id:")}
	for _, record := range matches {
		lines = append(lines, "  "+terminalSafe(record.ID)+"  "+record.text())
	}
	return dnsRecord{}, errExitMessage(1, strings.Join(lines, "\n"))
}

// dnsSelectorGiven checks that a record is named before anything is read.
func dnsSelectorGiven(args parsedArgs) error {
	id, name := option(args, "id", ""), option(args, "name", "")
	if (id == "" || id == "true") && (name == "" || name == "true") {
		return errExitMessage(2, T("Name the record: --id <id> from `cdnctl dns records list`, or --name <name> with --type <type>."))
	}
	return nil
}

// dnsEdit is what add and update were asked to set.
type dnsEdit struct {
	Name, Type, Content string
	TTL, Prio           int
	HasContent          bool
	HasTTL, HasPrio     bool
	CDN, NoCDN          bool
}

// dnsReadEdit reads the value flags. An MX or SRV content that starts with its
// priority ("10 mail.example.com") is split when --prio is not given.
func dnsReadEdit(args parsedArgs) (dnsEdit, error) {
	edit := dnsEdit{
		Name:  strings.TrimSpace(option(args, "name", "")),
		Type:  strings.ToUpper(strings.TrimSpace(option(args, "type", ""))),
		CDN:   args.Bools["cdn"],
		NoCDN: args.Bools["no_cdn"],
	}
	if edit.Name == "true" {
		edit.Name = ""
	}
	if edit.Type == "TRUE" {
		edit.Type = ""
	}
	if edit.Type != "" && !containsString(dnsTypes, edit.Type) {
		return edit, errExitMessage(2, fmt.Sprintf(T("%s is not a record type the DNS accepts. Types: %s"), terminalSafe(edit.Type), strings.Join(dnsTypes, " ")))
	}
	if edit.CDN && edit.NoCDN {
		return edit, errExitMessage(2, T("Use --cdn or --no-cdn, not both."))
	}
	if content, given := args.Options["content"]; given && content != "true" {
		edit.Content, edit.HasContent = strings.TrimSpace(content), true
	}
	var err error
	if _, given := args.Options["ttl"]; given {
		if edit.TTL, err = protectInt(args, "ttl", 0); err != nil {
			return edit, err
		}
		edit.HasTTL = true
	}
	if _, given := args.Options["prio"]; given {
		if edit.Prio, err = protectInt(args, "prio", 0); err != nil {
			return edit, err
		}
		edit.HasPrio = true
	}
	if edit.CDN && (edit.HasContent || edit.HasTTL || edit.HasPrio) {
		return edit, errExitMessage(2, T("--cdn takes no --content, --ttl or --prio: the platform sets where the name points."))
	}
	if edit.CDN && edit.Type != "" && edit.Type != "A" && edit.Type != "CNAME" {
		return edit, errExitMessage(2, T("--cdn works for A and CNAME names only."))
	}
	return edit, nil
}

// dnsSplitPrio takes a leading priority out of an MX or SRV content.
func dnsSplitPrio(recordType string, edit *dnsEdit) {
	if edit.HasPrio || !edit.HasContent || (recordType != "MX" && recordType != "SRV") {
		return
	}
	fields := strings.Fields(edit.Content)
	want := 2
	if recordType == "SRV" {
		want = 4
	}
	if len(fields) != want {
		return
	}
	if prio, err := strconv.Atoi(fields[0]); err == nil {
		edit.Prio, edit.HasPrio = prio, true
		edit.Content = strings.Join(fields[1:], " ")
	}
}

// cmd: cdnctl dns records add
func dnsRecordsAdd(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	name, err := dnsNeedZone(args)
	if err != nil {
		return err
	}
	edit, err := dnsReadEdit(args)
	if err != nil {
		return err
	}
	switch {
	case edit.Name == "":
		return errExitMessage(2, T("--name is needed: the record's name, such as www, or @ for the zone itself."))
	case edit.NoCDN || option(args, "id", "") != "":
		return dnsUsage()
	case edit.CDN:
	case edit.Type == "":
		return errExitMessage(2, fmt.Sprintf(T("--type is needed: one of %s"), strings.Join(dnsTypes, " ")))
	case !edit.HasContent || edit.Content == "":
		return errExitMessage(2, T("--content is needed: what the record points at or holds."))
	}
	if !edit.CDN {
		dnsSplitPrio(edit.Type, &edit)
		if (edit.Type == "MX" || edit.Type == "SRV") && !edit.HasPrio {
			return errExitMessage(2, T("--prio is needed for MX and SRV records, such as --prio 10."))
		}
		if !edit.HasTTL {
			edit.TTL = 300
		}
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	zone, err := dnsFindZone(account, name)
	if err != nil {
		return err
	}
	if zone.Geo {
		return dnsGeoAdd(account, zone, edit, args, format)
	}
	return dnsClassicAdd(account, zone, edit, args, format)
}

// cmd: cdnctl dns records update
func dnsRecordsUpdate(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	name, err := dnsNeedZone(args)
	if err != nil {
		return err
	}
	if err := dnsSelectorGiven(args); err != nil {
		return err
	}
	edit, err := dnsReadEdit(args)
	if err != nil {
		return err
	}
	if !edit.HasContent && !edit.HasTTL && !edit.HasPrio && !edit.CDN && !edit.NoCDN {
		return errExitMessage(2, T("Nothing to change: give --content, --ttl, --prio, --cdn or --no-cdn."))
	}
	if edit.HasContent && edit.Content == "" {
		return errExitMessage(2, T("--content is needed: what the record points at or holds."))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	zone, err := dnsFindZone(account, name)
	if err != nil {
		return err
	}
	records, _, err := dnsRecords(account, &zone, "", "")
	if err != nil {
		return err
	}
	record, err := dnsPick(records, args, zone.Name)
	if err != nil {
		return err
	}
	dnsSplitPrio(record.Type, &edit)
	if zone.Geo {
		return dnsGeoUpdate(account, zone, record, edit, args, format)
	}
	return dnsClassicUpdate(account, zone, record, edit, args, format)
}

// cmd: cdnctl dns records rm
func dnsRecordsRemove(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	name, err := dnsNeedZone(args)
	if err != nil {
		return err
	}
	if err := dnsSelectorGiven(args); err != nil {
		return err
	}
	if !args.Bools["dry_run"] {
		if err := requireYes(args, T("delete the DNS record")); err != nil {
			return err
		}
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	zone, err := dnsFindZone(account, name)
	if err != nil {
		return err
	}
	records, _, err := dnsRecords(account, &zone, "", "")
	if err != nil {
		return err
	}
	record, err := dnsPick(records, args, zone.Name)
	if err != nil {
		return err
	}
	if zone.Geo {
		return dnsGeoChange(account, zone, []map[string]any{{"op": "delete", "id": dnsID(record.ID)}}, args, format)
	}
	return dnsClassicRemove(account, record, args, format)
}

// dnsID sends a record id as the number it is.
func dnsID(id string) any {
	if number, err := strconv.Atoi(id); err == nil {
		return number
	}
	return id
}

// dnsLooksLikeIP tells an address from a host name, for a record whose type
// follows from its content.
func dnsLooksLikeIP(content string) (isV4, isV6 bool) {
	ip := net.ParseIP(strings.TrimSpace(content))
	if ip == nil {
		return false, false
	}
	return ip.To4() != nil, ip.To4() == nil
}
