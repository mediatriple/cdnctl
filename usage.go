package main

import (
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

// cdnctl usage: what the account has used. `quota` is the month's pool against
// the package (the panel's quota card); `platform` is the metering history of
// the platform side (storage, disks, databases, traffic), hour by hour; the
// reports by day and period (traffic, cache, edge) are in usage_reports.go.
func init() {
	registerCommand("usage", cmdUsage)
	addFlags("usage", "account", "format", "limit")
	addSwitches("usage", "refresh")
}

func usageUsageError() error {
	return protectUsage(
		"cdnctl usage quota [--account <uuid>] [--format table|json]",
		"cdnctl usage platform [--limit 30] [--refresh] [--account <uuid>] [--format table|json]",
		usageLineTraffic,
		usageLineCache,
		usageLineEdge,
	)
}

// usageFlags is what each report reads. The flag table is one for the whole
// command, so a flag of another report is refused here: `--period 7d` on the
// traffic report would otherwise be passed over and answer today.
var usageFlags = map[string][]string{
	"quota":    {"account", "format"},
	"platform": {"account", "format", "limit", "refresh"},
	"traffic":  {"account", "format", "from", "to", "out"},
	"cache":    {"account", "format", "from", "to", "out"},
	"edge":     {"account", "format", "period"},
}

func cmdUsage(args parsedArgs) error {
	if len(args.Positionals) != 1 {
		return usageUsageError()
	}
	flags, known := usageFlags[args.Positionals[0]]
	if !known || wafUnexpected(args, 1, flags...) != "" {
		return usageUsageError()
	}
	switch args.Positionals[0] {
	case "quota":
		return usageQuota(args)
	case "platform":
		return usagePlatform(args)
	case "traffic", "cache":
		return usageRange(args, args.Positionals[0])
	case "edge":
		return usageEdge(args)
	}
	return usageUsageError()
}

// usageQuota prints the month's quota pool: GET accounts/{uuid}/quota.
func usageQuota(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/quota", nil, protectHeaders())
	if err != nil {
		return err
	}
	if done, err := protectEnd(resp, format, T("The quota could not be read: %s")); done {
		return err
	}
	quota := childMap(resp, "quota")
	if quota == nil {
		return errExitMessage(1, fmt.Sprintf(T("The quota could not be read: %s"), T("unexpected response from the API")))
	}

	gb := func(value any) string {
		number, ok := protectFloat(value)
		if !ok {
			return "-"
		}
		return strconv.FormatFloat(number, 'f', 2, 64) + " GB"
	}
	pairs := [][2]string{}
	if name := terminalSafe(strval(quota["package_name"])); name != "" {
		pairs = append(pairs, [2]string{T("Package"), name})
	}
	pairs = append(pairs, [2]string{T("Period"), terminalSafe(strval(quota["period_start"])) + " - " + terminalSafe(strval(quota["period_end"]))})
	total, hasQuota := protectFloat(quota["quota_gb"])
	switch bonus, _ := protectFloat(quota["bonus_gb"]); {
	case !hasQuota:
		pairs = append(pairs, [2]string{T("Quota"), T("this package has no monthly quota")})
	case bonus > 0:
		pairs = append(pairs, [2]string{T("Quota"), fmt.Sprintf(T("%s (package %s + bonus %s)"), gb(total), gb(quota["package_quota_gb"]), gb(bonus))})
	default:
		pairs = append(pairs, [2]string{T("Quota"), gb(total)})
	}
	used := gb(quota["used_gb"])
	if percent, ok := protectFloat(quota["percent"]); ok {
		used += fmt.Sprintf(" (%d%%)", int(percent))
	}
	pairs = append(pairs, [2]string{T("Used"), used})
	if hasQuota {
		pairs = append(pairs, [2]string{T("Remaining"), gb(quota["remaining_gb"])})
	}
	protectPairs(os.Stdout, pairs)

	// What used it, largest first. A line that used nothing is left out.
	type line struct {
		label string
		gb    float64
	}
	var lines []line
	for key, raw := range childMap(quota, "components") {
		component, _ := raw.(map[string]any)
		if poolGb, ok := protectFloat(component["pool_gb"]); ok && poolGb > 0 {
			lines = append(lines, line{usageComponentLabel(key), poolGb})
		}
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].gb != lines[j].gb {
			return lines[i].gb > lines[j].gb
		}
		return lines[i].label < lines[j].label
	})
	fmt.Println()
	rows := [][]string{{T("USED FOR"), "GB"}}
	for _, l := range lines {
		rows = append(rows, []string{l.label, strconv.FormatFloat(l.gb, 'f', 2, 64)})
	}
	protectTable(rows)
	return nil
}

// usageComponentLabel names one line of the pool. A line this build does not
// know yet is shown under the API's own key.
func usageComponentLabel(key string) string {
	switch key {
	case "traffic":
		return T("Traffic")
	case "object_storage_traffic":
		return T("Object storage downloads")
	case "storage":
		return T("Storage (highest of the month)")
	case "image_optimization":
		return T("Image optimization")
	case "purge":
		return T("Cache purges")
	case "object_storage_encryption":
		return T("Encrypted object storage")
	case "container_registry":
		return T("Container registry")
	case "db_backups":
		return T("Database backups")
	case "container_disks":
		return T("Container disks")
	}
	return terminalSafe(strings.ReplaceAll(key, "_", " "))
}

// usagePlatform prints the platform metering: the current hour and the last
// snapshots. --refresh takes a new snapshot first (a write: a viewer cannot).
func usagePlatform(args parsedArgs) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	limit, err := protectInt(args, "limit", 30)
	if err != nil {
		return err
	}
	if limit < 1 || limit > 168 {
		return errExitMessage(2, T("--limit must be between 1 and 168 (one snapshot per hour, a week at most)"))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	if args.Bools["refresh"] {
		refreshed, err := requestJSONWithHeaders(http.MethodPost, "accounts/"+account+"/platform/usage/refresh", nil, protectHeaders())
		if err != nil {
			return err
		}
		if refused, reason := protectReason(refreshed); refused {
			if format == "json" {
				if err := printJSON(refreshed); err != nil {
					return err
				}
				return errExit(1)
			}
			return errExitMessage(1, fmt.Sprintf(T("A new usage snapshot could not be taken: %s"), reason))
		}
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/platform/usage?limit="+strconv.Itoa(limit), nil, protectHeaders())
	if err != nil {
		return err
	}
	if done, err := protectEnd(resp, format, T("The platform usage could not be read: %s")); done {
		return err
	}

	bytes := func(value any) string {
		if number, ok := wafInt(value); ok {
			return humanBytes(number)
		}
		return "-"
	}
	current := childMap(resp, "current")
	if current != nil {
		kind := terminalSafe(strval(current["platform_type"]))
		if kind == "" {
			kind = "-"
		}
		protectPairs(os.Stdout, [][2]string{
			{T("Platform"), kind},
			{T("Period"), protectLocalTime(strval(current["period_start"])) + " - " + protectLocalTime(strval(current["period_end"]))},
			{T("Object storage"), bytes(current["object_storage_usage_bytes"])},
			{T("Disks"), bytes(current["persistent_storage_usage_bytes"])},
			{T("Databases"), bytes(current["database_usage_bytes"])},
			{T("Traffic"), bytes(current["edge_egress_bytes"])},
		})
	}
	snapshots := arrayMap(resp["snapshots"])
	if len(snapshots) == 0 {
		fmt.Fprintln(os.Stderr, T("No usage snapshots yet. One is taken every hour; `cdnctl usage platform --refresh` takes one now."))
		return nil
	}
	fmt.Println()
	rows := [][]string{{T("HOUR ENDING"), T("OBJECT STORAGE"), T("DISKS"), T("DATABASES"), T("TRAFFIC")}}
	for _, snapshot := range snapshots {
		rows = append(rows, []string{
			protectLocalTime(strval(snapshot["period_end"])),
			bytes(snapshot["object_storage_usage_bytes"]),
			bytes(snapshot["persistent_storage_usage_bytes"]),
			bytes(snapshot["database_usage_bytes"]),
			bytes(snapshot["edge_egress_bytes"]),
		})
	}
	protectTable(rows)
	return nil
}
