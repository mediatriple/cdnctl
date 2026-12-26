package main

import (
	"fmt"
	"net/http"
	"os"
)

// cdnctl logs enable|disable: the Access logs page's switch,
// PUT accounts/{uuid}/logpush {enabled, mask_ip?}. The answer carries the
// state as `cdnctl logs status` reads it, and changed (false when it already
// was so: nothing is sent to the edges).
func init() {
	addSwitches("logs", "mask_ip", "no_mask_ip", "yes")
}

var logsSwitchUsageLines = []string{
	"cdnctl logs enable [--mask-ip|--no-mask-ip] [--account <uuid>] [--format table|json]",
	"cdnctl logs disable --yes [--account <uuid>] [--format table|json]",
}

func cmdLogsSwitch(args parsedArgs, account string, enable bool) error {
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if len(args.Positionals) != 1 {
		return protectUsage(logsSwitchUsageLines...)
	}
	mask, noMask := args.Bools["mask_ip"], args.Bools["no_mask_ip"]
	body := map[string]any{"enabled": enable}
	switch {
	case mask && noMask:
		return errExitMessage(2, T("Give --mask-ip or --no-mask-ip, not both."))
	case !enable && (mask || noMask):
		return errExitMessage(2, T("--mask-ip and --no-mask-ip go with `cdnctl logs enable`."))
	case mask:
		body["mask_ip"] = true
	case noMask:
		body["mask_ip"] = false
	}
	if !enable {
		if err := requireYes(args, T("stop the delivery of the access logs")); err != nil {
			return err
		}
	}

	resp, err := requestJSONWithHeaders(http.MethodPut, "accounts/"+account+"/logpush", body, protectHeaders())
	if err != nil {
		return err
	}
	// An installation from before the switch had a route answers the PUT with
	// 405 (the address only reads there).
	if protectRouteMissing(resp) {
		if format == "json" {
			_ = printJSON(logsPublicAnswer(resp))
		}
		return errExitMessage(1, T("This installation cannot switch access-log delivery from the terminal yet. Switch it in the panel: Access logs."))
	}
	if refused, reason := protectReason(resp); refused {
		if format == "json" {
			_ = printJSON(logsPublicAnswer(resp))
			return errExit(1)
		}
		switch strval(resp["error_code"]) {
		case "permission_denied":
			return errExitMessage(1, T("Your role can read the access logs but cannot switch their delivery. The account's owner or an editor can."))
		case "logpush_unavailable":
			return errExitMessage(1, T("Access-log delivery cannot be turned on for this account yet. `cdnctl logs status` shows whether it can."))
		}
		return errExitMessage(1, fmt.Sprintf(T("Access-log delivery was not changed: %s"), reason))
	}
	if format == "json" {
		return printJSON(logsPublicAnswer(resp))
	}

	state := childMap(resp, "logpush")
	on, _ := state["enabled"].(bool)
	if on != enable {
		return errExitMessage(1, fmt.Sprintf(T("Access-log delivery was not changed: %s"), T("unexpected response from the API")))
	}
	if !on {
		fmt.Printf(T("Access-log delivery is off. The files already delivered stay for their %s days: `cdnctl logs list` and `cdnctl logs pull` still reach them.")+"\n", wafNumber(state["retention_days"]))
	} else {
		fmt.Println(T("Access-log delivery is on."))
		if masked, _ := state["mask_ip"].(bool); masked {
			fmt.Println(T("Visitor IP addresses are masked in the logs: the network stays, the host part is dropped."))
		} else {
			fmt.Println(T("Visitor IP addresses are written in full. To mask them: `cdnctl logs enable --mask-ip`"))
		}
	}
	changed, _ := resp["changed"].(bool)
	switch {
	case !changed:
		fmt.Println(T("Nothing changed: it was already set this way."))
	case on:
		fmt.Printf(T("The change reaches the edges within a minute. A new file then arrives about every 5 minutes and is kept for %s days; stored files count as storage in your package. See them with `cdnctl logs list`.")+"\n", wafNumber(state["retention_days"]))
	default:
		fmt.Println(T("The change reaches the edges within a minute."))
	}
	return nil
}

// logsDeliveryHint says how to turn delivery on, after a status that reads off.
func logsDeliveryHint(state map[string]any) {
	if can, known := state["can_enable"].(bool); known && !can {
		fmt.Fprintln(os.Stderr, T("Delivery is off, and it cannot be turned on for this account yet."))
		return
	}
	fmt.Fprintln(os.Stderr, T("Delivery is off. Turn it on with `cdnctl logs enable`."))
}
