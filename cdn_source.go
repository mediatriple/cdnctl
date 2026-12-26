package main

// cdnctl cdn source / transfer / images / mobile-redirect: account-wide
// delivery settings.
//
//	source show          GET  /api/accounts/pull-cdn/{uuid}/show            (cdn_method_type)
//	source set           GET  /api/accounts/content_source_preview/{uuid}?to=
//	                     POST /api/accounts/selected_cdn_method_type/{uuid} {cdn_method_type, confirm_token, app_uuid}
//	transfer set         POST /api/accounts/selected_distribution_transfer/{uuid} {transfer_type}
//	images status        GET  /api/accounts/pull-cdn/{uuid}/show            (image_optimization, image_avif)
//	images on|off        POST /api/accounts/{uuid}/image_optimization       {type}
//	images format        POST /api/accounts/{uuid}/image_avif               {enabled}
//	images check         GET  /api/accounts/{uuid}/image_check?host=
//	mobile-redirect      POST /api/accounts/{uuid}/set_mobile_redirect      {address | false}
//
// Changing the content source changes what answers for every domain of the
// account, so it always shows the API's preview first and sends the token of
// that preview with the change.

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

func init() {
	registerCdnSubcommand("source", cmdCdnSource)
	registerCdnSubcommand("transfer", cmdCdnTransfer)
	registerCdnSubcommand("images", cmdCdnImages)
	registerCdnSubcommand("mobile-redirect", cmdCdnMobileRedirect)
	addFlags("cdn", "app", "host")
}

// cdnSourceNames maps the words of the command line to the API's values.
var cdnSourceNames = map[string]string{"pull": "pull-cdn", "push": "push-cdn", "hosting": "hosting"}

// cdnAccountRow reads the account row the settings of this file live on.
func cdnAccountRow(account, what string) (map[string]any, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/pull-cdn/"+account+"/show", nil, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return nil, err
	}
	row := childMap(resp, "account")
	if refused, _ := apiRefused(resp); refused || row == nil {
		return nil, cdnRefusal(what, resp)
	}
	return row, nil
}

func cdnSourceSentence(value string) string {
	switch value {
	case "pull-cdn":
		return T("pull: the CDN fetches the content from your origin server")
	case "push-cdn":
		return T("push: the content is the files you upload to the CDN")
	case "hosting":
		return T("hosting: the content comes from an app that runs on the platform")
	case "":
		return T("not chosen yet")
	}
	return terminalSafe(value)
}

func cmdCdnSource(args parsedArgs) error {
	const usage = "cdnctl cdn source show | cdnctl cdn source set <pull|push|hosting> [--app <uuid>] [--dry-run] --yes (see cdnctl help cdn source)"
	if len(args.Positionals) == 1 && args.Positionals[0] == "show" {
		jsonOut, err := cdnJSONOut(args)
		if err != nil {
			return err
		}
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		row, err := cdnAccountRow(account, T("The content source could not be read"))
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(map[string]any{"status": "success", "cdn_method_type": row["cdn_method_type"], "distribution_transfer_type": row["distribution_transfer_type"]})
		}
		fmt.Printf(T("Content source: %s")+"\n", cdnSourceSentence(strval(row["cdn_method_type"])))
		return nil
	}
	if len(args.Positionals) != 2 || args.Positionals[0] != "set" || cdnSourceNames[args.Positionals[1]] == "" {
		return cdnUsage(usage)
	}
	to := cdnSourceNames[args.Positionals[1]]
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	dryRun := args.Bools["dry_run"]
	if !dryRun {
		if err := requireYes(args, T("change the content source of the account")); err != nil {
			return err
		}
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	previewed, err := cdnCall(http.MethodGet, "accounts/content_source_preview/"+account+"?to="+url.QueryEscape(to), nil, T("The change could not be previewed"))
	if err != nil {
		return err
	}
	preview := childMap(previewed, "preview")
	if !jsonOut {
		cdnSourcePrintPreview(preview)
	}
	if dryRun {
		if jsonOut {
			return printJSON(previewed)
		}
		fmt.Println(T("Dry run: nothing was changed."))
		return nil
	}

	body := map[string]any{"cdn_method_type": to}
	if token := strval(preview["token"]); token != "" {
		body["confirm_token"] = token
	}
	if app := option(args, "app", ""); app != "" && app != "true" {
		body["app_uuid"] = app
	}
	mark, err := cdnMarkBeforeSave(args, account)
	if err != nil {
		return err
	}
	what := T("The content source was not changed")
	save := func() (map[string]any, error) {
		return requestJSONWithHeaders(http.MethodPost, "accounts/selected_cdn_method_type/"+account, body, map[string]string{"Accept-Language": resolveLang()})
	}
	resp, err := save()
	if err != nil {
		return err
	}
	if again := childMap(resp, "preview"); strval(resp["status"]) == "confirm" && body["app_uuid"] != nil && cdnSourceSameButApp(preview, again) {
		// The preview route takes no app, so its token is that of a change
		// without one. The save answers the preview with the named app and its
		// token; it is shown, and the change is sent once more with it.
		preview = again
		if !jsonOut {
			fmt.Println(T("With the app you named:"))
			cdnSourcePrintPreview(preview)
		}
		body["confirm_token"] = strval(again["token"])
		if resp, err = save(); err != nil {
			return err
		}
	}
	switch {
	case strval(resp["status"]) == "confirm":
		// The account changed between the preview and the save.
		return errExitMessage(1, what+": "+T("something changed on the account since the preview. Run the command again and check the new preview."))
	case len(arrayMap(resp["apps"])) > 0:
		// Several apps could take the domains: the owner names one.
		lines := []string{what + ": " + terminalSafe(firstString(resp, "message", "-"))}
		for _, app := range arrayMap(resp["apps"]) {
			lines = append(lines, "  "+terminalSafe(strval(app["uuid"]))+"  "+terminalSafe(strval(app["name"]))+"  "+terminalSafe(strval(app["status"])))
		}
		lines = append(lines, T("Name the app that takes the domains with --app <uuid>."))
		return errExitMessage(1, strings.Join(lines, "\n"))
	}
	if refused, _ := apiRefused(resp); refused {
		return cdnRefusal(what, resp)
	}
	// The answer carries the whole account row; the change is what matters.
	out := map[string]any{"status": "success", "cdn_method_type": to, "preview": preview}
	return cdnFinishWrite(args, account, out, mark, fmt.Sprintf(T("Content source is now %s"), cdnSourceSentence(to))+".")
}

// cdnSourceSameButApp reports whether two previews start from the same state:
// the same domains, each served from the same place now. Only where they go may
// then differ. Anything else means the account changed in between, and the
// person has to look again.
func cdnSourceSameButApp(first, second map[string]any) bool {
	if strval(second["token"]) == "" {
		return false
	}
	now := func(preview map[string]any) string {
		var lines []string
		for _, host := range arrayMap(preview["hostnames"]) {
			lines = append(lines, strval(host["host"])+" "+cdnDestinationSide(host["now"]))
		}
		sort.Strings(lines)
		return strings.Join(lines, "\n") + "\n" + strval(preview["host_header_reset"])
	}
	return now(first) == now(second)
}

// cdnSourcePrintPreview prints what a change of source does to each domain.
func cdnSourcePrintPreview(preview map[string]any) {
	side := cdnDestinationSide
	changed := 0
	table := [][]string{{T("DOMAIN"), T("NOW"), T("AFTER")}}
	for _, host := range arrayMap(preview["hostnames"]) {
		if host["changes"] != true {
			continue
		}
		changed++
		table = append(table, []string{cdnDash(strval(host["host"])), side(host["now"]), side(host["after"])})
	}
	if changed == 0 {
		fmt.Println(T("No domain changes where it is served from."))
	} else {
		fmt.Println(T("These domains change where they are served from:"))
		cdnTable(table)
	}
	if reset := strval(preview["host_header_reset"]); reset != "" {
		fmt.Printf(T("The Host header set for the origin (%s) is not carried over.")+"\n", terminalSafe(reset))
	}
}

func cmdCdnTransfer(args parsedArgs) error {
	const usage = "cdnctl cdn transfer set <basic|cname> --yes [--wait] [--account <uuid>]"
	if len(args.Positionals) != 2 || args.Positionals[0] != "set" || (args.Positionals[1] != "basic" && args.Positionals[1] != "cname") {
		return cdnUsage(usage)
	}
	if err := requireYes(args, T("change the transfer type of the account")); err != nil {
		return err
	}
	account, err := cdnAccount(args)
	if err != nil {
		return err
	}
	mark, err := cdnMarkBeforeSave(args, account)
	if err != nil {
		return err
	}
	kind := args.Positionals[1]
	resp, err := cdnCall(http.MethodPost, "accounts/selected_distribution_transfer/"+account, map[string]any{"transfer_type": kind + "-transfer"}, T("The transfer type was not changed"))
	if err != nil {
		return err
	}
	out := map[string]any{"status": "success", "transfer_type": kind + "-transfer", "message": resp["message"]}
	return cdnFinishWrite(args, account, out, mark, fmt.Sprintf(T("Transfer type is now %s."), kind))
}

// ---- images ----

func cmdCdnImages(args parsedArgs) error {
	const usage = "cdnctl cdn images status | on | off | format <webp|webp-avif> | check --host <domain> (see cdnctl help cdn images)"
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	want := 1
	if action == "format" {
		want = 2
	}
	if len(args.Positionals) != want {
		return cdnUsage(usage)
	}
	jsonOut, err := cdnJSONOut(args)
	if err != nil {
		return err
	}
	switch action {
	case "status":
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		row, err := cdnAccountRow(account, T("The image settings could not be read"))
		if err != nil {
			return err
		}
		on, avif := cdnTruthy(row["image_optimization"]), cdnTruthy(row["image_avif"])
		if jsonOut {
			return printJSON(map[string]any{"status": "success", "image_optimization": on, "image_avif": avif})
		}
		format := "WebP"
		if avif {
			format = T("WebP and AVIF")
		}
		if !on {
			fmt.Println(T("Image optimization is off. Turn it on with `cdnctl cdn images on`."))
			return nil
		}
		fmt.Printf(T("Image optimization is on. Images are delivered as %s to browsers that accept it.")+"\n", format)
		return nil
	case "on", "off":
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		resp, err := cdnCall(http.MethodPost, "accounts/"+account+"/image_optimization", map[string]any{"type": action == "on"}, T("Image optimization was not changed"))
		if err != nil {
			return err
		}
		return cdnFinishWrite(args, account, resp, "", fmt.Sprintf(T("Image optimization is %s."), cdnOnOff(action == "on")))
	case "format":
		format := args.Positionals[1]
		if format != "webp" && format != "webp-avif" {
			return cdnUsage(usage)
		}
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		what := T("The image format was not changed")
		resp, err := requestJSONWithHeaders(http.MethodPost, "accounts/"+account+"/image_avif", map[string]any{"enabled": format == "webp-avif"}, map[string]string{"Accept-Language": resolveLang()})
		if err != nil {
			return err
		}
		if httpStatusOf(resp) == http.StatusNotFound {
			return errFeatureOff() // AVIF is behind a switch of the installation
		}
		if refused, _ := apiRefused(resp); refused {
			return cdnRefusal(what, resp)
		}
		delete(resp, "_http_status")
		done := T("Images are delivered as WebP.")
		if format == "webp-avif" {
			done = T("Images are delivered as AVIF where the browser accepts it, else as WebP.")
		}
		return cdnFinishWrite(args, account, resp, "", done)
	case "check":
		host := cdnHostArg(option(args, "host", ""))
		if !hostnamePattern.MatchString(host) {
			return cdnUsage("cdnctl cdn images check --host <domain> [--account <uuid>] [--format table|json]")
		}
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		return cdnImagesCheck(account, host, jsonOut)
	}
	return cdnUsage(usage)
}

// cdnImagesCheck asks the API to fetch the home page of a domain and say in
// which format its images arrive. Its refusals are codes, not sentences.
func cdnImagesCheck(account, host string, jsonOut bool) error {
	resp, err := requestJSONWithHeaders(http.MethodGet, "accounts/"+account+"/image_check?host="+url.QueryEscape(host), nil, map[string]string{"Accept-Language": resolveLang()})
	if err != nil {
		return err
	}
	code := httpStatusOf(resp)
	if code == http.StatusUnauthorized || code == http.StatusForbidden || code == 0 {
		return cdnRefusal(T("The images could not be checked"), resp)
	}
	delete(resp, "_http_status")
	if strval(resp["status"]) != "ok" {
		if jsonOut {
			_ = printJSON(resp)
			return errExit(1)
		}
		reason := terminalSafe(firstString(resp, "error_code", "message", fmt.Sprintf("HTTP %d", code)))
		switch reason {
		case "unknown_host":
			reason = fmt.Sprintf(T("%s is not a domain of this account"), host)
		case "busy", "host_busy":
			reason = fmt.Sprintf(T("too many checks right now; try again in %d seconds"), intOf(resp["retry_after"]))
		}
		return errExitMessage(1, T("The images could not be checked")+": "+reason)
	}
	if jsonOut {
		return printJSON(resp)
	}
	summary := childMap(resp, "summary")
	fmt.Printf(T("%s: %d images checked. AVIF: %d, WebP: %d, original format only: %d.")+"\n",
		terminalSafe(firstString(resp, "url", host)), intOf(summary["checked"]), intOf(summary["avif"]), intOf(summary["webp"]), intOf(summary["original_only"]))
	return nil
}

// ---- mobile redirect ----

func cmdCdnMobileRedirect(args parsedArgs) error {
	const usage = "cdnctl cdn mobile-redirect show | set <domain> | off (see cdnctl help cdn mobile-redirect)"
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	switch {
	case action == "show" && len(args.Positionals) == 1:
		jsonOut, err := cdnJSONOut(args)
		if err != nil {
			return err
		}
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		row, err := cdnAccountRow(account, T("The mobile redirect could not be read"))
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(map[string]any{"status": "success", "mobile_redirect": row["mobile_redirect"]})
		}
		if target := strval(row["mobile_redirect"]); target != "" {
			fmt.Printf(T("Visitors on mobile browsers are sent to %s.")+"\n", terminalSafe(target))
		} else {
			fmt.Println(T("No mobile redirect is set."))
		}
		return nil
	case action == "set" && len(args.Positionals) == 2, action == "off" && len(args.Positionals) == 1:
		var address any = false
		done := T("The mobile redirect is off.")
		if action == "set" {
			host := cdnHostArg(args.Positionals[1])
			if !hostnamePattern.MatchString(host) {
				return errExitMessage(2, fmt.Sprintf(T("%s is not a valid domain name."), terminalSafe(host)))
			}
			address = host
			done = fmt.Sprintf(T("Visitors on mobile browsers are sent to %s."), host)
		}
		account, err := cdnAccount(args)
		if err != nil {
			return err
		}
		resp, err := cdnCall(http.MethodPost, "accounts/"+account+"/set_mobile_redirect", map[string]any{"address": address}, T("The mobile redirect was not changed"))
		if err != nil {
			return err
		}
		return cdnFinishWrite(args, account, resp, "", done)
	}
	return cdnUsage(usage)
}
