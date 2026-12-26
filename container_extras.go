package main

import (
	"fmt"
	"net/http"
	"strings"
)

// Container app commands that came after the first set: resource options and
// the paid upgrade here; health, unexpose, sync-from-prod, image inspect, the
// delete confirmations, usage --refresh and activity in the files next to it.
// cmdContainer and cmdContainerApps (main.go) ask containerExtra and
// containerAppsExtra first and go on with the older commands when the answer
// is "not mine".

func init() {
	addFlags("container", "format", "cpu_units", "memory_units", "storage_gb", "release_hostnames", "limit")
	addSwitches("container", "yes", "json", "confirm_shared_data_loss", "refresh", "no_scan")
}

const (
	usageResourcesOptions = "cdnctl container apps resources options --app <app_uuid> [--account <uuid>] [--json]"
	usageResourcesUpgrade = "cdnctl container apps resources upgrade --app <app_uuid> [--cpu-units N] [--memory-units N] [--storage-gb N] [--account <uuid>] [--json]"
	usageAppsHealth       = "cdnctl container apps health --app <app_uuid> [--account <uuid>] [--json]"
	usageAppsUnexpose     = "cdnctl container apps unexpose --app <app_uuid> --yes [--account <uuid>] [--json]"
	usageAppsSyncFromProd = "cdnctl container apps sync-from-prod --app <preprod_app_uuid> --yes [--account <uuid>] [--json]"
	usageAppsDelete       = "cdnctl container apps delete --app <app_uuid> --yes [--release-hostnames a.example.com,b.example.com] [--confirm-shared-data-loss] [--account <uuid>]"
	usageImageInspect     = "cdnctl container image inspect --image <image> [--tag <tag>] [--registry-credential <credential_uuid>] [--no-scan] [--account <uuid>] [--json]"
	usageActivity         = "cdnctl container activity [--limit 50] [--account <uuid>] [--format table|json]"
)

// containerExtra runs a `container <resource>` that lives in its own file.
// handled is false for a resource that belongs to cmdContainer itself.
func containerExtra(resource string, args parsedArgs) (handled bool, err error) {
	switch resource {
	case "backups":
		return true, cmdContainerBackups(args)
	case "image":
		return true, cmdContainerImage(args)
	case "git":
		return true, cmdContainerGit(args)
	case "activity":
		return true, containerActivity(args)
	case "usage":
		if args.Bools["refresh"] {
			return true, containerUsageRefresh(args)
		}
	}
	return false, nil
}

// containerAppsExtra runs an `apps` action of this file. handled is false for
// an action that belongs to cmdContainerApps itself.
func containerAppsExtra(action string, args parsedArgs) (handled bool, err error) {
	switch action {
	case "resources":
		return true, containerAppResources(args)
	case "health":
		return true, containerAppHealth(args)
	case "unexpose":
		return true, containerAppUnexpose(args)
	case "sync-from-prod":
		return true, containerAppSyncFromProd(args)
	case "delete":
		return true, containerAppDelete(args)
	}
	return false, nil
}

// containerAppBase resolves the account and --app into the app's API path.
func containerAppBase(args parsedArgs, usage ...string) (account, app, base string, err error) {
	app, err = platformNeed(args, "app", usage...)
	if err != nil {
		return "", "", "", err
	}
	account, err = resolveAccountE(args)
	if err != nil {
		return "", "", "", err
	}
	return account, app, platformContainerBase(account) + "/apps/" + app, nil
}

// containerAppResources is `container apps resources options|upgrade`.
func containerAppResources(args parsedArgs) error {
	verb := ""
	if len(args.Positionals) > 2 {
		verb = args.Positionals[2]
	}
	switch verb {
	case "options":
		return containerResourceOptions(args)
	case "upgrade":
		return containerResourceUpgrade(args)
	}
	return platformUsage(usageResourcesOptions, usageResourcesUpgrade)
}

func containerResourceOptions(args parsedArgs) error {
	_, _, base, err := containerAppBase(args, usageResourcesOptions)
	if err != nil {
		return err
	}
	resp, err := platformGet(base+"/resources/options", T("The resource options could not be read: %s"))
	if err != nil {
		return err
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	options := childMap(resp, "options")
	current, caps := childMap(options, "current"), childMap(options, "caps")
	fmt.Printf(T("Current limits: CPU %s m, memory %s MB, disk %s GB")+"\n",
		platformCell(current["cpu_millicores"]), platformCell(current["memory_mb"]), platformCell(current["storage_gb"]))
	fmt.Printf(T("Highest possible: CPU %s m, memory %s MB, disk %s GB (at most %s CPU or memory units in one purchase)")+"\n",
		platformCell(caps["cpu_millicores"]), platformCell(caps["memory_mb"]), platformCell(caps["storage_gb"]), platformCell(caps["max_units"]))
	rows := [][]string{}
	for _, item := range arrayMap(options["catalog"]) {
		rows = append(rows, []string{
			platformCell(item["code"]),
			platformCell(item["name"]),
			"+" + platformCell(item["unit_size"]) + " " + terminalSafe(strval(item["unit_label"])),
			platformCell(platformMoney(item["monthly_usd"])),
			platformCell(platformMoney(item["monthly_try"])),
		})
	}
	if len(rows) == 0 {
		fmt.Println(T("No upgrade is on sale for this app right now."))
		return nil
	}
	fmt.Println()
	fmt.Println(T("One unit adds (price per month):"))
	platformTable([]string{"CODE", "NAME", "ONE UNIT", "USD", "TRY"}, rows)
	fmt.Println()
	fmt.Println(T("To buy units: `cdnctl container apps resources upgrade --app <app_uuid> --cpu-units N --memory-units N --storage-gb N` (payment is finished in the browser)."))
	return nil
}

func containerResourceUpgrade(args parsedArgs) error {
	payload := map[string]any{}
	total := 0
	for flag, field := range map[string]string{"cpu_units": "cpu_units", "memory_units": "memory_units", "storage_gb": "storage_gb_units"} {
		units, given, err := platformCount(args, flag, 0)
		if err != nil {
			return err
		}
		if given {
			payload[field] = units
			total += units
		}
	}
	if total == 0 {
		return errExitMessage(2, T("Give at least one of --cpu-units, --memory-units, --storage-gb: how many units to add. `cdnctl container apps resources options` shows what one unit is and what it costs.")+
			"\n"+fmt.Sprintf(T("usage: %s"), usageResourcesUpgrade))
	}
	_, _, base, err := containerAppBase(args, usageResourcesUpgrade)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, base+"/resources/upgrade", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The upgrade was not prepared: %s"), reason))
	}
	link := platformAbsoluteURL(strval(resp["checkout_url"]))
	if link != "" {
		// The API answers with a path of the panel; a terminal needs the whole address.
		resp["checkout_link"] = link
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	quote, limits := childMap(resp, "quote"), childMap(resp, "new_limits")
	fmt.Println(T("Upgrade prepared. Nothing changes until it is paid."))
	for _, item := range arrayMap(quote["items"]) {
		fmt.Printf("  %s x %s\n", platformCell(item["qty"]), platformCell(item["name"]))
	}
	if try := platformMoney(quote["amount_try"]); try != "" {
		fmt.Printf(T("To pay now: %s USD (%s TRY)")+"\n", platformCell(platformMoney(quote["amount_usd"])), try)
	} else {
		fmt.Printf(T("To pay now: %s USD")+"\n", platformCell(platformMoney(quote["amount_usd"])))
	}
	if renewal := strings.TrimSpace(strval(quote["renewal_at"])); renewal != "" {
		fmt.Printf(T("That is for the %s days until the package renews on %s; from then on the units are billed with the package.")+"\n", platformCell(quote["days"]), terminalSafe(renewal))
	}
	fmt.Printf(T("Limits after payment: CPU %s m, memory %s MB, disk %s GB")+"\n",
		platformCell(limits["cpu_millicores"]), platformCell(limits["memory_mb"]), platformCell(limits["storage_gb"]))
	if link != "" {
		fmt.Printf(T("Pay in the browser to apply it: %s")+"\n", link)
	}
	return nil
}

// containerHealthProblem turns one condition of the health snapshot into a
// sentence. The codes are the API's (ContainerAppHealthService::conditions).
func containerHealthProblem(condition map[string]any) string {
	data := childMap(condition, "data")
	switch strval(condition["code"]) {
	case "addon_down":
		return fmt.Sprintf(T("The %s add-on is down (%s). The app's own failure is most likely a consequence of it."), platformCell(data["kind"]), platformCell(data["reason"]))
	case "not_running":
		switch strval(condition["severity"]) {
		case "error":
			return fmt.Sprintf(T("The app is down: no copy is ready (state: %s)."), platformCell(data["runtime_status"]))
		case "warning":
			return fmt.Sprintf(T("Only %s of %s copies are ready; the app serves with those."), platformCell(data["ready"]), platformCell(data["replicas"]))
		}
		return T("The state of the app could not be read just now, so it is not known whether it runs. Try again in a minute.")
	case "crash_loop":
		return fmt.Sprintf(T("A copy cannot start: %s."), platformCell(data["reason"]))
	case "oom_killed":
		return T("A copy was stopped because it used more memory than its limit.")
	case "high_restarts":
		return fmt.Sprintf(T("The app restarted %s times recently."), platformCell(data["restarts"]))
	case "memory_high":
		return fmt.Sprintf(T("Memory use is close to the limit: %s of %s MB."), platformCell(data["used_mb"]), platformCell(data["limit_mb"]))
	case "cpu_saturated":
		return fmt.Sprintf(T("CPU use is at the limit: %s of %s m."), platformCell(data["used_m"]), platformCell(data["limit_m"]))
	case "resources_starter":
		return T("Advice: the app runs on the smallest resources. It is fine now; a traffic peak may slow it down.")
	}
	return platformCell(condition["code"])
}

// containerAppHealth is `container apps health`: the snapshot the panel's
// Health tab shows. Exit 1 when a condition is an error.
func containerAppHealth(args parsedArgs) error {
	_, _, base, err := containerAppBase(args, usageAppsHealth)
	if err != nil {
		return err
	}
	resp, err := platformGet(base+"/health", T("The health of the app could not be read: %s"))
	if err != nil {
		return err
	}
	health := childMap(resp, "health")
	conditions := arrayMap(health["conditions"])
	errors, growable := 0, false
	for _, condition := range conditions {
		if strval(condition["severity"]) == "error" {
			errors++
		}
		if containsString([]string{"oom_killed", "memory_high", "cpu_saturated", "high_restarts", "resources_starter"}, strval(condition["code"])) {
			growable = true
		}
	}
	if platformJSON(args) {
		if err := printJSON(resp); err != nil {
			return err
		}
		if errors > 0 {
			return errExit(1)
		}
		return nil
	}

	limits, usage := childMap(health, "limits"), childMap(health, "usage")
	fmt.Printf("%-10s %s\n", T("State"), platformCell(health["runtime_status"]))
	if ready := health["ready_replicas"]; ready != nil {
		fmt.Printf("%-10s %s / %s\n", T("Copies"), platformCell(ready), platformCell(limits["replicas"]))
	}
	if usage["measured"] == true {
		fmt.Printf("%-10s %s / %s m (%s%%)\n", "CPU", platformCell(usage["cpu_millicores"]), platformCell(limits["cpu_millicores"]), platformCell(usage["cpu_percent"]))
		fmt.Printf("%-10s %s / %s MB (%s%%)\n", T("Memory"), platformCell(usage["memory_mb"]), platformCell(limits["memory_mb"]), platformCell(usage["memory_percent"]))
	} else {
		fmt.Printf("%-10s %s\n", T("Usage"), T("not measured yet"))
	}
	for _, addon := range arrayMap(health["addons"]) {
		state := T("healthy")
		if addon["healthy"] == false {
			state = T("NOT healthy")
			if reason := strings.TrimSpace(strval(addon["reason"])); reason != "" {
				state += " (" + terminalSafe(reason) + ")"
			}
		}
		fmt.Printf("%-10s %s: %s\n", T("Add-on"), platformCell(addon["kind"]), state)
	}
	fmt.Println()
	if len(conditions) == 0 {
		fmt.Println(T("Healthy: nothing needs attention."))
		return nil
	}
	for _, condition := range conditions {
		fmt.Printf("  [%s] %s\n", platformCell(condition["severity"]), containerHealthProblem(condition))
	}
	if last := childMap(health, "last_error"); len(last) > 0 {
		line := strings.TrimSpace(strval(last["reason"]))
		if code := last["exit_code"]; code != nil {
			line += " (exit " + platformNumber(code) + ")"
		}
		if logLine := strings.TrimSpace(strval(last["log_line"])); logLine != "" {
			line = strings.TrimSpace(line + ": " + logLine)
		}
		if line != "" {
			fmt.Printf("%-10s %s\n", T("Last error"), terminalSafe(line))
		}
	}
	fmt.Println()
	fmt.Println(T("Next: `cdnctl container apps logs --app <app_uuid>` shows the log, `cdnctl container apps diagnose --app <app_uuid>` the findings."))
	if growable {
		fmt.Println(T("More CPU or memory: `cdnctl container apps resources options --app <app_uuid>`."))
	}
	if errors > 0 {
		return errExitMessage(1, T("The app is not healthy."))
	}
	return nil
}

// containerAppUnexpose is `container apps unexpose`: the public subdomain the
// platform gave the app is taken away; the app itself is not touched.
func containerAppUnexpose(args parsedArgs) error {
	if _, err := platformNeed(args, "app", usageAppsUnexpose); err != nil {
		return err
	}
	if err := requireYes(args, T("remove the app's public address")); err != nil {
		return err
	}
	_, _, base, err := containerAppBase(args, usageAppsUnexpose)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodDelete, base+"/expose", nil)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The public address was not removed: %s"), reason))
	}
	removed := strings.TrimSpace(strval(resp["detached_subdomain"]))
	if removed == "" {
		return platformDone(args, resp, T("The app has no public address. Nothing was changed."))
	}
	return platformDone(args, resp, fmt.Sprintf(T("The public address %s is being removed from the app. The app keeps running, and its own domains keep working. `cdnctl container apps expose --app <app_uuid>` gives it a public address again."), terminalSafe(removed)))
}

// containerAppSyncFromProd is `container apps sync-from-prod`: a test copy is
// put back on the build production runs.
func containerAppSyncFromProd(args parsedArgs) error {
	if _, err := platformNeed(args, "app", usageAppsSyncFromProd); err != nil {
		return err
	}
	if err := requireYes(args, T("redeploy the test copy with production's build")); err != nil {
		return err
	}
	_, _, base, err := containerAppBase(args, usageAppsSyncFromProd)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, base+"/env/sync-from-prod", map[string]any{})
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The test copy was not synced: %s"), reason))
	}
	result := childMap(resp, "result")
	if result["already_in_sync"] == true {
		return platformDone(args, resp, T("The test copy already runs production's build. Nothing was changed."))
	}
	return platformDone(args, resp, fmt.Sprintf(T("The test copy is being redeployed with production's build (%s). Its data and settings are not touched. Follow it with `cdnctl container apps status --app <app_uuid>`."), platformCell(result["image"])))
}

// containerAppDelete is `container apps delete`. An app that serves hostnames,
// or that holds data another app uses, is refused by the API (409) until the
// command states what the panel's dialog states: the two flags carry that.
func containerAppDelete(args parsedArgs) error {
	if _, err := platformNeed(args, "app", usageAppsDelete); err != nil {
		return err
	}
	if err := requireYes(args, T("delete container app")); err != nil {
		return err
	}
	_, _, base, err := containerAppBase(args, usageAppsDelete)
	if err != nil {
		return err
	}
	payload := map[string]any{}
	if _, given := args.Options["release_hostnames"]; given {
		names := strings.FieldsFunc(platformFlag(args, "release_hostnames"), func(r rune) bool { return r == ',' || r == ' ' })
		if len(names) == 0 {
			return errExitMessage(2, T("--release-hostnames needs the app's hostnames, separated by commas."))
		}
		payload["release_hostnames"] = strings.Join(names, ",")
	}
	if args.Bools["confirm_shared_data_loss"] {
		payload["confirm_shared_data_loss"] = true
	}
	resp, err := requestJSON(http.MethodDelete, base, payload)
	if err != nil {
		return err
	}
	// As before, the API's answer is printed whatever it says.
	if err := printJSON(resp); err != nil {
		return err
	}
	refused, _ := apiRefused(resp)
	if !refused {
		return nil
	}
	switch strval(resp["code"]) {
	case "hostnames_attached":
		hostnames := strings.Join(platformStrings(resp["hostnames"]), ",")
		text := fmt.Sprintf(T("The app was not deleted: it serves %s, and deleting it takes those hostnames off the app. To delete it and release them, run the command again with --release-hostnames %s"), terminalSafe(hostnames), terminalSafe(hostnames))
		if orphaned := platformStrings(resp["without_rule"]); len(orphaned) > 0 {
			text += "\n" + fmt.Sprintf(T("After that these hostnames have nowhere to go until they are pointed somewhere else: %s"), terminalSafe(strings.Join(orphaned, ", ")))
		}
		return errExitMessage(1, text)
	case "shared_data_dependency":
		return errExitMessage(1, fmt.Sprintf(T("The app was not deleted: it holds the database or storage that %s uses too, and deleting it destroys that data. To delete it anyway, run the command again with --confirm-shared-data-loss"), platformCell(resp["peer"])))
	}
	return answeredRefusal(resp)
}

// cmdContainerImage is `cdnctl container image inspect`: what an image
// expects, before an app is made from it.
func cmdContainerImage(args parsedArgs) error {
	if len(args.Positionals) < 2 || args.Positionals[1] != "inspect" {
		return platformUsage(usageImageInspect)
	}
	image, err := platformNeed(args, "image", usageImageInspect)
	if err != nil {
		return err
	}
	payload := map[string]any{"image": image, "scan": !args.Bools["no_scan"]}
	if tag := platformFlag(args, "tag"); tag != "" {
		payload["tag"] = tag
	}
	if credential := platformFlag(args, "registry_credential"); credential != "" {
		payload["registry_credential_uuid"] = credential
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/image/insight", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The image could not be inspected: %s"), reason))
	}
	insight := childMap(resp, "insight")
	problem := strings.TrimSpace(strval(insight["error"]))
	if platformJSON(args) {
		if err := printJSON(resp); err != nil {
			return err
		}
		if problem != "" {
			return errExitMessage(1, fmt.Sprintf(T("The image could not be inspected: %s"), terminalSafe(problem)))
		}
		return nil
	}

	fmt.Printf("%-10s %s\n", T("Image"), platformCell(insight["image"]))
	if label := strings.TrimSpace(strval(insight["label"])); label != "" {
		fmt.Printf("%-10s %s\n", T("Known as"), terminalSafe(strings.TrimSpace(label+". "+strval(insight["summary"]))))
	}
	declares := childMap(insight, "declares")
	if ports := platformStrings(declares["ports"]); len(ports) > 0 {
		fmt.Printf("%-10s %s\n", T("Ports"), terminalSafe(strings.Join(ports, ", ")))
	}
	if volumes := platformStrings(declares["volumes"]); len(volumes) > 0 {
		fmt.Printf("%-10s %s\n", T("Volumes"), terminalSafe(strings.Join(volumes, ", ")))
	}
	if user := strings.TrimSpace(strval(declares["user"])); user != "" {
		fmt.Printf("%-10s %s\n", T("Runs as"), terminalSafe(user))
	}
	if docs := strings.TrimSpace(strval(insight["docs"])); docs != "" {
		fmt.Printf("%-10s %s\n", T("Docs"), terminalSafe(docs))
	}
	rows := [][]string{}
	for _, variable := range arrayMap(insight["variables"]) {
		secret := ""
		if variable["secret"] == true {
			secret = T("secret")
		}
		rows = append(rows, []string{platformCell(variable["name"]), platformCell(variable["level"]), secret, terminalSafe(strval(variable["description"]))})
	}
	if len(rows) > 0 {
		fmt.Println()
		fmt.Println(T("Variables the image reads (set a secret one with --secret, the others with --env):"))
		platformTable([]string{"NAME", "LEVEL", "KIND", "DESCRIPTION"}, rows)
	}
	for _, note := range platformStrings(insight["notes"]) {
		fmt.Println("- " + terminalSafe(note))
	}
	if problem != "" {
		return errExitMessage(1, fmt.Sprintf(T("The image could not be inspected: %s"), terminalSafe(problem)))
	}
	return nil
}

// containerUsageRefresh is `container usage --refresh`: a new measurement is
// taken, then the same summary is printed.
func containerUsageRefresh(args parsedArgs) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	return printRequest(http.MethodPost, platformContainerBase(account)+"/usage/refresh", map[string]any{})
}

// containerActivity is `container activity`: what happened on the account's
// apps and buckets, newest first, and who asked for it.
func containerActivity(args parsedArgs) error {
	limit, given, err := platformCount(args, "limit", 1)
	if err != nil {
		return err
	}
	if !given {
		limit = 50
	}
	if limit > 100 {
		return errExitMessage(2, T("--limit must be between 1 and 100."))
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := platformGet(fmt.Sprintf("%s/activity?limit=%d", platformContainerBase(account), limit), T("The activity could not be read: %s"))
	if err != nil {
		return err
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	items := arrayMap(resp["activity"])
	if len(items) == 0 {
		fmt.Println(T("Nothing has happened on this account's apps and buckets yet."))
		return nil
	}
	rows := [][]string{}
	for _, item := range items {
		rows = append(rows, []string{
			platformDay(item["created_at"]), platformCell(item["operation_type"]), platformCell(item["status"]),
			platformCell(childMap(item, "actor")["email"]), platformCell(item["last_error"]),
		})
	}
	platformTable([]string{"WHEN", "WHAT", "STATUS", "BY", "ERROR"}, rows)
	return nil
}
