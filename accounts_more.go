package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// The life of an account from the command line: look at one, create one on a
// paid package, rename it, pause and resume it, move it to another paid
// package, ask for its deletion and take that back. The panel's account list
// and its wizard do the same through the same routes.

func init() {
	addFlags("accounts", "account", "format", "package", "type", "domain", "origin", "name", "confirmation")
	addSwitches("accounts", "yes", "json", "lets_encrypt")
}

const (
	usageAccountsShow     = "cdnctl accounts show [<uuid>] [--account <uuid>] [--format table|json]"
	usageAccountsCreate   = "cdnctl accounts create --package <PAID_PACKAGE_ID> --type pull --domain example.com --origin origin.example.com [--lets-encrypt] [--format table|json]"
	usageAccountsCreate2  = "cdnctl accounts create --package <PAID_PACKAGE_ID> --type push|container [--name \"Shop\"] [--format table|json]"
	usageAccountsRename   = "cdnctl accounts rename [<uuid>] [--account <uuid>] [--name \"New name\"] [--domain example.com --yes] [--format table|json]"
	usageAccountsPause    = "cdnctl accounts pause [<uuid>] [--account <uuid>] --yes [--format table|json]"
	usageAccountsResume   = "cdnctl accounts resume [<uuid>] [--account <uuid>] [--format table|json]"
	usageAccountsAttach   = "cdnctl accounts attach-package [<uuid>] [--account <uuid>] --package <PAID_PACKAGE_ID> --yes [--format table|json]"
	usageAccountsDelete   = "cdnctl accounts delete --account <uuid> --confirmation <account_name> --yes [--format table|json]"
	usageAccountsUndelete = "cdnctl accounts cancel-deletion [<uuid>] [--account <uuid>] [--format table|json]"
)

// accountsExtra runs an `accounts` action of this file; handled is false for
// the ones cmdAccounts has itself (list, ls, use, current, clear).
func accountsExtra(action string, args parsedArgs) (handled bool, err error) {
	switch action {
	case "show":
		return true, accountsShow(args)
	case "create":
		return true, accountsCreate(args)
	case "rename":
		return true, accountsRename(args)
	case "pause":
		return true, accountsSetActive(args, false)
	case "resume":
		return true, accountsSetActive(args, true)
	case "attach-package":
		return true, accountsAttachPackage(args)
	case "delete":
		return true, accountsDelete(args)
	case "cancel-deletion":
		return true, accountsCancelDeletion(args)
	}
	return false, nil
}

// accountsDone and accountsFail are platformDone and platformFail for this
// family: a table (sentences) unless JSON was asked for.
func accountsDone(args parsedArgs, resp map[string]any, sentences ...string) error {
	if platformFormatJSON(args) {
		return printJSON(resp)
	}
	for _, sentence := range sentences {
		if sentence != "" {
			fmt.Println(sentence)
		}
	}
	return nil
}

func accountsFail(args parsedArgs, resp map[string]any, text string) error {
	if platformFormatJSON(args) && resp != nil {
		_ = printJSON(resp)
	}
	return errExitMessage(1, text)
}

// accountsRead fetches one account the signed-in user owns.
func accountsRead(uuid string) (resp map[string]any, account map[string]any, err error) {
	resp, err = platformGet("accounts/show/"+uuid, T("The account could not be read: %s"))
	if err != nil {
		return nil, nil, err
	}
	account = childMap(resp, "account")
	if len(account) == 0 {
		return nil, nil, errExitMessage(1, fmt.Sprintf(T("The account could not be read: %s"), T("unexpected response from the API")))
	}
	return resp, account, nil
}

// accountsName is what the customer calls the account: its domain, or the
// name it was given when it has no domain of its own (its domain field then
// holds the UUID).
func accountsName(account map[string]any) string {
	domain := strings.TrimSpace(strval(account["domain"]))
	if domain != "" && domain != strval(account["uuid"]) {
		return domain
	}
	if alias := strings.TrimSpace(strval(account["alias"])); alias != "" {
		return alias
	}
	return strval(account["uuid"])
}

func accountsActive(account map[string]any) bool {
	return platformNumber(account["status"]) == "1" || account["status"] == true
}

// accountsNamed is the account an `accounts` command names: the word after the
// action or --account. "" when it names none. The word used to be passed over
// by pause, resume, rename, attach-package and cancel-deletion, which then
// acted on the saved default account.
func accountsNamed(args parsedArgs, usage string) (string, error) {
	flag, given, err := accountFlag(args)
	if err != nil {
		return "", err
	}
	words := args.Positionals[1:]
	if len(words) == 0 {
		return flag, nil
	}
	if len(words) > 1 {
		return "", platformUsage(usage)
	}
	if err := checkAccountID(words[0]); err != nil {
		return "", err
	}
	if given && flag != words[0] {
		return "", errExitMessage(2, fmt.Sprintf(T("The command names two accounts: %s and --account %s. Give one of them. Nothing was sent."), terminalSafe(words[0]), terminalSafe(flag)))
	}
	return words[0], nil
}

// accountsTarget is accountsNamed, else the saved default account.
func accountsTarget(args parsedArgs, usage string) (string, error) {
	uuid, err := accountsNamed(args, usage)
	if err != nil || uuid != "" {
		return uuid, err
	}
	return resolveAccountE(args)
}

func accountsShow(args parsedArgs) error {
	uuid, err := accountsTarget(args, usageAccountsShow)
	if err != nil {
		return err
	}
	resp, account, err := accountsRead(uuid)
	if err != nil {
		return err
	}
	if platformFormatJSON(args) {
		return printJSON(resp)
	}
	state := T("paused")
	if accountsActive(account) {
		state = T("active")
	}
	fmt.Printf("%-10s %s\n", T("Account"), platformCell(account["uuid"]))
	fmt.Printf("%-10s %s\n", T("Name"), terminalSafe(accountsName(account)))
	fmt.Printf("%-10s %s\n", T("Type"), platformCell(account["cdn_method_type"]))
	fmt.Printf("%-10s %s\n", T("State"), state)
	packages := []string{}
	for _, item := range arrayMap(account["package"]) {
		if name := strings.TrimSpace(strval(item["package_name"])); name != "" {
			packages = append(packages, name)
		}
	}
	if len(packages) > 0 {
		fmt.Printf("%-10s %s\n", T("Package"), terminalSafe(strings.Join(packages, ", ")))
	}
	if target := strings.TrimSpace(strval(account["server_name"])); target != "" {
		fmt.Printf("%-10s %s\n", "CNAME", terminalSafe(target))
	}
	fmt.Printf("%-10s %s\n", T("Created"), platformDay(account["created_at"]))
	return nil
}

var accountsDomainPattern = regexp.MustCompile(`^([a-zA-Z0-9_-]+\.)+[a-zA-Z]{2,11}$`)

func accountsCreate(args parsedArgs) error {
	order, _, err := platformCount(args, "package", 1)
	if err != nil {
		return err
	}
	if order == 0 {
		return platformUsage(usageAccountsCreate, usageAccountsCreate2)
	}
	kind := strings.ToLower(platformFlag(args, "type"))
	payload := map[string]any{"package": order}
	switch kind {
	case "pull":
		domain := strings.TrimPrefix(strings.ToLower(platformFlag(args, "domain")), "www.")
		origin := platformFlag(args, "origin")
		if domain == "" || origin == "" {
			return platformUsage(usageAccountsCreate)
		}
		if !accountsDomainPattern.MatchString(domain) {
			return errExitMessage(2, T("--domain must be a domain name such as example.com, without https:// and without a path."))
		}
		if strings.Contains(origin, "/") {
			return errExitMessage(2, T("--origin must be the host name or IP address of your server, without https:// and without a path."))
		}
		payload["content_source"] = "pull"
		payload["domain"] = domain
		payload["origin_domain_or_ip"] = origin
		payload["automatic_lets_encrypt_for_domain"] = args.Bools["lets_encrypt"]
	case "push", "container":
		if platformFlag(args, "domain") != "" || platformFlag(args, "origin") != "" {
			return errExitMessage(2, T("--domain and --origin belong to --type pull. A push or container account gets its domains after it is created."))
		}
		payload["withoutDomain"] = 1
		payload["alias"] = platformFlag(args, "name")
		payload["content_source"] = "push"
		if kind == "container" {
			payload["content_source"] = "hosting"
			payload["platform_type"] = "managed-container"
		}
	default:
		return platformUsage(usageAccountsCreate, usageAccountsCreate2)
	}

	resp, err := requestJSON(http.MethodPost, "accounts/store", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		text := fmt.Sprintf(T("The account was not created: %s"), reason)
		switch detail := terminalText(strval(resp["detail"]), ""); {
		case detail != "":
			// message is then the general "operation failed"; detail is why.
			text += "\n" + detail
		case accountsPackageRefusal(resp):
			text += "\n" + T("The package must be paid for and not attached to an account yet: `cdnctl packages list --owned` shows those.")
		}
		return accountsFail(args, resp, text)
	}
	account := childMap(resp, "account")
	uuid := strval(account["uuid"])
	if uuid == "" {
		return accountsFail(args, resp, fmt.Sprintf(T("The account was not created: %s"), T("unexpected response from the API")))
	}

	// A container account serves nothing until its app routes are on and it is
	// active; the panel's wizard does both after its own store, and so does init.
	notes := []string{}
	if kind == "container" {
		if answer, err := requestJSON(http.MethodPost, "accounts/"+uuid+"/platform/enable-apps", map[string]any{}); err != nil {
			notes = append(notes, fmt.Sprintf(T("The account's app routes could not be turned on: %s"), err.Error()))
		} else if refused, reason := apiRefused(answer); refused {
			notes = append(notes, fmt.Sprintf(T("The account's app routes could not be turned on: %s"), reason))
		}
	}
	active := accountsActive(account)
	if !active {
		if answer, err := requestJSON(http.MethodGet, "accounts/"+uuid+"/status/true", nil); err == nil {
			if refused, reason := apiRefused(answer); refused {
				notes = append(notes, fmt.Sprintf(T("The account is created but not active yet: %s"), reason))
			} else {
				active = true
			}
		}
	}
	resp["active"] = active
	if platformFormatJSON(args) {
		if err := printJSON(resp); err != nil {
			return err
		}
	} else {
		fmt.Println(fmt.Sprintf(T("Account created: %s"), uuid))
		if kind == "pull" {
			if target := strings.TrimSpace(strval(resp["cname_target"])); target != "" {
				fmt.Println(fmt.Sprintf(T("To send the domain's traffic through the CDN, point %s to %s with a CNAME record at your DNS provider."), terminalSafe(strval(payload["domain"])), terminalSafe(target)))
			}
			if txt := strings.TrimSpace(strval(resp["txt_verification"])); txt != "" {
				fmt.Println(fmt.Sprintf(T("To prove the domain is yours, add a TXT record with this value: %s"), terminalSafe(txt)))
			}
		}
		if active {
			fmt.Println(T("The account is active."))
		}
		fmt.Println(T("`cdnctl accounts use <uuid>` makes it the default account of the commands that follow."))
	}
	if len(notes) > 0 {
		return errExitMessage(1, strings.Join(notes, "\n"))
	}
	return nil
}

// accountsPackageRefusal reports the store's answer for a package it does not
// accept: a bare status warning. Every other refusal names its own field, code
// or detail, and advice about packages would lead away from it.
func accountsPackageRefusal(resp map[string]any) bool {
	return strval(resp["status"]) == "warning" && httpStatusOf(resp) < 400 && resp["code"] == nil && resp["errors"] == nil
}

func accountsRename(args parsedArgs) error {
	_, nameGiven := args.Options["name"]
	_, domainGiven := args.Options["domain"]
	if !nameGiven && !domainGiven {
		return platformUsage(usageAccountsRename)
	}
	domain := strings.ToLower(platformFlag(args, "domain"))
	if domainGiven {
		if !regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`).MatchString(domain) {
			return errExitMessage(2, T("--domain must be a domain name such as example.com, without https:// and without a path."))
		}
		if err := requireYes(args, T("change the account's domain name")); err != nil {
			return err
		}
	}
	uuid, err := accountsTarget(args, usageAccountsRename)
	if err != nil {
		return err
	}
	_, account, err := accountsRead(uuid)
	if err != nil {
		return err
	}
	// The route replaces both fields, so the one that is not named is sent as it is.
	payload := map[string]any{"alias_name": account["alias"], "domain_name": account["domain"]}
	if nameGiven {
		payload["alias_name"] = platformFlag(args, "name")
	}
	if domainGiven {
		payload["domain_name"] = domain
	}
	resp, err := requestJSON(http.MethodPost, "accounts/edit_account/"+platformNumber(account["id"]), payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return accountsFail(args, resp, fmt.Sprintf(T("The account was not changed: %s"), reason))
	}
	return accountsDone(args, resp, T("Saved. The account's configuration is being published again; `cdnctl accounts show` shows the account."))
}

// accountsSetActive is pause and resume: GET accounts/{uuid}/status/false|true.
func accountsSetActive(args parsedArgs, active bool) error {
	usage := usageAccountsResume
	if !active {
		usage = usageAccountsPause
		if err := requireYes(args, T("pause the account: its domains stop being served through the CDN")); err != nil {
			return err
		}
	}
	uuid, err := accountsTarget(args, usage)
	if err != nil {
		return err
	}
	word := "false"
	if active {
		word = "true"
	}
	resp, err := requestJSON(http.MethodGet, "accounts/"+uuid+"/status/"+word, nil)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		if active {
			return accountsFail(args, resp, fmt.Sprintf(T("The account was not resumed: %s"), reason))
		}
		return accountsFail(args, resp, fmt.Sprintf(T("The account was not paused: %s"), reason))
	}
	switch {
	case !active:
		return accountsDone(args, resp, T("The account is paused: its configuration is removed from the CDN and its domains are no longer served through it. `cdnctl accounts resume` turns it on again."))
	case resp["already_active"] == true:
		return accountsDone(args, resp, T("The account is already active. Nothing was changed."))
	}
	return accountsDone(args, resp, T("The account is active again. Its configuration is being published to the CDN, which takes a few minutes."))
}

func accountsAttachPackage(args parsedArgs) error {
	order, given, err := platformCount(args, "package", 1)
	if err != nil {
		return err
	}
	if !given {
		return platformUsage(usageAccountsAttach)
	}
	if err := requireYes(args, T("move the account to this package")); err != nil {
		return err
	}
	uuid, err := accountsTarget(args, usageAccountsAttach)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, "accounts/account_package_change", map[string]any{"account_uuid": uuid, "package": order})
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return accountsFail(args, resp, fmt.Sprintf(T("The package was not attached: %s"), reason)+"\n"+
			T("The package must be paid for and not attached to an account yet: `cdnctl packages list --owned` shows those."))
	}
	return accountsDone(args, resp, fmt.Sprintf(T("The account now runs on package %d. Its limits are the new package's, and its configuration is being published again."), order))
}

func accountsDelete(args parsedArgs) error {
	// A deletion never falls back to the saved default account.
	uuid, err := accountsNamed(args, usageAccountsDelete)
	if err != nil {
		return err
	}
	if uuid == "" {
		return errExitMessage(2, T("Name the account to delete with --account <uuid>. The saved default account is never used for a deletion.")+"\n"+fmt.Sprintf(T("usage: %s"), usageAccountsDelete))
	}
	typed := platformFlag(args, "confirmation")
	if typed == "" {
		return errExitMessage(2, T("Deleting an account removes its configuration, apps, files and settings after the waiting period. To confirm, add --confirmation <account_name>: the Name line of `cdnctl accounts show`. Nothing was sent."))
	}
	if err := requireYes(args, T("ask for the deletion of the account")); err != nil {
		return err
	}
	_, account, err := accountsRead(uuid)
	if err != nil {
		return err
	}
	if typed != accountsName(account) {
		return errExitMessage(2, fmt.Sprintf(T("--confirmation %s does not match the account's name. Type it exactly as the Name line of `cdnctl accounts show` prints it. Nothing was deleted."), terminalSafe(typed)))
	}
	resp, err := requestJSON(http.MethodGet, "accounts/"+uuid+"/destroy", nil)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return accountsFail(args, resp, fmt.Sprintf(T("The deletion was not requested: %s"), reason))
	}
	when := platformCell(childMap(resp, "pending_deletion")["scheduled_for"])
	return accountsDone(args, resp,
		fmt.Sprintf(T("The deletion of %s is requested. The account and everything on it will be deleted on %s."), terminalSafe(accountsName(account)), when),
		T("Until then `cdnctl accounts cancel-deletion` takes the request back."))
}

func accountsCancelDeletion(args parsedArgs) error {
	uuid, err := accountsTarget(args, usageAccountsUndelete)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodGet, "accounts/"+uuid+"/cancel_deletion", nil)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return accountsFail(args, resp, fmt.Sprintf(T("The deletion request was not cancelled: %s"), reason))
	}
	return accountsDone(args, resp, T("The deletion request is cancelled. The account stays as it is."))
}
