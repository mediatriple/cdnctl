package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Connection keys of an account: what an integration outside the panel (the
// WordPress plugin) signs in with, instead of a password. The key itself is
// shown once, by create, as text; no list and no JSON answer carries it.

func init() {
	registerCommand("site-token", cmdSiteToken)
	addFlags("site-token", "account", "format", "name", "domain", "id")
	addSwitches("site-token", "yes", "json")
}

const (
	usageSiteTokenList   = "cdnctl site-token list [--account <uuid>] [--format table|json]"
	usageSiteTokenCreate = "cdnctl site-token create [--account <uuid>] [--name \"Blog\"] [--domain blog.example.com]"
	usageSiteTokenRevoke = "cdnctl site-token revoke --id <token_id> --yes [--account <uuid>] [--format table|json]"
)

func cmdSiteToken(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	switch action {
	case "list", "create", "revoke":
	default:
		return platformUsage(usageSiteTokenList, usageSiteTokenCreate, usageSiteTokenRevoke)
	}
	if err := needSession(); err != nil {
		return err
	}
	id := 0
	if action == "revoke" {
		var given bool
		var err error
		if id, given, err = platformCount(args, "id", 1); err != nil {
			return err
		} else if !given {
			return platformUsage(usageSiteTokenRevoke)
		}
		if err := requireYes(args, T("revoke the connection key: whatever uses it stops working")); err != nil {
			return err
		}
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	base := "accounts/" + account + "/site_tokens"

	switch action {
	case "list":
		resp, err := platformGet(base, T("The connection keys could not be read: %s"))
		if err != nil {
			return err
		}
		if platformFormatJSON(args) {
			return printJSON(resp)
		}
		tokens := arrayMap(resp["tokens"])
		if len(tokens) == 0 {
			fmt.Println(T("No connection key on this account. `cdnctl site-token create` makes one."))
			return nil
		}
		rows := [][]string{}
		for _, token := range tokens {
			rows = append(rows, []string{
				platformNumber(token["id"]), platformCell(token["name"]), platformCell(token["domain"]),
				platformCell(token["prefix"]), platformDay(token["last_used_at"]), platformDay(token["created_at"]),
			})
		}
		platformTable([]string{"ID", "NAME", "DOMAIN", "STARTS WITH", "LAST USED", "CREATED"}, rows)
		return nil

	case "create":
		payload := map[string]any{}
		if name := platformFlag(args, "name"); name != "" {
			payload["name"] = name
		}
		if domain := platformFlag(args, "domain"); domain != "" {
			payload["domain"] = domain
		}
		resp, err := requestJSON(http.MethodPost, base, payload)
		if err != nil {
			return err
		}
		if refused, reason := apiRefused(resp); refused {
			return errExitMessage(1, fmt.Sprintf(T("The connection key was not created: %s"), reason))
		}
		token := strings.TrimSpace(strval(resp["token"]))
		if token == "" {
			return errExitMessage(1, fmt.Sprintf(T("The connection key was not created: %s"), T("unexpected response from the API")))
		}
		// As deploy-token create: the key is text on stdout, once, and never JSON.
		fmt.Println(T("Connection key (shown ONCE — save it now):"))
		fmt.Println("  " + token)
		fmt.Println()
		fmt.Println(fmt.Sprintf(T("Key %s is active. Paste it into the plugin's settings; `cdnctl site-token revoke --id <token_id> --yes` ends it."), platformNumber(childMap(resp, "item")["id"])))
		if args.Bools["json"] || strings.EqualFold(option(args, "format", ""), "json") {
			fmt.Fprintln(os.Stderr, T("The key is printed as text only: JSON output never carries it."))
		}
		return nil
	}

	resp, err := requestJSON(http.MethodPost, fmt.Sprintf("%s/%d/revoke", base, id), map[string]any{})
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		text := fmt.Sprintf(T("The connection key was not revoked: %s"), reason)
		// The route answers "Account not found" for a key that is not there too.
		if httpStatusOf(resp) == http.StatusNotFound || strings.EqualFold(strval(resp["message"]), "Account not found") {
			text = fmt.Sprintf(T("No active connection key %d on this account. `cdnctl site-token list` shows the keys."), id)
		}
		return accountsFail(args, resp, text)
	}
	return accountsDone(args, resp, fmt.Sprintf(T("Connection key %d is revoked. Whatever used it can no longer connect."), id))
}
