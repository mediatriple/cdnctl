package main

// cdnctl deploy-token — lokal AI agent'a verilecek dar kapsamlı kimlik (Faz 3).
//
// Tasarım (kb: cdnctl-init-vibe-deploy): agent'a kullanıcının tam panel yetkisi
// verilmez — emsal, WP eklentisinin purge-only anahtarları. Bu token yalnız
// /deploy-token yüzeyini açar (kaynak yükle/build + uygulamayı canlıya alma);
// endpoint() cdnctl_ önekini görünce yönlendirmeyi şeffaf yapar.

import (
	"fmt"
	"net/http"
	"os"
)

func cmdDeployToken(args parsedArgs) error {
	action := ""
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}
	if !containsString([]string{"create", "list", "revoke"}, action) {
		return errExitMessage(2, T("usage: cdnctl deploy-token create|list|revoke"))
	}
	account, err := requiredAccount(args)
	if err != nil {
		return err
	}

	switch action {
	case "create":
		payload := map[string]any{}
		if name := option(args, "name", ""); name != "" {
			payload["name"] = name
		}
		resp, err := requestJSON(http.MethodPost,
			fmt.Sprintf("accounts/%s/platform/container/deploy-tokens", account), payload)
		if err != nil {
			return err
		}
		if token, _ := resp["token"].(string); token != "" {
			fmt.Println(T("Deploy token (shown ONCE — save it now):"))
			fmt.Println("  " + token)
			fmt.Println()
			fmt.Println(T("To hand it to an agent: cdnctl configure --endpoint ") + readConfig().Endpoint + " --token " + token)
			fmt.Println(T("Scope: deploy only (source upload/build + app lifecycle)."))
			return nil
		}
		if err := printJSON(resp); err != nil {
			return err
		}
		if err := answeredRefusal(resp); err != nil {
			return err
		}
		return errExit(1) // an answer without the token is no success either
	case "list":
		return printRequest(http.MethodGet,
			fmt.Sprintf("accounts/%s/platform/container/deploy-tokens", account), nil)
	case "revoke":
		id := option(args, "id", "")
		if id == "" {
			fmt.Fprintln(os.Stderr, T("--id is required (see cdnctl deploy-token list)"))
			return errExit(2)
		}
		return printRequest(http.MethodPost,
			fmt.Sprintf("accounts/%s/platform/container/deploy-tokens/%s/revoke", account, id), map[string]any{})
	}
	return nil
}
