package main

import (
	"fmt"
	"regexp"
	"strings"
)

// An ID a command or an MCP tool is given ends up in the path of an API call.
// Some of the API's addresses that change something are plain GETs, so a value
// like "<uuid>/destroy?x=" could turn a tool that only reads into one that asks
// for the account's deletion. These checks keep an ID a plain word, never a
// piece of a URL.

// accountIDPattern is what an account's UUID may look like.
var accountIDPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_-]{0,63}$`)

// resourceIDPattern is the same for the other IDs (an app, a bucket, a key...).
// A bucket may be given by its name, which can hold dots.
var resourceIDPattern = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z_.:-]{0,127}$`)

// checkAccountID refuses (exit 2) an account that is not a UUID-like word.
func checkAccountID(value string) error {
	if accountIDPattern.MatchString(value) {
		return nil
	}
	return errExitMessage(2, fmt.Sprintf(T("%s is not an account UUID. `cdnctl accounts ls` lists your accounts. Nothing was sent."), terminalSafe(value)))
}

// checkResourceID refuses (exit 2) an ID that could not be one. name is where it
// was given: "--app", or "app" in cdnctl.yaml.
func checkResourceID(name, value string) error {
	if resourceIDPattern.MatchString(value) {
		return nil
	}
	return errExitMessage(2, fmt.Sprintf(T("%s: %s is not an ID. Nothing was sent."), name, terminalSafe(value)))
}

// idFlags are the flags whose value is an ID that ends up in a URL path.
var idFlags = []string{"access_key", "app", "binding", "bucket", "credential", "deployment", "id", "import", "job", "registry_credential", "revision"}

// checkIDFlags refuses (exit 2) an --account or ID flag whose value could not be one. An
// empty or missing value is each command's own to explain.
func checkIDFlags(command string, args parsedArgs) error {
	if account := args.Options["account"]; account != "" {
		if err := checkAccountID(account); err != nil {
			return err
		}
	}
	keys := idFlags
	if command == "container" || command == "object-storage" {
		keys = append(append([]string{}, idFlags...), "key") // elsewhere --key is a file
	}
	for _, key := range keys {
		if strings.TrimSpace(args.Options[key]) == "" {
			continue
		}
		if err := checkResourceID("--"+strings.ReplaceAll(key, "_", "-"), args.Options[key]); err != nil {
			return err
		}
	}
	return nil
}
