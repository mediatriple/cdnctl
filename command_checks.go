package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Checks and endings every command shares, whichever file it lives in and
// whether a person typed it or a tool of `cdnctl mcp` built it:
//
//	an account or another ID is a plain word, never a piece of a URL
//	--dry-run is refused where a command would ignore it and do the real thing
//	a failed command answers JSON when JSON was asked for
//	a missing or mistyped subcommand is named, with the help that lists it

// accountIDPattern is what an account's UUID may look like. An ID goes into
// the path of the API call, and a few of the API's addresses that change
// something are plain GETs: "<uuid>/destroy?x=" would turn a read into one of
// them.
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
	if account := strings.TrimSpace(args.Options["account"]); account != "" {
		if err := checkAccountID(account); err != nil {
			return err
		}
	}
	keys := idFlags
	if command == "container" || command == "object-storage" {
		keys = append(append([]string{}, idFlags...), "key") // elsewhere --key is a file
	}
	for _, key := range keys {
		value := strings.TrimSpace(args.Options[key])
		if value == "" {
			continue
		}
		if err := checkResourceID("--"+strings.ReplaceAll(key, "_", "-"), value); err != nil {
			return err
		}
	}
	return nil
}

// dryRunCommands lists, for the commands that know --dry-run at all, the
// subcommands that act on it. The flag table is one per top-level command, so
// `cdn domains rm ... --dry-run` would pass it, and delete the domain.
var dryRunCommands = map[string][]string{
	"cdn": {"source set", "domains route"},
	"dns": {"records add", "records update", "records rm", "records apply"},
	"waf": {"exempt", "exclusions add"},
}

// refuseDryRun is exit 2 for --dry-run on a subcommand that has no dry run.
func refuseDryRun(command string, args parsedArgs) error {
	able, listed := dryRunCommands[command]
	if _, given := args.Options["dry_run"]; !listed || !given {
		return nil
	}
	words := strings.Join(args.Positionals, " ")
	for _, sub := range able {
		if words == sub || strings.HasPrefix(words, sub+" ") {
			return nil
		}
	}
	known := helpWords(append([]string{command}, args.Positionals...))
	return errExitMessage(2, fmt.Sprintf(T("cdnctl %s has no --dry-run. Nothing was sent."), strings.Join(known, " ")))
}

// jsonAnswered is set by every function that prints a JSON answer on stdout.
var jsonAnswered bool

// jsonAsked reports whether the command line names JSON as its output.
func jsonAsked(args parsedArgs) bool {
	return args.Bools["json"] || strings.EqualFold(option(args, "format", ""), "json")
}

// bothJSONForms makes --json and --format json one flag: a command reads the
// one it always read, whichever was typed.
func bothJSONForms(args parsedArgs) {
	if strings.EqualFold(option(args, "format", ""), "json") {
		args.Bools["json"] = true
		return
	}
	if _, given := args.Options["format"]; args.Bools["json"] && !given {
		args.Options["format"] = "json"
		delete(args.Options, "json") // waf exempt and exclusions refuse a word they do not know
	}
}

// jsonFlags are the names JSON output goes by. A command that has one of them
// takes the other too; jsonAlways are the commands that print the API's JSON
// anyway, where both change nothing.
var (
	jsonFlags  = []string{"json", "format"}
	jsonAlways = []string{"accounts", "acme-token", "cp", "deploy-token", "files", "purge", "push", "status", "whoami"}
)

// jsonRows reports a command whose JSON is one object per row, not an answer:
// a refusal must not be mixed into it.
func jsonRows(command string, args parsedArgs) bool {
	words := command + " " + strings.Join(args.Positionals, " ")
	return strings.HasPrefix(words, "logs grep") || strings.HasPrefix(words, "waf logs export")
}

// runChecked runs a command after the checks of this file. When it fails with
// exit 1 and JSON was asked for but none was printed, the API's answer (or the
// reason, when there is no answer) is printed as JSON: a program that reads
// stdout always finds an object there.
func runChecked(command string, args parsedArgs, handler func(parsedArgs) error) error {
	if err := checkIDFlags(command, args); err != nil {
		return err
	}
	if err := refuseDryRun(command, args); err != nil {
		return err
	}
	jsonAnswered = false
	err := handler(args)
	if err == nil || jsonAnswered || !jsonAsked(args) || jsonRows(command, args) {
		return err
	}
	exit, ok := isExitError(err)
	if !ok {
		exit = exitError{code: 1, message: err.Error()}
	}
	if exit.code != 1 {
		return err
	}
	answer := exit.answer
	if answer == nil {
		answer = map[string]any{"status": false, "message": exit.message}
	}
	_ = printJSON(answer)
	return err
}

// commandUsage is the exit (2) of a command line that stops before a
// subcommand or names one that does not exist.
func commandUsage(command string, args parsedArgs) error {
	words := append([]string{command}, args.Positionals...)
	known := helpWords(words)
	see := strings.TrimSpace("cdnctl help " + strings.Join(known, " "))
	if len(known) == len(words) {
		return errExitMessage(2, fmt.Sprintf(T("cdnctl %s needs a subcommand. See: %s"), strings.Join(known, " "), see))
	}
	return errExitMessage(2, fmt.Sprintf(T("Unknown command: cdnctl %s. See: %s"), terminalSafe(strings.Join(words[:len(known)+1], " ")), see))
}
