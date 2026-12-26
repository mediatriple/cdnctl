package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// Deploy from a git repository: the repository's compose file is read, every
// service with a build is built on the platform and the stack is deployed
// wired together. The same work the panel's "Deploy from Git" card does.
//
// The access token of a private repository comes from the environment
// (CDNCTL_GIT_TOKEN) or from stdin (--token-stdin). It is never a flag, so it
// is in no shell history and no process list, and it is never printed.

func init() {
	addFlags("container", "repo", "ref", "compose_path", "github_installation", "deployment", "timeout_minutes", "git_token")
	addSwitches("container", "keep_connected", "token_stdin")
}

const (
	usageGitAnalyze      = "cdnctl container git analyze --repo <https_url> [--ref main] [--compose-path docker-compose.yml] [--env KEY=VALUE]... [--github-installation <id>] [--token-stdin] [--account <uuid>] [--json]"
	usageGitDeploy       = "cdnctl container git deploy --repo <https_url> --yes [--ref main] [--compose-path docker-compose.yml] [--env KEY=VALUE]... [--keep-connected] [--github-installation <id>] [--token-stdin] [--no-wait] [--timeout 1800] [--account <uuid>] [--json]"
	usageGitStatus       = "cdnctl container git status [--wait] [--timeout 1800] [--account <uuid>] [--json]"
	usageGitConnections  = "cdnctl container git connections [--account <uuid>] [--format table|json]"
	usageGitRepositories = "cdnctl container git repositories [--account <uuid>] [--format table|json]"
	usageGitRebuild      = "cdnctl container git rebuild --deployment <deployment_uuid> [--no-wait] [--timeout 1800] [--account <uuid>] [--json]"
	usageGitStaging      = "cdnctl container git staging (on|off) --deployment <deployment_uuid> [--state shared|isolated|clone] [--yes] [--account <uuid>] [--json]"
	usageGitChecks       = "cdnctl container git checks (on|off) --deployment <deployment_uuid> [--timeout-minutes 30] [--account <uuid>] [--json]"
)

// gitSleep waits between two looks at a running deploy; a test replaces it.
var gitSleep = time.Sleep

// gitStdin is where --token-stdin reads the token; a test replaces it.
var gitStdin io.Reader = os.Stdin

// cmdContainerGit is `cdnctl container git <verb>`.
func cmdContainerGit(args parsedArgs) error {
	verb := ""
	if len(args.Positionals) > 1 {
		verb = args.Positionals[1]
	}
	if _, given := args.Options["git_token"]; given {
		return errExitMessage(2, T("The repository's access token is never a flag: a flag stays in the shell history. Put it in the environment as CDNCTL_GIT_TOKEN, or pipe it in and add --token-stdin."))
	}
	switch verb {
	case "analyze":
		return containerGitAnalyze(args)
	case "deploy":
		return containerGitDeploy(args)
	case "status":
		return containerGitStatus(args)
	case "connections":
		return containerGitConnections(args)
	case "repositories":
		return containerGitRepositories(args)
	case "rebuild":
		return containerGitRebuild(args)
	case "staging":
		return containerGitStaging(args)
	case "checks":
		return containerGitChecks(args)
	}
	return platformUsage(usageGitAnalyze, usageGitDeploy, usageGitStatus, usageGitConnections, usageGitRepositories, usageGitRebuild, usageGitStaging, usageGitChecks)
}

// containerGitToken is the repository's access token: stdin with
// --token-stdin, else CDNCTL_GIT_TOKEN, else none (a public repository, or a
// GitHub connection).
func containerGitToken(args parsedArgs) (string, error) {
	if args.Bools["token_stdin"] {
		line, err := bufio.NewReader(gitStdin).ReadString('\n')
		token := strings.TrimSpace(line)
		if token == "" {
			if err != nil && err != io.EOF {
				return "", errExitMessage(2, T("--token-stdin: the token could not be read from stdin."))
			}
			return "", errExitMessage(2, T("--token-stdin: stdin was empty. Pipe the repository's access token in, one line."))
		}
		return token, nil
	}
	return strings.TrimSpace(os.Getenv("CDNCTL_GIT_TOKEN")), nil
}

// containerGitSource reads the flags analyze and deploy share into the body
// both routes take. Everything is checked before the account is resolved, so
// a mistake costs no request.
func containerGitSource(args parsedArgs, usage string) (map[string]any, error) {
	repo, err := platformNeed(args, "repo", usage)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(repo), "https://") && !strings.HasPrefix(strings.ToLower(repo), "http://") {
		return nil, errExitMessage(2, T("--repo must be the repository's https:// address, for example https://github.com/acme/shop.git"))
	}
	payload := map[string]any{"repo_url": repo}
	if ref := platformFlag(args, "ref"); ref != "" {
		payload["git_ref"] = ref
	}
	if path := platformFlag(args, "compose_path"); path != "" {
		payload["compose_path"] = path
	}
	if _, given := args.Options["github_installation"]; given {
		installation, _, err := platformCount(args, "github_installation", 1)
		if err != nil {
			return nil, err
		}
		payload["github_installation_id"] = installation
	}
	env := map[string]any{}
	for _, pair := range args.Multi["env"] {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, errExitMessage(2, fmt.Sprintf(T("--env expects NAME=value, got %s"), terminalSafe(pair)))
		}
		env[strings.TrimSpace(name)] = value
	}
	if len(env) > 0 {
		payload["provided_env"] = env
	}
	token, err := containerGitToken(args)
	if err != nil {
		return nil, err
	}
	if token != "" {
		payload["git_token"] = token
	}
	return payload, nil
}

// containerGitReason is why the API refused, with the field errors of a
// compose that could not be read.
func containerGitReason(resp map[string]any, reason string) string {
	if errors, ok := resp["errors"].(map[string]any); ok && strval(resp["message"]) == "" {
		parts := []string{}
		for _, list := range errors {
			parts = append(parts, platformStrings(list)...)
		}
		sort.Strings(parts)
		if len(parts) > 0 {
			return terminalSafe(strings.Join(parts, " "))
		}
	}
	return reason
}

func containerGitAnalyze(args parsedArgs) error {
	payload, err := containerGitSource(args, usageGitAnalyze)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/git/analyze", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The repository could not be read: %s"), containerGitReason(resp, reason)))
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	fmt.Printf("%-10s %s\n", T("Source"), platformCell(resp["source"]))
	fmt.Printf("%-10s %s\n", T("Services"), platformCell(strings.Join(platformStrings(resp["services"]), ", ")))
	if unsupported := platformStrings(resp["unsupported"]); len(unsupported) > 0 {
		fmt.Printf("%-10s %s\n", T("Skipped"), terminalSafe(strings.Join(unsupported, ", ")))
	}
	if needed := platformStrings(resp["required_env"]); len(needed) > 0 {
		fmt.Println()
		fmt.Println(fmt.Sprintf(T("The compose file uses these variables and gives them no value: %s"), terminalSafe(strings.Join(needed, ", "))))
		fmt.Println(T("Give each one with --env NAME=value when you deploy, or the services start with an empty value."))
	}
	if warnings := platformStrings(resp["warnings"]); len(warnings) > 0 {
		fmt.Println()
		for _, warning := range warnings {
			fmt.Println("- " + terminalSafe(warning))
		}
	}
	fmt.Println()
	fmt.Println(T("Nothing was deployed. To deploy it: `cdnctl container git deploy --repo <https_url> --yes`"))
	return nil
}

func containerGitDeploy(args parsedArgs) error {
	payload, err := containerGitSource(args, usageGitDeploy)
	if err != nil {
		return err
	}
	timeout, err := containerGitTimeout(args)
	if err != nil {
		return err
	}
	if err := requireYes(args, T("build and deploy the repository's services")); err != nil {
		return err
	}
	if args.Bools["keep_connected"] {
		payload["keep_connected"] = true
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/git/deploy", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The deploy was not started: %s"), containerGitReason(resp, reason)))
	}
	return containerGitFollow(args, account, resp, timeout)
}

// containerGitTimeout is --timeout in seconds, 1800 when not given.
func containerGitTimeout(args parsedArgs) (int, error) {
	timeout, given, err := platformCount(args, "timeout", 1)
	if err != nil {
		return 0, err
	}
	if !given {
		timeout = 1800
	}
	return timeout, nil
}

// containerGitFollow is what deploy and rebuild do once the API queued the
// work: say so with --no-wait, else watch it to its end.
func containerGitFollow(args parsedArgs, account string, queued map[string]any, timeout int) error {
	operation := strval(queued["operation_uuid"])
	if args.Bools["no_wait"] {
		return platformDone(args, queued, T("The deploy is queued; builds take a few minutes. Follow it with `cdnctl container git status --wait`."))
	}
	return containerGitWait(args, account, operation, timeout)
}

// containerGitLatest reads the account's latest deploy from git, with the
// webhook's secret taken out of the answer: only the text of the command
// that receives it shows it.
func containerGitLatest(account string) (resp map[string]any, operation map[string]any, secret string, err error) {
	resp, err = platformGet(platformContainerBase(account)+"/git/operations/latest", T("The deploy could not be read: %s"))
	if err != nil {
		return nil, nil, "", err
	}
	operation = childMap(resp, "operation")
	if webhook := childMap(childMap(operation, "output"), "webhook"); len(webhook) > 0 {
		secret = strval(webhook["secret"])
		delete(webhook, "secret")
	}
	return resp, operation, secret, nil
}

func containerGitEnded(operation map[string]any) bool {
	return containsString([]string{"success", "failed", "cancelled"}, strval(operation["status"]))
}

// containerGitWait polls the latest deploy until it ends or the time is up.
// operation is the one to follow; "" follows whichever is the latest.
func containerGitWait(args parsedArgs, account, operation string, timeout int) error {
	interval, given, err := platformCount(args, "interval", 1)
	if err != nil {
		return err
	}
	if !given {
		interval = 5
	}
	deadline := clock().Add(time.Duration(timeout) * time.Second)
	lastStep := ""
	for {
		resp, latest, secret, err := containerGitLatest(account)
		if err != nil {
			return err
		}
		if operation != "" && len(latest) > 0 && strval(latest["uuid"]) != operation {
			return platformFail(args, resp, T("Another deploy from git started on this account, so this one can no longer be followed. `cdnctl container git status` shows the latest."))
		}
		if len(latest) > 0 && containerGitEnded(latest) {
			return containerGitReport(args, resp, latest, secret)
		}
		if len(latest) == 0 && operation == "" {
			return containerGitReport(args, resp, latest, secret)
		}
		if step := strval(latest["step"]); step != "" && step != lastStep && !platformJSON(args) {
			fmt.Fprintf(os.Stderr, "  %s (%s%%)\n", terminalSafe(step), platformCell(latest["progress"]))
			lastStep = step
		}
		if !clock().Before(deadline) {
			return platformFail(args, resp, fmt.Sprintf(T("The deploy has not finished after %d seconds; it keeps running. `cdnctl container git status --wait` follows it again."), timeout))
		}
		gitSleep(time.Duration(interval) * time.Second)
	}
}

// containerGitReport prints one deploy and decides the exit code: 1 when it
// failed or was cancelled.
func containerGitReport(args parsedArgs, resp, operation map[string]any, secret string) error {
	state := strval(operation["status"])
	failed := state == "failed" || state == "cancelled"
	failure := fmt.Sprintf(T("The deploy from git failed: %s"), platformCell(operation["last_error"]))
	if platformJSON(args) {
		if err := printJSON(resp); err != nil {
			return err
		}
		if failed {
			return errExitMessage(1, failure)
		}
		return nil
	}
	if len(operation) == 0 {
		fmt.Println(T("No deploy from git in the last 30 minutes."))
		return nil
	}
	output := childMap(operation, "output")
	fmt.Printf("%-10s %s\n", T("Deploy"), platformCell(operation["uuid"]))
	fmt.Printf("%-10s %s, %s (%s%%)\n", T("State"), platformCell(state), platformCell(operation["step"]), platformCell(operation["progress"]))
	if commit := strings.TrimSpace(strval(operation["commit"])); commit != "" {
		fmt.Printf("%-10s %s\n", T("Commit"), terminalSafe(commit))
	}
	if source := strings.TrimSpace(strval(output["source"])); source != "" {
		fmt.Printf("%-10s %s\n", T("Source"), terminalSafe(source))
	}
	for _, build := range arrayMap(output["builds"]) {
		fmt.Printf("%-10s %s: %s\n", T("Build"), platformCell(build["service"]), platformCell(build["phase"]))
	}
	if state == "success" {
		fmt.Printf("%-10s %s\n", T("Apps"), platformCell(output["created"]))
		exposed := childMap(output, "exposed")
		names := make([]string, 0, len(exposed))
		for name := range exposed {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Printf("%-10s %s: %s\n", T("Address"), terminalSafe(name), platformCell(exposed[name]))
		}
	}
	for _, warning := range platformStrings(output["warnings"]) {
		fmt.Println("- " + terminalSafe(warning))
	}
	if webhook := childMap(output, "webhook"); len(webhook) > 0 {
		fmt.Println()
		fmt.Println(T("The repository stays connected: a push to the branch deploys it again."))
		fmt.Println(T("A repository connected with a token needs this webhook at its git host (content type JSON, push events):"))
		fmt.Printf("  %-8s %s\n", "URL", platformCell(webhook["url"]))
		if secret != "" {
			fmt.Printf("  %-8s %s\n", T("Secret"), terminalSafe(secret))
			fmt.Println(T("The webhook secret is shown here only: save it now."))
		}
	}
	if failed {
		return errExitMessage(1, failure)
	}
	if state == "success" {
		fmt.Println(T("The deploy finished. `cdnctl container apps list` shows the apps."))
	}
	return nil
}

func containerGitStatus(args parsedArgs) error {
	timeout, err := containerGitTimeout(args)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	if args.Bools["wait"] {
		return containerGitWait(args, account, "", timeout)
	}
	resp, operation, secret, err := containerGitLatest(account)
	if err != nil {
		return err
	}
	return containerGitReport(args, resp, operation, secret)
}

func containerGitConnections(args parsedArgs) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := platformGet(platformContainerBase(account)+"/git/connections", T("The git connections could not be read: %s"))
	if err != nil {
		return err
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	connections := arrayMap(resp["connections"])
	if len(connections) == 0 {
		fmt.Println(T("No GitHub connection. A public repository, or a private one with a token in CDNCTL_GIT_TOKEN, deploys without one."))
		if link := strings.TrimSpace(strval(resp["connect_url"])); link != "" && resp["configured"] == true {
			fmt.Println(fmt.Sprintf(T("To connect GitHub, open %s in a browser."), terminalSafe(link)))
		}
	} else {
		rows := [][]string{}
		for _, connection := range connections {
			rows = append(rows, []string{platformCell(connection["account_login"]), platformCell(connection["account_type"]), platformNumber(connection["installation_id"])})
		}
		platformTable([]string{"GITHUB", "TYPE", "INSTALLATION"}, rows)
	}
	deployments := arrayMap(resp["deployments"])
	if len(deployments) == 0 {
		return nil
	}
	fmt.Println()
	rows := [][]string{}
	for _, deployment := range deployments {
		target := T("production")
		if strval(deployment["target_environment"]) == "preprod" {
			target = T("test copy")
		}
		checks := "-"
		if deployment["wait_for_checks"] == true || deployment["wait_for_checks"] == float64(1) {
			checks = strings.TrimSpace(T("waits for checks") + " " + strval(deployment["checks_state"]))
		}
		rows = append(rows, []string{
			platformCell(deployment["uuid"]), platformCell(deployment["repo_url"]), platformCell(deployment["git_ref"]),
			target, platformDay(deployment["last_deployed_at"]), platformCell(deployment["last_commit"]), terminalSafe(checks),
		})
	}
	platformTable([]string{"DEPLOYMENT", "REPOSITORY", "BRANCH", "PUSH DEPLOYS TO", "LAST DEPLOY", "COMMIT", "CHECKS"}, rows)
	return nil
}

func containerGitRepositories(args parsedArgs) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := platformGet(platformContainerBase(account)+"/git/repositories", T("The repositories could not be read: %s"))
	if err != nil {
		return err
	}
	if platformJSON(args) {
		return printJSON(resp)
	}
	repositories := arrayMap(resp["repositories"])
	if len(repositories) == 0 {
		fmt.Println(T("No repository: no GitHub connection gives access to one. `cdnctl container git connections` shows the connections."))
		return nil
	}
	rows := [][]string{}
	for _, repository := range repositories {
		private := ""
		if repository["private"] == true {
			private = T("private")
		}
		rows = append(rows, []string{platformCell(repository["full_name"]), platformCell(repository["default_branch"]), private, platformCell(repository["clone_url"]), platformNumber(repository["installation_id"])})
	}
	platformTable([]string{"REPOSITORY", "BRANCH", "", "REPO URL", "INSTALLATION"}, rows)
	fmt.Fprintln(os.Stderr, T("To deploy one: `cdnctl container git deploy --repo <https_url> --github-installation <id> --yes`"))
	return nil
}

// containerGitDeployment is the base path of one connected repository.
func containerGitDeployment(args parsedArgs, usage string) (deployment string, err error) {
	return platformNeed(args, "deployment", usage)
}

func containerGitRebuild(args parsedArgs) error {
	deployment, err := containerGitDeployment(args, usageGitRebuild)
	if err != nil {
		return err
	}
	timeout, err := containerGitTimeout(args)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/git/deployments/"+deployment+"/rebuild", map[string]any{})
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		text := fmt.Sprintf(T("The rebuild was not started: %s"), reason)
		if httpStatusOf(resp) == http.StatusNotFound {
			text += " " + T("`cdnctl container git connections` lists the connected repositories with their deployment UUID.")
		}
		return platformFail(args, resp, text)
	}
	return containerGitFollow(args, account, resp, timeout)
}

// containerGitSwitch reads the (on|off) word of staging and checks.
func containerGitSwitch(args parsedArgs, usage string) (on bool, err error) {
	word := ""
	if len(args.Positionals) > 2 {
		word = args.Positionals[2]
	}
	switch word {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, platformUsage(usage)
}

func containerGitStaging(args parsedArgs) error {
	on, err := containerGitSwitch(args, usageGitStaging)
	if err != nil {
		return err
	}
	deployment, err := containerGitDeployment(args, usageGitStaging)
	if err != nil {
		return err
	}
	payload := map[string]any{}
	if on {
		if state := platformFlag(args, "state"); state != "" {
			if !containsString([]string{"shared", "isolated", "clone"}, state) {
				return errExitMessage(2, T("--state must be shared, isolated or clone."))
			}
			payload["state"] = state
		}
	} else if err := requireYes(args, T("remove the test copies of this repository's apps")); err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	action := "disable-staging"
	if on {
		action = "enable-staging"
	}
	resp, err := requestJSON(http.MethodPost, platformContainerBase(account)+"/git/deployments/"+deployment+"/"+action, payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("Staging was not changed: %s"), reason))
	}
	if !on {
		return platformDone(args, resp, T("Staging is off: the test copies were removed, and a push deploys to production again."))
	}
	sentences := []string{T("Staging is on: a push now deploys to the test copy and production is not touched. `cdnctl container apps list` shows the test copies.")}
	if missing := platformStrings(resp["missing_services"]); len(missing) > 0 {
		sentences = append(sentences, fmt.Sprintf(T("No app was found for these services, so they have no test copy: %s"), terminalSafe(strings.Join(missing, ", "))))
	}
	return platformDone(args, resp, sentences...)
}

func containerGitChecks(args parsedArgs) error {
	on, err := containerGitSwitch(args, usageGitChecks)
	if err != nil {
		return err
	}
	deployment, err := containerGitDeployment(args, usageGitChecks)
	if err != nil {
		return err
	}
	payload := map[string]any{"wait_for_checks": on}
	if minutes, given, err := platformCount(args, "timeout_minutes", 5); err != nil {
		return err
	} else if given {
		if minutes > 240 {
			return errExitMessage(2, T("--timeout-minutes must be between 5 and 240."))
		}
		payload["checks_timeout_minutes"] = minutes
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPatch, platformContainerBase(account)+"/git/deployments/"+deployment, payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		if strval(resp["error_code"]) == "not_available_yet" {
			return platformFail(args, resp, T("This feature is not available on this installation."))
		}
		return platformFail(args, resp, fmt.Sprintf(T("The setting was not changed: %s"), reason))
	}
	if !on {
		return platformDone(args, resp, T("A push is deployed at once again, without waiting for GitHub checks."))
	}
	sentences := []string{fmt.Sprintf(T("A push is now deployed only after its GitHub checks pass (waits up to %s minutes)."), platformCell(childMap(resp, "deployment")["checks_timeout_minutes"]))}
	if resp["permission_missing"] == true {
		sentences = append(sentences, T("The GitHub connection has no permission to read checks yet. Accept the permission request of the GitHub App in GitHub, or the setting cannot work."))
	}
	return platformDone(args, resp, sentences...)
}
