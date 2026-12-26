package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var version = "0.42.0"

// installChannel records how this binary was distributed. Direct downloads and
// `go install` builds keep the default and may self-update; builds packaged for
// a package manager are stamped (e.g. -X main.installChannel=homebrew) so
// `cdnctl update` routes the upgrade through that manager instead of fighting
// dpkg/rpm/brew over the same file — it still reports the version gap either way.
var installChannel = "direct"

type config struct {
	Endpoint string `json:"endpoint"`
	Token    string `json:"token"`
	Account  string `json:"account,omitempty"`
	Email    string `json:"email,omitempty"`
	// Lang controls the language of explanations only; commands and flags are
	// identical in every language.
	Lang string `json:"lang,omitempty"`
}

type parsedArgs struct {
	Positionals []string
	Options     map[string]string
	Bools       map[string]bool
	Multi       map[string][]string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		if exit, ok := isExitError(err); ok {
			if exit.message != "" {
				fmt.Fprintln(os.Stderr, exit.message)
			}
			os.Exit(exit.code)
		}
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errExit(2)
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		// `cdnctl help <command>` goes on to a registered help command when
		// there is one (registry.go); everything else prints the banner.
		if _, registered := topCommands["help"]; !(registered && args[0] == "help" && len(args) > 1) {
			usage(os.Stdout)
			return nil
		}
	}
	if args[0] == "--version" || args[0] == "version" {
		fmt.Printf("cdnctl %s\n", version)
		return nil
	}

	command := args[0]
	parsed := parseArgs(args[1:])
	// "cdnctl deploy --help" used to deploy the current folder to the saved account:
	// --help was just an unknown flag. Asking for help never runs a command.
	if _, help := parsed.Options["help"]; help || containsString(parsed.Positionals, "-h") {
		printCommandHelp(command, parsed)
		return nil
	}
	// --lang applies to every command, so it is read before dispatch.
	if value, ok := parsed.Options["lang"]; ok {
		langOverride = value
	}
	// An unknown flag stops here, before anything is asked, read or sent.
	checked := parsed
	if command == "waf" {
		checked = parseArgsWithSwitches(args[1:], wafSwitches) // its switches never take a value
	} else if command == "cert" {
		checked = parseArgsWithSwitches(args[1:], certSwitches)
	} else if switches, ok := commandSwitches[command]; ok {
		// Switches registered for this command (registry.go): parsed once more so
		// that none of them takes the next word, and the command gets that parse.
		checked = parseArgsWithSwitches(args[1:], switches)
		if containsString(checked.Positionals, "-h") {
			printCommandHelp(command, checked)
			return nil
		}
		parsed = checked
	}
	// waf exempt and waf exclusions already refuse unknown options with their own usage.
	ownCheck := command == "waf" && len(checked.Positionals) > 0 && (checked.Positionals[0] == "exempt" || checked.Positionals[0] == "exclusions")
	if !ownCheck {
		if err := checkFlags(command, checked); err != nil {
			return err
		}
	}
	maybeAskLanguageOnce(command, parsed)
	return runChecked(command, checked, func(parsedArgs) error { return dispatch(command, args, parsed) })
}

// dispatch hands a checked command line to its command. args is the whole line,
// for the commands that parse their own flags.
func dispatch(command string, args []string, parsed parsedArgs) error {
	bothJSONForms(parsed)
	switch command {
	case "configure":
		return cmdConfigure(parsed)
	case "login":
		return cmdLogin(parsed)
	case "logout":
		return cmdLogout(parsed)
	case "whoami", "status":
		return cmdWhoami(parsed)
	case "update":
		return cmdUpdate(parsed)
	case "accounts":
		return cmdAccounts(parsed)
	case "cp":
		return cmdCp(parsed)
	case "sync":
		// sync parses its own flags: its switches must never swallow a path
		return cmdSync(args[1:])
	case "files":
		return cmdFiles(parsed)
	case "push":
		return cmdPush(parsed)
	case "container":
		return cmdContainer(parsed)
	case "object-storage":
		return cmdObjectStorage(parsed)
	case "purge":
		return cmdPurge(parsed)
	case "packages":
		return cmdPackages(parsed)
	case "cdn":
		return cmdCdn(parsed)
	case "waf":
		return cmdWaf(parseArgsWithSwitches(args[1:], wafSwitches))
	case "logs":
		return cmdLogs(parsed)
	case "init":
		return cmdInit(parsed)
	case "check":
		return cmdCheck(parsed)
	case "deploy":
		return cmdDeploy(parsed)
	case "mcp":
		return cmdMcp(parsed)
	case "deploy-token":
		return cmdDeployToken(parsed)
	case "acme":
		return cmdAcme(parsed)
	case "acme-token":
		return cmdAcmeToken(parsed)
	case "cert":
		return cmdCert(parseArgsWithSwitches(args[1:], certSwitches))
	default:
		// A command that lives in its own file (registry.go).
		if registered, ok := topCommands[command]; ok {
			return registered(parsed)
		}
		// Naming the command matters: printing the bare usage banner looks
		// identical to "that command does not exist", which is how someone on
		// an old build reads a missing `init`.
		fmt.Fprintf(os.Stderr, "cdnctl: unknown command %q\n", command)
		fmt.Fprintf(os.Stderr, "If you expected this command, this build may be too old (installed: %s). Check with: cdnctl update --check\n\n", version)
		usage(os.Stderr)
		return errExit(2)
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `cdnctl %s

Usage: cdnctl <command> [flags]. One command's lines only: cdnctl help <command>

Sign in and setup:
  cdnctl login                      (default — browser sign-in: reuses your session, registration
                                     included; the account approves this terminal, no password typed here)
  cdnctl login --password-login     (email+password instead; also used automatically when there is no
                                     terminal, e.g. CI. Non-interactive: --email <email> --password <password>)
  cdnctl login --email <email> --password <password> --code <code>
                                    (an account with two-factor sign-in: the six digits from the
                                     authenticator app, or a recovery code. At a terminal the code is
                                     asked for when it is needed; without one, exit 1 names --code)
  cdnctl whoami                     (show endpoint, logged-in user, and selected account; alias: status)
  cdnctl version                    (print the installed version; alias: --version)
  cdnctl logout [--local]           (end the session on the server, then forget the saved token, default
                                     account, and email; keeps the endpoint. The saved token is forgotten
                                     even when the server cannot be reached: the exit code is then 1 and
                                     the message says so. --local does not ask the server at all)
  cdnctl sessions list [--format table|json]
                                    (the terminal sign-ins that still work, and which one is in use)
  cdnctl update --check
  cdnctl update [--yes] [--version 0.1.2] [--bin-dir "$HOME/.local/bin"] [--allow-downgrade]
                (Homebrew/apt/rpm installs: reports the version gap and the upgrade
                 command; with --yes on Homebrew cdnctl runs brew upgrade itself)
                (refuses to move to an older published version unless --allow-downgrade is given)
  cdnctl configure --endpoint https://cdn.com.tr --token <token>
  cdnctl configure --lang tr|en|es|fr|ru|ar|fa
                (language of explanations; commands and flags never change)
  cdnctl help <command> [<subcommand>]
                (only that command's lines of this text, for example: cdnctl help container git)

Accounts, packages and team:
  cdnctl accounts list              (full JSON for every account)
  cdnctl accounts ls                (compact list: uuid, domain, type)
  cdnctl accounts use <uuid>        (save a default account; --account is optional afterwards)
  cdnctl accounts current           (show the saved default account)
  cdnctl accounts clear             (forget the saved default account)
  cdnctl accounts show [<uuid>] [--account <uuid>] [--format table|json]
                (one account: UUID, name, type, active or paused, package, CNAME target)
  cdnctl accounts create --package <PAID_PACKAGE_ID> --type pull --domain example.com --origin origin.example.com [--lets-encrypt] [--format table|json]
  cdnctl accounts create --package <PAID_PACKAGE_ID> --type push|container [--name "Shop"] [--format table|json]
                (a new account on a paid package that has no account yet: cdnctl packages
                 list --owned shows the IDs. pull: a CDN in front of your own server; the
                 answer names the CNAME target and the TXT value that proves the domain.
                 push: file storage served by the CDN. container: container apps.
                 The account is activated; exit 1 when it could not be)
  cdnctl accounts rename [<uuid>] [--account <uuid>] [--name "New name"] [--domain example.com --yes] [--format table|json]
                (--name: the name shown in the lists; --domain changes the account's
                 domain name and needs --yes. The configuration is published again)
  cdnctl accounts pause [<uuid>] [--account <uuid>] --yes [--format table|json]
  cdnctl accounts resume [<uuid>] [--account <uuid>] [--format table|json]
                (pause removes the account's configuration from the CDN: its domains are
                 no longer served through it, nothing is deleted. resume publishes it again)
  cdnctl accounts attach-package [<uuid>] [--account <uuid>] --package <PAID_PACKAGE_ID> --yes [--format table|json]
                (moves the account to another paid package that has no account yet)
  cdnctl accounts delete --account <uuid> --confirmation <account_name> --yes [--format table|json]
  cdnctl accounts cancel-deletion [<uuid>] [--account <uuid>] [--format table|json]
                (delete asks for the deletion of the account and everything on it; it
                 happens after a waiting period, and the answer says when. --confirmation
                 is the account's name as accounts show prints it; the saved default
                 account is never used. cancel-deletion takes the request back in time)
  cdnctl packages list [--owned] [--format table|json]
                (paid packages not yet attached to an account; the ID column is
                 what the guides call PAID_PACKAGE_ID)
  cdnctl team list [--format table|json]
  cdnctl team roles [--format table|json]
  cdnctl team add --email <email> --name <name> --surname <surname> --phone <phone> [--role <role>]... [--password-stdin] [--format table|json]
  cdnctl team update <email|member_uuid> [--name <name>] [--surname <surname>] [--phone <phone>] [--email <new_email>] [--role <role>]... [--set-password | --password-stdin] [--format table|json]
  cdnctl team rm <email|member_uuid> --yes [--format table|json]
                (the people who sign in to the panel under your user, and their roles; only
                 the owner changes the team. add: the password is asked for twice at the
                 terminal, or read from stdin with --password-stdin; it is never a flag and
                 never printed. update changes only what is named; without --role the
                 roles stay. A member without a role can only look. rm ends the sign-in)

Deploy an app from a folder:
  cdnctl init [--dir .] [--json] [--dry-run] [--method auto|git|compose|source] [--no-agent-bridge] [--wait]
                (detects the stack and local AI agents, writes deploy notes to
                 AGENTS.md/CLAUDE.md, writes cdnctl.yaml and, for a stack it knows
                 (node, python, go, php, static site in . or public/ dist/ site/ www/),
                 a Dockerfile when there is none; with no package it prints the purchase
                 URL — payment finishes in the browser and a rerun resumes)
                (--wait: when the package is missing, prints the purchase URL and resumes
                 by itself once payment completes — polls every 15 s for 30 min)
  cdnctl check [--dir .] [--json]
                (local report card BEFORE deploy: localhost bind, secrets in code, SQLite,
                 missing healthcheck (code and nginx/Apache/Caddy configs)... exit 1 on
                 errors — nothing leaves your machine)
  cdnctl deploy [--dir .] [--account <uuid>] [--name <app>] [--dockerfile Dockerfile] [--app <app_uuid>] [--skip-checks] [--healthcheck /health | --no-healthcheck | --healthcheck-type http|tcp|none]
                (new app with no /health route: asks; without a terminal, one of the health flags is required)
                (add-ons declared under "addons:" in cdnctl.yaml — postgres, redis, mysql,
                 nats, each with optional env_prefix, plan, storage_mb (mysql: url_scheme) —
                 are enabled and ready BEFORE a new app's first deploy; on an existing app
                 a declared add-on that is missing is enabled, one that exists is left as
                 it is, and nothing is ever disabled or deleted for being absent from the file)
                (archives the folder, uploads it, builds it on the platform with Kaniko
                 and moves the app to the new image — creating and exposing it first if
                 there is none; no git and no registry needed)
  cdnctl deploy-token create [--account <uuid>] [--name "agent"]   (plain text shown ONCE)
  cdnctl deploy-token list [--account <uuid>]
  cdnctl deploy-token revoke --id <token_id> [--account <uuid>]
                (deploy-only scope: source upload/build + app lifecycle; created from a
                 cdnctl login session. Hand it to an agent: cdnctl configure --token cdnctl_...
                 — it can never reach the panel, DNS or billing)

Container apps:
  cdnctl container apps list --account <uuid>
  cdnctl container apps create --account <uuid> --name mobile-backend --image registry.example.com/acme/mobile-backend --tag 1.0.0 --port 8080 --healthcheck /health --healthcheck-type http|tcp|none --metrics-port 2112 --metrics-path /metrics --domain api.example.com --registry-credential <credential_uuid> --persistent-mount-path /app/data --persistent-storage-gb 5
  cdnctl container apps update --account <uuid> --app <app_uuid> --domain api.example.com --healthcheck /health --healthcheck-type http --metrics-port 2112 --env-json '{"APP_URL":"https://api.example.com"}' [--env KEY=VALUE ...] [--unset-env KEY ...] [--replace-env] [--secret KEY=VALUE ...] [--unset-secret KEY ...] [--persistent-mount-path /app/data]
      env semantics: --env-json and --env MERGE into the existing env map by default;
      pass --replace-env to REPLACE the whole map (keys not listed are removed)
      secrets vs env: use --secret for sensitive values (API keys, tokens). A key
      lives in EITHER env or secrets, never both (last write wins); a secret of the
      same name takes precedence and the duplicate env key is dropped automatically.
  cdnctl container apps deploy --account <uuid> --app <app_uuid> [--no-wait] [--timeout 300] [--json]
                (waits for the revision it created and reports how the deploy ended:
                 state, revision and, when it did not come up, the reason and where the
                 logs are; exit 1 on a failed revision, a timeout or a refused deploy,
                 exit 0 when the app is scaled to 0 replicas. A terminal gets text;
                 --json, or a pipe, gets ONE JSON object, printed after the wait.
                 --no-wait prints the API's "queued" answer and returns at once, which
                 is what this command did before 0.38.0; use it when a script waits
                 with apps wait itself)
  cdnctl container apps expose --account <uuid> --app <app_uuid>
  cdnctl container apps restart --account <uuid> --app <app_uuid>
  cdnctl container apps scale --account <uuid> --app <app_uuid> --replicas 0
  cdnctl container apps delete --account <uuid> --app <app_uuid> --yes [--release-hostnames a.example.com,b.example.com] [--confirm-shared-data-loss]
                (an app that serves hostnames is deleted only when --release-hostnames names
                 all of them, and an app whose database or storage another app uses only
                 with --confirm-shared-data-loss; the refusal says which and lists the names)
  cdnctl container apps show --account <uuid> --app <app_uuid>
  cdnctl container apps rollback --account <uuid> --app <app_uuid> --revision <revision_uuid>
  cdnctl container apps create-preprod --account <uuid> --app <prod_app_uuid> --state shared|clone|isolated
  cdnctl container apps promote --account <uuid> --app <preprod_app_uuid> [--data-strategy preserve-production|promote-with-data]
                (stateful bindings are compared first; on any difference the promote is
                 refused until a strategy is stated — preserve-production keeps every
                 production binding and moves only the tested image; recommended)
  cdnctl container apps rollback-promotion --account <uuid> --app <prod_app_uuid>
  cdnctl container apps operations --account <uuid> --app <app_uuid>
  cdnctl container apps status --account <uuid> --app <app_uuid>
  cdnctl container apps wait --account <uuid> --app <app_uuid> --status running --timeout 300
  cdnctl container apps diagnose --account <uuid> --app <app_uuid>
  cdnctl container apps logs --account <uuid> --app <app_uuid> --tail 100 [--previous]
  cdnctl container apps health --app <app_uuid> [--account <uuid>] [--json]
                (the panel's Health tab: state, ready copies, CPU and memory against the
                 limits, add-ons, what needs attention and the last error; exit 1 when
                 something is an error, 0 for warnings and advice)
  cdnctl container apps unexpose --app <app_uuid> --yes [--account <uuid>] [--json]
                (removes the public address the platform gave the app; the app keeps
                 running and its own domains keep working)
  cdnctl container apps sync-from-prod --app <preprod_app_uuid> --yes [--account <uuid>] [--json]
                (redeploys a test copy with the build production runs; data and settings
                 are not touched)
  cdnctl container apps resources options --app <app_uuid> [--account <uuid>] [--json]
  cdnctl container apps resources upgrade --app <app_uuid> [--cpu-units N] [--memory-units N] [--storage-gb N] [--account <uuid>] [--json]
                (options: the app's CPU, memory and disk limits, how far they can grow and
                 what one more unit costs per month. upgrade: N is how many units to ADD;
                 it prints the amount to pay now, the limits after payment and the checkout
                 address. Payment is finished in the browser and nothing changes before it.
                 The disk of an existing app grows only this way: apps update refuses
                 --persistent-storage-gb)
  cdnctl container preflight --account <uuid>
  cdnctl container usage --account <uuid> [--refresh]
                (what the account's apps and add-ons use against the package, with the
                 last measurements; --refresh takes a new measurement first)
  cdnctl container activity [--account <uuid>] [--limit 50] [--format table|json]
                (what happened on the account's apps and buckets, newest first: when,
                 what, how it ended, who asked for it)
  cdnctl container image inspect --image <image> [--tag <tag>] [--registry-credential <credential_uuid>] [--no-scan] [--account <uuid>] [--json]
                (what an image expects before an app is made from it: ports, volumes,
                 the variables it reads and which of them are secrets; exit 1 when the
                 registry does not let the image be read)
  cdnctl container registry-credentials list --account <uuid>
  cdnctl container registry-credentials create --account <uuid> --name docker --registry-url https://index.docker.io/v1/ --username <user> --password <token>
  cdnctl container registry-credentials delete --account <uuid> --credential <credential_uuid> --yes
  cdnctl container addons list --account <uuid> --app <app_uuid>
                (on a data_sharing=shared preprod, enabling a stateful add-on is refused
                 unless --accept-divergence is stated — shared preprods use production's
                 data by design, and silent divergence is how promoted data went wrong once)
  cdnctl container addons enable-database --account <uuid> --app <app_uuid> --url-scheme mysql+pymysql [--accept-divergence]
  cdnctl container addons disable-database --account <uuid> --app <app_uuid>
  cdnctl container addons enable-redis --account <uuid> --app <app_uuid> [--env-prefix REDIS]
  cdnctl container addons disable-redis --account <uuid> --app <app_uuid>
  cdnctl container addons enable-postgres --account <uuid> --app <app_uuid> [--env-prefix DATABASE] [--storage-mb 10240]
  cdnctl container addons disable-postgres --account <uuid> --app <app_uuid> [--delete-data --confirmation <app_name>]
  cdnctl container addons enable-nats --account <uuid> --app <app_uuid> [--env-prefix NATS] [--storage-mb 5120]
  cdnctl container addons disable-nats --account <uuid> --app <app_uuid> [--delete-data]
  cdnctl container imports list --account <uuid> --app <app_uuid>
  cdnctl container imports database --account <uuid> --app <app_uuid> --file dump.sql.gz
  cdnctl container imports files --account <uuid> --app <app_uuid> --file data.tar.gz --target-path /app/data
  cdnctl container imports cancel --account <uuid> --app <app_uuid> --import <import_uuid>
  cdnctl container jobs list --account <uuid> --app <app_uuid>
  cdnctl container jobs create --account <uuid> --app <app_uuid> --name order-shipping-sync --schedule "*/30 * * * *" --method POST --path "/orders/shipping-sync/run?limit=200" --secret-header-name X-Token --secret-source ORDER_SYNC_TOKEN
  cdnctl container jobs run --account <uuid> --app <app_uuid> --job <job_uuid> [--wait]
  cdnctl container jobs delete --account <uuid> --app <app_uuid> --job <job_uuid> --yes
  cdnctl container compose preview --account <uuid> --file docker-compose.yml
  cdnctl container compose apply --account <uuid> --file docker-compose.yml --yes
  cdnctl container git analyze --repo <https_url> [--ref main] [--compose-path docker-compose.yml] [--env KEY=VALUE]... [--github-installation <id>] [--token-stdin] [--account <uuid>] [--json]
  cdnctl container git deploy --repo <https_url> --yes [--ref main] [--compose-path docker-compose.yml] [--env KEY=VALUE]... [--keep-connected] [--github-installation <id>] [--token-stdin] [--no-wait] [--timeout 1800] [--account <uuid>] [--json]
                (deploy from a git repository: analyze reads the repository's compose file and
                 lists its services and the variables that have no value, and deploys nothing;
                 deploy builds every service with a build on the platform and deploys the
                 stack, then follows it to the end: exit 1 when it fails. --keep-connected:
                 a push to the branch deploys again. A private repository's access token
                 comes from CDNCTL_GIT_TOKEN or, with --token-stdin, from stdin; it is never
                 a flag and never printed. --github-installation: use a GitHub connection)
  cdnctl container git status [--wait] [--timeout 1800] [--account <uuid>] [--json]
                (the account's latest deploy from git: state, step, builds, addresses;
                 --wait follows it to the end; exit 1 when it failed)
  cdnctl container git connections [--account <uuid>] [--format table|json]
  cdnctl container git repositories [--account <uuid>] [--format table|json]
                (connections: the GitHub connections and the connected repositories with
                 their deployment UUID; repositories: what the connections can reach)
  cdnctl container git rebuild --deployment <deployment_uuid> [--no-wait] [--timeout 1800] [--account <uuid>] [--json]
                (builds and deploys the branch's current commit again, as a push would)
  cdnctl container git staging (on|off) --deployment <deployment_uuid> [--state shared|isolated|clone] [--yes] [--account <uuid>] [--json]
                (on: every app of the repository gets a test copy and a push deploys there,
                 not to production; off removes the test copies and needs --yes)
  cdnctl container git checks (on|off) --deployment <deployment_uuid> [--timeout-minutes 30] [--account <uuid>] [--json]
                (on: a push is deployed only after its GitHub checks pass; GitHub
                 connections only)
  cdnctl container backups list [--account <uuid>] [--addon <name>] [--format table|json]
  cdnctl container backups restore --addon <name> --file <backup> --confirmation <app_name> [--kind postgres|mysql|mariadb] [--legacy] [--account <uuid>] [--json]
                (the daily backups of the account's managed databases, newest first: when,
                 add-on, the app it belongs to, kind, size and file name. restore loads one
                 back into the add-on and REPLACES its current data: --confirmation must be
                 the app's name as the APP column shows it, otherwise exit 2 and nothing
                 is sent; exit 1 when the restore fails)

Object storage:
  cdnctl object-storage buckets list --account <uuid>
  cdnctl object-storage buckets create --account <uuid> --name <bucket> [--visibility private|public] [--region <region>] [--quota-mb N] [--cors-file cors.json]
  cdnctl object-storage buckets update --account <uuid> --bucket <bucket_uuid> [--visibility private|public] [--quota-mb N | --no-quota] [--cors-file cors.json | --no-cors] [--yes] [--json]
                (changes only what is named and applies at once. --visibility public lets
                 anyone on the internet read every object: it needs --yes. --quota-mb is the
                 size limit of the bucket, --no-quota removes it; --cors-file is a JSON file
                 with the CORS rules, --no-cors removes them)
  cdnctl object-storage buckets retry --account <uuid> --bucket <bucket_uuid> [--json]
                (tries the creation again for a bucket whose status is failed; exit 1 when
                 it fails again, with the reason)
  cdnctl object-storage buckets usage --account <uuid> --bucket <bucket_uuid>
  cdnctl object-storage buckets delete --account <uuid> --bucket <bucket_uuid> --yes
  cdnctl object-storage access-keys list [--account <uuid>] [--bucket <bucket_uuid>] [--format table|json]
                (the active keys of the account's buckets: key UUID, name, access key ID,
                 bucket, last use. The secret is shown only by create and rotate)
  cdnctl object-storage access-keys create --account <uuid> --bucket <bucket_uuid>
  cdnctl object-storage access-keys rotate --account <uuid> --key <key_uuid>
  cdnctl object-storage access-keys revoke --account <uuid> --key <key_uuid> --yes
  cdnctl object-storage bindings create --account <uuid> --app <app_uuid> --bucket <bucket_uuid> --access-key <key_uuid> --env-prefix S3
  cdnctl object-storage bindings delete --account <uuid> --app <app_uuid> --binding <binding_uuid> --yes

Files (Push CDN):
  cdnctl cp [-r] <localpath> [<account_uuid>:]<remotepath> [--force]
  cdnctl cp [-r] [<account_uuid>]:<remotepath> <localpath> [--force]
                (download; ":path" uses the default account; a single file up to 10 MB;
                 with -r a remote folder's contents land in <localpath>)
                (-r moves a folder as one archive in either direction, checked end
                 to end, no 10 MB limit; --force replaces files that exist and differ)
  cdnctl sync <src> <dst> [--account <uuid>] [--delete] [--max-delete N] [--dry-run] [-c|--checksum]
  cdnctl sync ... [--exclude PATTERN ...] [--modify-window N]
                (like rsync, one direction per run: exactly one side is remote
                 (<account_uuid>:path or :path); the CONTENTS of <src> go into <dst>;
                 only new and changed files move (size + mtime, or SHA-256 with -c);
                 --delete removes what <src> lacks — refused for an empty <src> or
                 above --max-delete, skipped when anything failed; symlinks are
                 never copied or deleted; --dry-run prints the plan and changes nothing)
  cdnctl files put [--account <uuid>] --file <local> --target-path <path> [--force]
  cdnctl files ls [--account <uuid>] [--path <path>]
  cdnctl files rm [--account <uuid>] --path <path> --yes
  cdnctl files mkdir [--account <uuid>] --path <path>
  cdnctl files get [--account <uuid>] --path <path> [--out <local>] [--force]
  cdnctl push files upload|list|remove …   (the same file commands under the name the
                 panel and the guides use for this flow: Push CDN)

CDN: domains, certificates, origin and delivery rules:
  cdnctl cdn status [--account <uuid>] [--since <saved_at>] [--format table|json]
                (is the saved configuration at the edge: live, being published, failed,
                 paused or never published. A command that saves prints a saved_at; with
                 --since <saved_at> the answer says whether that save is at the edge.
                 Exit 1 when the last publish failed)
  cdnctl cdn publish [--account <uuid>] [--wait] [--timeout 300] [--format table|json]
                (publishes the configuration as it is saved, for a publish that failed or
                 never started. --wait, here and on every cdn command that saves, follows
                 the publish until it is live at the edge: exit 1 when it fails or does not
                 arrive within --timeout seconds)
  cdnctl cdn domains list [--account <uuid>] [--format table|json]
                (the account's domains and subdomains: ID, whether DNS points to the CDN,
                 the certificate, HTTP/3, and the name a CNAME record must point to.
                 Every domains command takes the domain by name; the ID works too)
  cdnctl cdn domains add <domain> [--no-auto-cert] [--wait] [--account <uuid>]
                (adds a domain; a name under a domain the account already has becomes its
                 subdomain. A certificate is issued and renewed automatically unless
                 --no-auto-cert. A new domain serves nothing until it is verified)
  cdnctl cdn domains add-subdomain --parent <domain> --name <label> [--no-auto-cert] [--wait] [--account <uuid>]
  cdnctl cdn domains verify <domain> [--wait] [--account <uuid>] [--format table|json]
                (checks the proof that the domain is yours. While the proof is missing it
                 prints the TXT record and the page tag, either of which proves it, and
                 exits 1; run it again after adding one)
  cdnctl cdn domains connect-dns <domain> [--wait] [--account <uuid>]
                (for a domain whose DNS zone this account hosts: writes the record that
                 points it to the CDN)
  cdnctl cdn domains retry-cert <domain> [--after-dns-fix] [--account <uuid>] [--format table|json]
                (asks for the domain's certificate now. --after-dns-fix restarts attempts
                 that slowed down or stopped because DNS did not point to the CDN; it is
                 refused while DNS still does not)
  cdnctl cdn domains set-cert <domain> (--auto | --certificate <id>) [--wait] [--account <uuid>]
                (--auto: certificates are issued and renewed for you. --certificate: use one
                 you uploaded, by its ID)
  cdnctl cdn domains http3 <domain> (on|off) [--wait] [--account <uuid>]
  cdnctl cdn domains serve <domain> [--wait] [--account <uuid>]
                (creates the default delivery rule for a domain that no rule serves)
  cdnctl cdn domains rm <domain> --yes [--confirm-on-apps] [--wait] [--account <uuid>]
                (deletes the domain and the subdomains under it. A domain that an app
                 serves is refused with the list of apps until --confirm-on-apps is given)
  cdnctl cdn domains target [--account <uuid>] [--format table|json]
                (the name every domain's CNAME record points to)
  cdnctl cdn domains destinations [--account <uuid>] [--format table|json]
                (where each domain is served from: the account's content source or an app,
                 and the apps a domain can be routed to)
  cdnctl cdn domains route <domain> --to app:<uuid>|cdn [--rule <id>] [--dry-run] --yes [--wait] [--account <uuid>]
                (routes a domain to an app of the account, or back to the content source
                 with --to cdn. Always prints the change first; --dry-run stops there and
                 needs no --yes. --rule names the delivery rule that takes a domain no rule
                 serves yet)
  cdnctl cdn domains verify-route <domain> [<domain> ...] [--account <uuid>] [--format table|json]
                (asks the edge for each domain and compares the answer with its destination;
                 exit 1 when one does not answer as expected; at most 10 domains)
  cdnctl cdn redirects list [--account <uuid>] [--format table|json]
                (redirects that send every request for a domain to another domain:
                 ID, FROM, PROTOCOLS, TO)
  cdnctl cdn redirects add --host <domain> [--host <domain> ...] --to <target> [--protocol http|https] [--wait] [--account <uuid>]
                (--to is a domain, not a page: the visitor's path and query are kept.
                 --to https://www.example.com names the protocol; --to www.example.com keeps
                 the one the visitor used. Both protocols are redirected unless --protocol is given)
  cdnctl cdn redirects update --id <id> [--host <domain> ...] [--to <target>] [--protocol http|https] [--keep-protocol|--no-keep-protocol] [--wait] [--account <uuid>]
                (changes what the flags name and keeps the rest of the stored redirect)
  cdnctl cdn redirects rm --id <id> --yes [--wait] [--account <uuid>]
  cdnctl cdn ssl list [--account <uuid>] [--format table|json]
                (the certificates the edge serves for your domains: ID, NAME, HOST, TYPE,
                 EXPIRES, USED BY. For a certificate on your own origin server see cdnctl cert)
  cdnctl cdn ssl show --id <id> [--account <uuid>] [--format table|json]
                (one certificate: the names it covers, when it ends, the domains that use it;
                 the private key is never printed)
  cdnctl cdn ssl upload --host <domain> --cert fullchain.pem --key privkey.pem [--name <text>] [--wait] [--account <uuid>]
                (your own certificate for a domain: --cert is the certificate followed by
                 its chain. Domains it covers that have no working certificate start using it)
  cdnctl cdn ssl replace --id <id> --cert fullchain.pem --key privkey.pem [--wait] [--account <uuid>]
                (a renewed certificate in place of an uploaded one; the domains keep using it)
  cdnctl cdn ssl recreate --id <id> [--account <uuid>]
                (asks for a new automatic certificate in place of this one; refused
                 while the domain does not point to the CDN)
  cdnctl cdn ssl rm --id <id> --yes [--in-use] [--account <uuid>]
                (a certificate that domains still use is not deleted: the refusal names
                 them, and --in-use deletes it anyway; HTTPS then stops on those domains
                 until they have another certificate)
  cdnctl cdn ssl dns01 start --domain <domain> [--san <domain> ...] [--force] [--account <uuid>] [--format table|json]
                (a certificate for a domain that does not point to the CDN yet: prints the
                 TXT records to add at the domain's DNS provider. An open request is shown
                 as it is; --force replaces it with a new one and new values)
  cdnctl cdn ssl dns01 status --domain <domain> [--account <uuid>] [--format table|json]
  cdnctl cdn ssl dns01 finish --domain <domain> [--timeout <seconds>] [--account <uuid>] [--format table|json]
                (checks the records, has the certificate issued and installs it. Run it
                 again after any stop: it goes on from where the request stands. Exit 1
                 names the step that did not go through)
  cdnctl cdn origin show [--account <uuid>] [--format table|json]
                (the server the CDN fetches your content from: address, ports, Host
                 header, path, protocol, timeout, and what DNS says about the address)
  cdnctl cdn origin set [--address <host or IP>] [--http-port <n>] [--https-port <n>] [--host-header <name>|--keep-host-header] [--account <uuid>]
  cdnctl cdn origin set ... [--https-only|--http-only|--both-protocols] [--path </dir/>] [--timeout <seconds>] [--force] [--wait]
                (changes what the flags name and keeps the rest. A new address is checked
                 first: one that does not resolve, or that points back to the CDN, is not
                 saved unless --force. --keep-host-header sends the origin the domain the
                 visitor asked for; --timeout is how long the CDN waits for the origin)
  cdnctl cdn origin check --address <host or IP> [--format table|json]
                (would this address work as an origin? exit 1 when it is not valid, does
                 not resolve, or points back to the CDN)
  cdnctl cdn origin tls show [--account <uuid>] [--format table|json]
  cdnctl cdn origin tls set [--client-cert off|shared|account] [--verify on|off] [--verify-ca system|custom] [--verify-name <name>] [--ca-file ca.pem] [--wait] [--account <uuid>]
                (how the edge and your origin prove themselves over HTTPS: --client-cert is
                 the certificate the edge presents to the origin, --verify makes the edge check
                 the origin's certificate, against the public CAs or your own with --ca-file.
                 Changes what the flags name and keeps the rest. Where the installation
                 does not offer this, both commands say so)
  cdnctl cdn source show [--account <uuid>] [--format table|json]
  cdnctl cdn source set <pull|push|hosting> [--app <uuid>] [--dry-run] --yes [--wait] [--account <uuid>]
                (where the account's content comes from: your origin server, files you
                 upload, or an app on the platform. set always prints first which domains
                 change where they are served from; --dry-run stops there and needs no --yes.
                 --app names the app that takes the domains when there are several)
  cdnctl cdn transfer set <basic|cname> --yes [--wait] [--account <uuid>]
                (the transfer type of the panel's Distribution settings)
  cdnctl cdn images status [--account <uuid>] [--format table|json]
  cdnctl cdn images (on|off) [--wait] [--account <uuid>]
  cdnctl cdn images format <webp|webp-avif> [--wait] [--account <uuid>]
  cdnctl cdn images check --host <domain> [--account <uuid>] [--format table|json]
                (image optimization: on or off, WebP alone or AVIF first; check fetches the
                 home page of a domain of the account and counts the formats its images
                 arrive in)
  cdnctl cdn mobile-redirect show [--account <uuid>] [--format table|json]
  cdnctl cdn mobile-redirect set <domain> [--wait] [--account <uuid>]
  cdnctl cdn mobile-redirect off [--wait] [--account <uuid>]
                (sends visitors on mobile browsers to another domain with a temporary
                 redirect, on every domain of the account; path and query are kept)
  cdnctl cdn advanced-rules list [--account <uuid>] [--format table|json]
                (the delivery rules: ID, DOMAINS, PATH, TYPE. A terminal gets the table; a
                 pipe gets the API's JSON as before, unless --format says otherwise)
  cdnctl cdn advanced-rules show --id <id> [--out rule.json] [--account <uuid>]
                (one rule as JSON, printed or written to --out)
  cdnctl cdn advanced-rules create --account <uuid> --file rule.json [--wait]
  cdnctl cdn advanced-rules update --id <id> --file rule.json [--confirm-uncovered] [--wait] [--account <uuid>]
  cdnctl cdn advanced-rules delete --id <id> --yes [--confirm-uncovered] [--wait] [--account <uuid>]
                (create and update validate first and save only a rule that passes. A change
                 that would leave a domain with no rule is refused with the list of those
                 domains until --confirm-uncovered is given)
  cdnctl cdn advanced-rules validate --account <uuid> --file rule.json [--id <id>]
                (dry run: the same validation the save runs, writes nothing;
                 exits non-zero when the rule would be rejected; with --id it is
                 the dry run of an update of that rule)
  cdnctl cdn advanced-rules options [--account <uuid>] [--format table|json]
                (what a rule file can name on this account: its domains, the apps usable as
                 an origin, the cache and security presets)
  cdnctl purge --account <uuid> --path /sitemap.xml [--path /other] [--type exact|prefix|variants] [--save]
  cdnctl purge --account <uuid> --paths "/a,/b,/c" [--type prefix]
      --type exact     (default) just that URL
      --type prefix    that path and everything under it
      --type variants  every stored variant of the cache key
  cdnctl purge all --account <uuid> --yes
  cdnctl purge all status --account <uuid>
  cdnctl purge saved list [--account <uuid>] [--format table|json]
  cdnctl purge saved run --id <id> [--account <uuid>]
  cdnctl purge saved rm --id <id> --yes [--account <uuid>]
                (the paths a purge kept with --save: purge one entry again, or
                 delete the entry; deleting it purges nothing)

Certificates for your own server:
  cdnctl cert list [--account <uuid>] [--json]
  cdnctl cert create --domain example.com [--wildcard] [--account <uuid>]
                (origin server certificates the panel issues and renews by itself, about 30 days
                 before they expire: for example.com, and with --wildcard for *.example.com too.
                 The domain's DNS zone must be hosted in this account and its nameservers must
                 point to CDN.com.tr. list shows ID, names, status, expiry and last download)
  cdnctl cert show (--domain example.com | --id <id>) [--account <uuid>] [--json]
  cdnctl cert renew (--domain example.com | --id <id>) [--account <uuid>] [--json]
  cdnctl cert delete (--domain example.com | --id <id>) --yes [--account <uuid>] [--json]
                (show: one certificate in full, with its next renewal and its last error.
                 renew: issue it again now; the API accepts a certificate that failed or is
                 inside its renewal window and refuses one that is not due. delete needs a
                 login session, not a certificate token)
  cdnctl cert pull (--domain example.com | --id <id>) --out-dir /etc/ssl/example.com [--reload "systemctl reload nginx"] [--account <uuid>]
                (writes fullchain.pem, cert.pem, chain.pem (0644) and privkey.pem (0600) into
                 --out-dir and then runs --reload; when the files already hold that certificate
                 it writes nothing and reloads nothing — safe to run every day. Exit 1 when the
                 certificate is not issued yet or the reload command fails)
  cdnctl cert pull --print-cron (--domain example.com | --id <id>) --out-dir /etc/ssl/example.com [--reload "systemctl reload nginx"] [--account <uuid>]
                (prints a daily crontab line for that pull, with this binary's full path)
  cdnctl acme certbot-command --domain example.com [--wildcard] --email you@example.com [--account <uuid>]
                (prints the certbot command that gets a Let's Encrypt certificate for the
                 domain — and with --wildcard for *.domain too — through DNS validation, plus
                 the renewal check; the domain's DNS zone must be hosted in this account and
                 its nameservers must point to CDN.com.tr. The private key stays on your server)
  cdnctl acme hook auth [--account <uuid>] [--timeout 180] [--verbose]
  cdnctl acme hook cleanup [--account <uuid>] [--verbose]
                (certbot's --manual-auth-hook and --manual-cleanup-hook: read CERTBOT_DOMAIN and
                 CERTBOT_VALIDATION, publish or remove the _acme-challenge TXT value, and auth
                 waits until every authoritative nameserver answers it — at most --timeout
                 seconds; exit 0 only on success. Silent on success (certbot shows any hook
                 output as error output); on a failure or timeout the progress and the panel's
                 message go to stderr. --verbose or CDNCTL_ACME_VERBOSE=1: progress as it happens)
  cdnctl acme-token create [--account <uuid>] [--name "web1"]   (plain text shown ONCE)
  cdnctl acme-token list [--account <uuid>]
  cdnctl acme-token revoke --id <token_id> [--account <uuid>]
                (acme-only scope: it can only publish and remove _acme-challenge records in the
                 account's DNS zones, and list, create and download the account's origin server
                 certificates (cdnctl cert). Save it on the server with
                 cdnctl configure --token cdnctl_acme_... or pass it as CDNCTL_TOKEN)

DNS:
  cdnctl dns zones list [--account <uuid>] [--format table|json]
  cdnctl dns records list --zone <zone> [--type <type>] [--search <text>] [--account <uuid>] [--format table|json]
  cdnctl dns records add --zone <zone> --name <name> --type <type> --content <value> [--ttl 300] [--prio <n>] [--dry-run]
  cdnctl dns records add --zone <zone> --name <name> --cdn [--app <uuid>] [--dry-run]
  cdnctl dns records update --zone <zone> (--id <id> | --name <name> --type <type>) [--content <value>] [--ttl <seconds>] [--prio <n>] [--cdn | --no-cdn] [--dry-run]
  cdnctl dns records rm --zone <zone> (--id <id> | --name <name> --type <type>) --yes [--dry-run]
  cdnctl dns records apply --zone <zone> --file <ops.json> [--comment <text>] [--dry-run]
                (the account's DNS zones and their records, classic and Geo DNS
                 alike. --name is the name inside the zone: www, or @ for the zone
                 itself. --cdn serves the name through the CDN, --no-cdn takes it
                 off. update and rm name the record by --id (from records list) or
                 by --name with --type. On a Geo DNS zone the API checks a change
                 before it is applied and --dry-run shows what it would do; apply
                 sends a JSON list of changes there. rm needs --yes)

Protection:
  cdnctl security show [--account <uuid>] [--format table|json]
                (what protects the account now: WAF, bot check, HSTS, rate limit and
                 how many IP addresses, countries and networks are blocked)
  cdnctl security rate-limit set --requests <per-second> [--account <uuid>] [--wait]
  cdnctl security rate-limit off [--account <uuid>] [--wait]
                (requests per second each visitor IP may make on each domain)
  cdnctl security ip list [--account <uuid>] [--format table|json]
  cdnctl security ip block <ip|cidr> ... [--account <uuid>] [--wait]
  cdnctl security ip unblock <ip|cidr> ... [--account <uuid>] [--wait]
  cdnctl security ip clear --yes [--account <uuid>]
  cdnctl security country list [--account <uuid>] [--format table|json]
  cdnctl security country block <code> ... [--account <uuid>] [--wait]
  cdnctl security country unblock <code> ... [--account <uuid>] [--wait]
  cdnctl security country clear --yes [--account <uuid>]
  cdnctl security asn list [--account <uuid>] [--format table|json]
  cdnctl security asn block <number> ... [--account <uuid>] [--wait]
  cdnctl security asn unblock <number> ... [--account <uuid>] [--wait]
  cdnctl security asn clear --yes [--account <uuid>]
                (the account's block lists: a request from a listed IP address or
                 range, country (two-letter code) or network (ASN) gets 403. block
                 and unblock keep the rest of the list; removing the last entries
                 needs --yes, as clear does)
  cdnctl security hsts (on|off) [--account <uuid>] [--wait]
                (tells browsers to use HTTPS only for the account's domains)
  cdnctl waf logs [--account <uuid>] [--range 1h|1d|7d|30d (default 1h)] [--format table|json]
  cdnctl waf show <ref> [--account <uuid>] [--format table|json]
                (one blocked request in detail: <ref> is the Reference ID on the
                 block page — all 32 characters, or the first 12+ the panel shows;
                 last 30 days; prints every matched rule and a verdict; exit 1
                 when nothing matches)
  cdnctl waf logs export [--range 1h|1d|7d|30d] [--show blocked|log-only|all] [--limit <n>] [--format csv|json] [--out <file>] [--account <uuid>]
                (the matched requests one per row, newest first, up to 10,000:
                 reference id, time, client IP, country, method, URL, rule and
                 response code. Without --out the rows go to the standard output)
  cdnctl waf insights [--account <uuid>] [--format table|json]
                (the panel's Repeated blocks card: the last 7 days' blocks grouped by
                 rule, path and the field the rule matched, most first, with how many
                 IP addresses, the newest block's Reference ID (REF) and whether an
                 exception covers it already; counts only: no IPs, query strings or
                 matched data)
  cdnctl waf exempt <ref> [--account <uuid>] [--rule <id>] [--path <path>] [--prefix] [--field <field>] [--dry-run] [--format table|json]
                (adds the WAF exception the panel's Exempt button prepares for that
                 block: the rule it matched, only that exact path and, when the rule
                 matched one request field, only that field. --rule picks the rule
                 when it matched several, --path names another path, --prefix covers
                 everything under it too, --field "" every field (--field= in Windows
                 PowerShell 5.1, which drops an empty argument). The edges apply it
                 within 1-2 minutes. --dry-run adds nothing: it prints the exception and
                 how many blocks of the last 7 and 30 days it would apply to)
  cdnctl waf exclusions list [--account <uuid>] [--format table|json]
  cdnctl waf exclusions rm <id> [--account <uuid>] [--format table|json] --yes
                (the account's WAF exceptions, at most 50; removing one makes its
                 rule apply on that path again within 1-2 minutes)
  cdnctl waf exclusions add --rule <id> --path <path> [--prefix] [--field <field>] [--note <text>] [--dry-run] [--account <uuid>]
                (an exception written by hand: the rule stops applying on that exact
                 path, with --prefix on everything under it too; --field narrows it
                 to one request field such as ARGS:content. --dry-run adds nothing
                 and prints what it would cover. An exception that would switch the
                 rule off for the whole site needs --yes)
  cdnctl waf status [--account <uuid>] [--format table|json]
  cdnctl waf on [--account <uuid>] [--wait]
  cdnctl waf off --yes [--account <uuid>] [--wait]
                (the site-wide WAF. status: on or off, whether it blocks or only
                 logs, the allowed methods and the bot check. off needs --yes.
                 --wait stays until the change is live at the edge, at most
                 --timeout seconds, default 300)
  cdnctl waf mode block [--account <uuid>]
  cdnctl waf mode detect [--path <path>] [--prefix] [--days 7|14|30] [--account <uuid>]
                (detect: the WAF only logs and stops nothing, on the whole site or,
                 with --path (repeatable, up to 20), on those exact paths only;
                 --prefix: and everything under them. For 7, 14 or 30 days (default
                 30), then it blocks again by itself; block ends it now)
  cdnctl waf methods list [--account <uuid>] [--format table|json]
  cdnctl waf methods set <METHOD> ... [--account <uuid>] [--wait]
                (the HTTP methods the WAF lets through, from GET HEAD POST OPTIONS
                 PUT PATCH DELETE; GET must stay on the list and the WAF must be on)
  cdnctl waf bot-check status [--range 1h|1d|7d|30d] [--account <uuid>] [--format table|json]
  cdnctl waf bot-check off|risk [--account <uuid>]
  cdnctl waf bot-check all --yes [--account <uuid>]
                (the bot check: a short verification a browser passes by itself.
                 risk checks only visitors that look risky; all checks every
                 visitor and stops tools that load pages without JavaScript, so
                 it is for the time of an attack. status shows what it did)

Logs, usage and history:
  cdnctl logs status [--account <uuid>] [--format table|json]
  cdnctl logs list [--account <uuid>] [--day YYYY-MM-DD] [--format table|json]
  cdnctl logs pull [--account <uuid>] [--day YYYY-MM-DD] [--out <dir>]
                (delivered edge access logs, gzipped JSON lines, one file per
                 edge per 5 minutes; --day is UTC, default today; pull skips
                 files already downloaded. Turn delivery on with logs enable.)
  cdnctl logs grep --from <time> [--to <time>] [--account <uuid>] [--format json|table] [--count] [--cache-dir <dir>]
  cdnctl logs grep ... [--ip <addr|cidr>] [--status 404|5xx,...] [--host <name>] [--path <text>]
  cdnctl logs grep ... [--method GET] [--cache HIT|MISS|...] [--country TR] [--text <text>]
                (searches on this computer: downloads only the 5-minute files that
                 overlap the window — into the same cache as pull — and filters each
                 line; time without a zone is this computer's local time)
  cdnctl logs enable [--mask-ip|--no-mask-ip] [--account <uuid>]
  cdnctl logs disable --yes [--account <uuid>]
                (turn the delivery of the access logs on or off. --mask-ip keeps
                 the network of a visitor's address and drops the host part;
                 without either flag the stored choice stays)
  cdnctl usage quota [--account <uuid>] [--format table|json]
  cdnctl usage platform [--limit 30] [--refresh] [--account <uuid>] [--format table|json]
                (quota: the month's pool against the package: used, remaining and
                 what used it. platform: hourly storage, disk, database and traffic
                 figures; --refresh takes a new snapshot first)
  cdnctl usage traffic [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--account <uuid>] [--format table|json|csv] [--out <file>]
  cdnctl usage cache [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--account <uuid>] [--format table|json|csv] [--out <file>]
                (the data delivered, and the cache's hits and misses: by the hour for
                 one day, by the day for a range of at most 366 days. Without dates:
                 today; with only one of them: that day)
  cdnctl usage edge [--period 24h|7d|30d] [--account <uuid>] [--format table|json]
                (traffic quality: requests, protocols, 4xx and 5xx answers, cache and
                 origin health over the last 24 hours, 7 or 30 days)
  cdnctl operations list [--account <uuid>] [--status running|failed|done] [--limit 25] [--format table|json]
  cdnctl operations show <id> [--format table|json]
  cdnctl operations wait <id> [--timeout 300]
                (the long-running jobs of your accounts, such as an account being set
                 up or an app deploy. wait stays until the operation ends: exit 0
                 when it succeeded, 1 when it failed, was cancelled or the time ran out)
  cdnctl notifications list [--unread] [--limit 20] [--format table|json]
  cdnctl notifications count
  cdnctl notifications read <id> ...
  cdnctl notifications read --all
  cdnctl notifications rm <id> ... --yes
                (the notices the panel's bell shows, for all your accounts)
  cdnctl activity list [--account <uuid>] [--action <type>] [--limit 25] [--page <n>] [--format table|json]
                (who changed what on the account, newest first)

AI assistants and integrations:
  cdnctl mcp    (runs cdnctl as an MCP server over stdio, for Claude Code, Cursor and other
                 local AI agents. Every command that only reads is a tool: apps, logs, WAF,
                 cache, buckets, files and more. A tool that changes something sends
                 nothing without "confirm": true, or previews first. Never tools: deleting
                 or pausing an account, restoring a database, turning the WAF off, team
                 changes, paying, and anything that answers with a secret)
  cdnctl site-token list [--account <uuid>] [--format table|json]
  cdnctl site-token create [--account <uuid>] [--name "Blog"] [--domain blog.example.com]   (plain text shown ONCE)
  cdnctl site-token revoke --id <token_id> --yes [--account <uuid>] [--format table|json]
                (connection keys for an integration outside the panel, such as the
                 WordPress plugin: it connects with the key, not with a password. list
                 never shows a key, only what it starts with)

Destructive commands (delete/revoke/purge all) require an explicit --yes flag.

Environment:
  CDN_ENDPOINT, CDN_ACCESS_TOKEN (or CDNCTL_TOKEN), CDN_ACCOUNT, CDNCTL_LANG, CDNCTL_BASE_URL, CDNCTL_BIN_DIR
  CDNCTL_GIT_TOKEN (the access token of a private repository, for container git)

Config:
  ~/.cdn/config.json

Commands print JSON; a line with --format or --json prints a table or text for a person and JSON on request.
Exit code: 0 done, 1 the API refused or the work failed, 2 wrong usage, a missing --yes or no usable token.

`, version)
}

func parseArgs(args []string) parsedArgs {
	return parseArgsWithSwitches(args, nil)
}

// parseArgsWithSwitches is parseArgs for a command whose switches must never take the
// next word as their value: with parseArgs, `waf exempt --prefix 5c0f…` reads the
// Reference ID as the value of --prefix, and `waf exclusions rm --yes 12` loses the id.
// switches holds normalized keys (underscores); --switch=value still sets a value.
func parseArgsWithSwitches(args []string, switches map[string]bool) parsedArgs {
	out := parsedArgs{Options: map[string]string{}, Bools: map[string]bool{}, Multi: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			out.Positionals = append(out.Positionals, arg)
			continue
		}
		key := strings.TrimPrefix(arg, "--")
		value := "true"
		if strings.Contains(key, "=") {
			parts := strings.SplitN(key, "=", 2)
			key = parts[0]
			value = parts[1]
		} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") && key != "json" && !switches[strings.ReplaceAll(key, "-", "_")] {
			i++
			value = args[i]
		}
		key = strings.ReplaceAll(key, "-", "_")
		if value == "true" {
			out.Bools[key] = true
		}
		out.Options[key] = value
		out.Multi[key] = append(out.Multi[key], value)
	}
	return out
}

func cmdConfigure(args parsedArgs) error {
	cfg := readConfig()
	if value, ok := args.Options["endpoint"]; ok && value != "" {
		cfg.Endpoint = value
	}
	if value, ok := args.Options["token"]; ok && value != "" && value != "true" {
		cfg.Token = value
	}
	if value, ok := args.Options["lang"]; ok && value != "" && value != "true" {
		lang := normalizeLang(value)
		if lang == "" {
			return fmt.Errorf("unsupported --lang %q (supported: tr, en, es, fr, ru, ar, fa)", value)
		}
		cfg.Lang = lang
	}
	if err := writeConfig(cfg); err != nil {
		return err
	}
	return printJSON(map[string]any{
		"status":      true,
		"message":     "cdnctl configured",
		"config_path": configPath(),
		"endpoint":    cfg.Endpoint,
		"lang":        resolveLang(),
	})
}

func cmdLogin(args parsedArgs) error {
	cfg := readConfig()
	if value, ok := args.Options["endpoint"]; ok && value != "" {
		cfg.Endpoint = value
	}
	// A person at a terminal gets the browser flow: existing session reused,
	// registration possible, no password typed into a CLI. Scripts and CI keep
	// the credential path (--email/--password, or --password-login to force it).
	if deviceLoginPossible(args) {
		return cmdDeviceLogin(cfg)
	}
	email := requiredOrPrompt(args, "email", "Email", false)
	payload := map[string]any{
		"email":    email,
		"password": requiredOrPrompt(args, "password", "Password", true),
	}
	// An account with two-factor sign-in needs its code too (login_2fa.go).
	if code := loginCode(args); code != "" {
		payload["code"] = code
	}
	response, err := requestJSONPublic(cfg, http.MethodPost, "login", payload)
	if err != nil {
		return err
	}
	if response, err = loginSecondFactor(cfg, payload, response); err != nil {
		return err
	}
	token, _ := response["token"].(string)
	if token == "" || response["status"] != "success" {
		failure := map[string]any{
			"status":      false,
			"message":     firstString(response, "message", "error", "Login failed"),
			"http_status": response["_http_status"],
		}
		if code := strval(response["code"]); code != "" {
			failure["code"] = code
		}
		_ = printJSON(failure)
		if text := loginRefusal(payload, response); text != "" {
			return errExitMessage(1, text)
		}
		return errExit(1)
	}
	cfg.Token = token
	cfg.Email = email
	if err := writeConfig(cfg); err != nil {
		return err
	}
	// Login output intentionally omits user/id/email (see
	// TestLoginOutputDoesNotExposeUserIdentity); `cdnctl whoami` reveals the
	// identity on demand instead.
	return printJSON(map[string]any{
		"status":      true,
		"message":     "cdnctl logged in",
		"config_path": configPath(),
		"endpoint":    cfg.Endpoint,
	})
}

// cmdWhoami reports the active session: the endpoint, the authenticated user
// (fetched live from /profile so it reflects the token actually in use), and
// the selected default account. It falls back to the locally stored email when
// the live lookup can't run (no token, offline, or an expired/rejected token).
func cmdWhoami(args parsedArgs) error {
	cfg := readConfig()
	answer := map[string]any{"endpoint": cfg.Endpoint, "logged_in": false, "account": nil}
	lines := []string{fmt.Sprintf(T("Endpoint: %s"), cfg.Endpoint)}
	failed := false

	if cfg.Token == "" {
		lines = append(lines, T("User:     not logged in. Run: cdnctl login"))
	} else {
		resp, err := requestJSON(http.MethodGet, "profile", nil)
		user := childMap(resp, "user")
		switch {
		case err == nil && user != nil && httpStatusOf(resp) == 200:
			answer["logged_in"], answer["user"] = true, terminalSafe(describeUser(user))
			lines = append(lines, fmt.Sprintf(T("User:     %s"), answer["user"]))
		case err == nil && httpStatusOf(resp) != 0:
			failed = true
			answer["message"] = fmt.Sprintf(T("User:     %s (saved; the token was refused, HTTP %d). Run: cdnctl login"), storedWho(cfg), httpStatusOf(resp))
			lines = append(lines, strval(answer["message"]))
		default:
			failed = true
			reason := strval(resp["error"])
			if err != nil {
				reason = err.Error()
			}
			answer["message"] = fmt.Sprintf(T("User:     %s (saved; %s cannot be reached: %s)"), storedWho(cfg), cfg.Endpoint, terminalSafe(reason))
			lines = append(lines, strval(answer["message"]))
		}
	}

	switch label, state := "", ""; {
	case cfg.Account == "":
		lines = append(lines, T("Account:  none selected. Pick one with: cdnctl accounts use <uuid>"))
	default:
		answer["account"] = cfg.Account
		if label, state = accountLabel(cfg.Account); label != "" {
			answer["account_name"] = terminalSafe(label)
			lines = append(lines, fmt.Sprintf(T("Account:  %s (%s)"), cfg.Account, terminalSafe(label)))
		} else if state == "missing" {
			lines = append(lines, fmt.Sprintf(T("Account:  %s (not in your accounts)"), cfg.Account))
		} else {
			lines = append(lines, fmt.Sprintf(T("Account:  %s"), cfg.Account))
		}
	}
	if args.Bools["json"] {
		_ = printJSON(answer)
	} else {
		fmt.Println(strings.Join(lines, "\n"))
	}
	if failed {
		return errExit(1)
	}
	return nil
}

// accountLabel resolves a human-friendly tag (domain or alias) for an account
// UUID via /accounts/show, so whoami can print "Account: <uuid> (example.com)".
// Return contract:
//
//	(label, "found")   -> a meaningful tag to show next to the UUID
//	("",    "found")   -> owned account but no tag worth showing (domain == uuid)
//	("",    "missing") -> the account is not among the caller's accounts
//	("",    "")        -> unknown: no token, offline, or the lookup failed
//
// Best-effort: any lookup failure degrades to ("", "") so whoami still prints
// the bare UUID rather than erroring.
func accountLabel(uuid string) (string, string) {
	resp, err := requestJSON(http.MethodGet, "accounts/show/"+uuid, nil)
	if err != nil || httpStatusOf(resp) != 200 {
		return "", ""
	}
	if resp["status"] != "success" {
		// The API answers 200 + status:error when the account is not found or
		// not owned by the caller.
		return "", "missing"
	}
	acc, ok := resp["account"].(map[string]any)
	if !ok {
		return "", "found"
	}
	// Prefer an explicit alias, then a real domain. Skip a domain that just
	// mirrors the UUID (hosting accounts with no domain assigned yet).
	if alias := firstString(acc, "alias", ""); alias != "" && alias != uuid {
		return alias, "found"
	}
	if domain := firstString(acc, "domain", ""); domain != "" && domain != uuid {
		return domain, "found"
	}
	return "", "found"
}

// storedWho returns the locally remembered login email, or "unknown".
func storedWho(cfg config) string {
	if cfg.Email != "" {
		return cfg.Email
	}
	return "unknown"
}

// describeUser renders a /profile user object as "email (Full Name)",
// omitting the name when absent. The internal numeric user id is deliberately
// NOT shown — it is an enumerable internal identifier of no use to the operator.
func describeUser(user map[string]any) string {
	// firstString treats its last arg as a literal fallback, so pass "".
	line := firstString(user, "email", "")
	if line == "" {
		line = T("logged in")
	}
	if name := strings.TrimSpace(firstString(user, "name", "") + " " + firstString(user, "surname", "")); name != "" {
		line = fmt.Sprintf("%s (%s)", line, name)
	}
	return line
}

// httpStatusOf reads the status code doRequest stashed on a response map,
// tolerating both the int it writes and a float64 from any JSON round-trip.
func httpStatusOf(resp map[string]any) int {
	switch v := resp["_http_status"].(type) {
	case int:
		return v
	case float64:
		return int(v)
	}
	return 0
}

type releaseTarget struct {
	Version      string
	OS           string
	Arch         string
	ArchiveName  string
	ChecksumName string
}

func cmdUpdate(args parsedArgs) error {
	baseURL := strings.TrimRight(option(args, "base_url", os.Getenv("CDNCTL_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://cdn.com.tr/downloads/cdnctl"
	}

	targetVersion := option(args, "version", "")
	if targetVersion == "" {
		latest, err := fetchText(baseURL + "/latest.txt")
		if err != nil {
			return printUpdateError("Failed to read latest cdnctl version.", err, 0)
		}
		targetVersion = strings.TrimSpace(latest)
	}
	if targetVersion == "" {
		return printUpdateError("Latest cdnctl version is empty.", nil, 0)
	}

	target, err := newReleaseTarget(targetVersion, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return printUpdateError(err.Error(), nil, 0)
	}

	// Compare installed vs published so an `update` never silently moves
	// backwards. cmp < 0: target is newer (a real update); 0: identical;
	// > 0: target is OLDER than what's installed (a downgrade).
	cmp := compareVersions(version, target.Version)

	if args.Bools["check"] {
		return printJSON(map[string]any{
			"status":           true,
			"current_version":  version,
			"latest_version":   target.Version,
			"update_available": cmp < 0,
			"is_downgrade":     cmp > 0,
		})
	}

	// A package manager owns this binary. Writing over it ourselves would leave
	// the package database pointing at a version that is no longer on disk, so
	// the upgrade has to go through that manager — but "update" should still
	// mean update: where it can be done without privilege escalation (Homebrew)
	// we run it, and everywhere else we report the exact command plus the
	// version gap, so nobody has to guess whether they are behind.
	if channel := effectiveInstallChannel(); channel != "direct" {
		return updateViaPackageManager(channel, target.Version, cmp, args.Bools["yes"])
	}

	if cmp == 0 {
		return printJSON(map[string]any{
			"status":          true,
			"message":         "cdnctl is already current",
			"current_version": version,
			"latest_version":  target.Version,
		})
	}

	// The published version is older than what's installed. Refuse by default —
	// this is exactly what turned an accidental `update` into a downgrade — and
	// require an explicit --allow-downgrade to override.
	if cmp > 0 && !args.Bools["allow_downgrade"] {
		_ = printJSON(map[string]any{
			"status":          false,
			"message":         fmt.Sprintf("Refusing to downgrade: published cdnctl (%s) is older than the installed version (%s). Re-run with --allow-downgrade to force it, or --version <x.y.z> to target a specific build.", target.Version, version),
			"current_version": version,
			"target_version":  target.Version,
			"is_downgrade":    true,
		})
		return errExit(1)
	}

	if !args.Bools["yes"] {
		action := "Update"
		if cmp > 0 {
			action = "Downgrade"
		}
		return printJSON(map[string]any{
			"status":           true,
			"message":          action + " available. Re-run with --yes to replace the installed binary.",
			"current_version":  version,
			"latest_version":   target.Version,
			"update_available": cmp < 0,
			"is_downgrade":     cmp > 0,
		})
	}

	path, err := updateBinary(baseURL, target, option(args, "bin_dir", os.Getenv("CDNCTL_BIN_DIR")))
	if err != nil {
		return printUpdateError("cdnctl update failed.", err, 0)
	}

	message := "cdnctl updated"
	if cmp > 0 {
		message = "cdnctl downgraded"
	}
	return printJSON(map[string]any{
		"status":  true,
		"message": message,
		"from":    version,
		"to":      target.Version,
		"path":    path,
	})
}

func newReleaseTarget(versionValue, goos, goarch string) (releaseTarget, error) {
	osName := goos
	if osName != "linux" && osName != "darwin" && osName != "windows" {
		return releaseTarget{}, fmt.Errorf("Unsupported OS: %s", goos)
	}

	arch := goarch
	switch arch {
	case "amd64", "arm64":
	default:
		return releaseTarget{}, fmt.Errorf("Unsupported architecture: %s", goarch)
	}

	ext := ".tar.gz"
	if osName == "windows" {
		ext = ".zip"
	}

	archive := fmt.Sprintf("cdnctl-%s-%s-%s%s", versionValue, osName, arch, ext)
	return releaseTarget{
		Version:      versionValue,
		OS:           osName,
		Arch:         arch,
		ArchiveName:  archive,
		ChecksumName: fmt.Sprintf("cdnctl-%s-checksums.txt", versionValue),
	}, nil
}

// compareVersions compares dotted numeric versions (e.g. "0.14.0" vs "0.12.0").
// Returns -1 if a < b, 0 if equal, +1 if a > b. Missing components count as 0
// and any non-numeric suffix on a component is ignored, so "v1.2" and "1.2.0"
// compare equal.
func compareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	for i := 0; i < len(pa); i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseVersion(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	var out [3]int
	for i, part := range strings.SplitN(v, ".", 3) {
		if i >= 3 {
			break
		}
		n := 0
		_, _ = fmt.Sscanf(part, "%d", &n) // stops at the first non-digit; empty -> 0
		out[i] = n
	}
	return out
}

func updateBinary(baseURL string, target releaseTarget, requestedBinDir string) (string, error) {
	checksums, err := fetchText(baseURL + "/" + target.ChecksumName)
	if err != nil {
		return "", err
	}
	expectedChecksum, err := checksumForArchive(checksums, target.ArchiveName)
	if err != nil {
		return "", err
	}

	archiveBytes, err := fetchBytes(baseURL + "/" + target.ArchiveName)
	if err != nil {
		return "", err
	}
	actual := sha256.Sum256(archiveBytes)
	if hex.EncodeToString(actual[:]) != expectedChecksum {
		return "", fmt.Errorf("checksum mismatch for %s", target.ArchiveName)
	}

	binaryBytes, err := extractCdnctlBinary(archiveBytes, target)
	if err != nil {
		return "", err
	}

	installPath := updateInstallPath(requestedBinDir)
	if err := installBinary(installPath, binaryBytes); err != nil {
		return "", err
	}
	return installPath, nil
}

// packageUpgradeCommand is the command that actually upgrades a
// package-managed install, and whether we can run it ourselves. Commands that
// need root are reported rather than executed: cdnctl never escalates
// privileges on its own.
func packageUpgradeCommand(channel string) (cmd []string, runnable bool) {
	switch channel {
	case "homebrew":
		return []string{"brew", "upgrade", "cdnctl"}, true
	case "deb":
		return []string{"sudo", "apt-get", "update", "&&", "sudo", "apt-get", "install", "--only-upgrade", "cdnctl"}, false
	case "rpm":
		return []string{"sudo", "dnf", "upgrade", "cdnctl"}, false
	case "docker":
		return []string{"docker", "pull", "cdncomtr/cdnctl:latest"}, false
	case "winget":
		// Reported, not run: winget replaces the package folder, and the very
		// cdnctl.exe asking for it runs from there and is locked until it exits.
		return []string{"winget", "upgrade", "--id", wingetPackageID, "-e"}, false
	}
	return nil, false
}

// updateViaPackageManager handles `cdnctl update` for a binary owned by a
// package manager. It always reports current vs latest — the old behaviour
// returned "status": false with no version information at all, which reads as
// "nothing to do" to someone who is in fact several releases behind.
func updateViaPackageManager(channel, latest string, cmp int, assumeYes bool) error {
	cmdParts, runnable := packageUpgradeCommand(channel)
	cmdText := strings.Join(cmdParts, " ")
	if channel == "homebrew" {
		cmdText = "brew update && brew upgrade cdnctl"
	}

	if cmp >= 0 {
		message := "cdnctl is already current"
		if cmp > 0 {
			message = fmt.Sprintf("Installed cdnctl (%s) is newer than the published version (%s).", version, latest)
		}
		return printJSON(map[string]any{
			"status":           true,
			"message":          message,
			"current_version":  version,
			"latest_version":   latest,
			"update_available": false,
			"install_channel":  channel,
		})
	}

	if !runnable || !assumeYes {
		message := fmt.Sprintf("Update available: %s → %s. This cdnctl was installed with %s, so the upgrade runs through it: %s", version, latest, channelLabel(channel), cmdText)
		if runnable {
			message += " (or re-run with --yes and cdnctl will run it for you)"
		}
		return printJSON(map[string]any{
			"status":           true,
			"message":          message,
			"current_version":  version,
			"latest_version":   latest,
			"update_available": true,
			"install_channel":  channel,
			"upgrade_command":  cmdText,
		})
	}

	// Run the package manager for the user. Its own output goes straight to the
	// terminal: a brew upgrade can take a while and silence looks like a hang.
	fmt.Fprintf(os.Stderr, "cdnctl %s → %s — running: %s\n", version, latest, cmdText)
	steps := [][]string{{"brew", "update"}, cmdParts}
	for _, step := range steps {
		run := exec.Command(step[0], step[1:]...)
		run.Stdout = os.Stderr
		run.Stderr = os.Stderr
		if err := run.Run(); err != nil {
			_ = printJSON(map[string]any{
				"status":          false,
				"message":         fmt.Sprintf("%s failed. Run it yourself to see why: %s", strings.Join(step, " "), cmdText),
				"current_version": version,
				"latest_version":  latest,
				"install_channel": channel,
				"upgrade_command": cmdText,
			})
			return errExit(1)
		}
	}
	return printJSON(map[string]any{
		"status":           true,
		"message":          fmt.Sprintf("cdnctl upgraded through %s. Run `cdnctl version` to confirm.", channelLabel(channel)),
		"previous_version": version,
		"latest_version":   latest,
		"install_channel":  channel,
	})
}

// channelLabel is the human name of an install channel.
func channelLabel(channel string) string {
	switch channel {
	case "homebrew":
		return "Homebrew"
	case "deb":
		return "a .deb package"
	case "rpm":
		return "an .rpm package"
	case "docker":
		return "Docker"
	case "winget":
		return "WinGet"
	}
	return channel
}

// wingetPackageID is cdnctl's identifier in microsoft/winget-pkgs.
const wingetPackageID = "MediaTriple.cdnctl"

// effectiveInstallChannel is installChannel, except that a WinGet install is
// recognised by where it lives. WinGet ships the same zip as the direct
// download, so that binary carries no stamp; but it runs from
// ...\WinGet\Packages\<id>\ (through the ...\WinGet\Links\cdnctl.exe symlink)
// and winget keeps its own record of the installed version. Replacing the exe
// behind winget's back would leave `winget list` and `winget upgrade` wrong.
func effectiveInstallChannel() string {
	if installChannel != "direct" || runtime.GOOS != "windows" {
		return installChannel
	}
	exe, err := os.Executable()
	if err != nil {
		return installChannel
	}
	if isWingetPath(exe) {
		return "winget"
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && isWingetPath(resolved) {
		return "winget"
	}
	return installChannel
}

// isWingetPath: per-user installs land in %LOCALAPPDATA%\Microsoft\WinGet,
// machine-wide ones in %ProgramFiles%\WinGet.
func isWingetPath(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(p, `\winget\packages\`) || strings.Contains(p, `\winget\links\`)
}

// packageUpdateHint tells the operator which command actually upgrades a
// package-managed install.
func packageUpdateHint(channel string) string {
	switch channel {
	case "homebrew":
		return "This cdnctl was installed with Homebrew. Update it with: brew update && brew upgrade cdnctl"
	case "deb":
		return "This cdnctl was installed from a .deb package. Update it with: sudo apt-get update && sudo apt-get install --only-upgrade cdnctl"
	case "rpm":
		return "This cdnctl was installed from an .rpm package. Update it with: sudo dnf upgrade cdnctl"
	case "winget":
		return "This cdnctl was installed with WinGet. Update it with: winget upgrade cdnctl"
	default:
		return fmt.Sprintf("This cdnctl was installed via %s; use that package manager to upgrade it.", channel)
	}
}

func updateInstallPath(requestedBinDir string) string {
	name := "cdnctl"
	if runtime.GOOS == "windows" {
		name = "cdnctl.exe"
	}
	if requestedBinDir != "" {
		return filepath.Join(requestedBinDir, name)
	}
	if current, err := os.Executable(); err == nil && current != "" && canReplaceFile(current, replaceRunningAside) {
		return current
	}
	return filepath.Join(homeDir(), ".local", "bin", name)
}

// replaceRunningAside: Windows locks a running .exe against writes (so the
// canWriteFile probe fails on the very binary being updated, and the update
// used to land in ~/.local/bin, off PATH, while reporting success) and against
// being replaced, but it does allow renaming it. So there the running binary
// is renamed to <name>.old and the new one takes its place.
var replaceRunningAside = runtime.GOOS == "windows"

// canReplaceFile: where the running binary is renamed aside, a writable
// directory is what the update needs; elsewhere the file itself.
func canReplaceFile(path string, aside bool) bool {
	if !aside {
		return canWriteFile(path)
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".cdnctl-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return true
}

func canWriteFile(path string) bool {
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	_ = file.Close()
	return true
}

func installBinary(path string, binary []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cdnctl-update-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if !replaceRunningAside {
		return os.Rename(tmpPath, path)
	}
	// The copy left aside by the previous update has exited by now.
	old := path + ".old"
	_ = os.Remove(old)
	if _, err := os.Stat(path); err == nil {
		if _, err := os.Stat(old); err == nil {
			// Still there (in use?): pick a fresh name rather than fail.
			old = fmt.Sprintf("%s.old-%d", path, time.Now().UnixNano())
		}
		if err := os.Rename(path, old); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Rename(old, path)
		return err
	}
	return nil
}

func checksumForArchive(checksums, archiveName string) (string, error) {
	for _, line := range strings.Split(checksums, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		filename := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(filename) == archiveName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksum for %s not found", archiveName)
}

func extractCdnctlBinary(archive []byte, target releaseTarget) ([]byte, error) {
	if strings.HasSuffix(target.ArchiveName, ".zip") {
		return extractCdnctlFromZip(archive, target)
	}
	return extractCdnctlFromTarGz(archive, target)
}

func extractCdnctlFromTarGz(archive []byte, target releaseTarget) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	reader := tar.NewReader(gz)
	want := fmt.Sprintf("cdnctl-%s-%s-%s/cdnctl", target.Version, target.OS, target.Arch)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if header.Name == want {
			return io.ReadAll(reader)
		}
	}
	return nil, fmt.Errorf("cdnctl binary not found in %s", target.ArchiveName)
}

func extractCdnctlFromZip(archive []byte, target releaseTarget) ([]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	want := fmt.Sprintf("cdnctl-%s-%s-%s/cdnctl.exe", target.Version, target.OS, target.Arch)
	for _, file := range reader.File {
		if file.Name != want {
			continue
		}
		open, err := file.Open()
		if err != nil {
			return nil, err
		}
		defer open.Close()
		return io.ReadAll(open)
	}
	return nil, fmt.Errorf("cdnctl binary not found in %s", target.ArchiveName)
}

func fetchText(url string) (string, error) {
	data, err := fetchBytes(url)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func fetchBytes(url string) ([]byte, error) {
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, httpStatusError{Status: resp.StatusCode, URL: url}
	}
	return io.ReadAll(resp.Body)
}

func printUpdateError(message string, err error, httpStatus int) error {
	payload := map[string]any{
		"status":  false,
		"message": message,
	}
	if err != nil {
		payload["error"] = err.Error()
		var statusErr httpStatusError
		if errors.As(err, &statusErr) {
			httpStatus = statusErr.Status
		}
	}
	if httpStatus != 0 {
		payload["http_status"] = httpStatus
	}
	_ = printJSON(payload)
	return errExit(1)
}

type httpStatusError struct {
	Status int
	URL    string
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d for %s", e.Status, e.URL)
}

func cmdAccounts(args parsedArgs) error {
	action := "list"
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}
	// show, create, rename, pause, resume, attach-package, delete and
	// cancel-deletion live in accounts_more.go.
	if handled, err := accountsExtra(action, args); handled {
		return err
	}
	switch action {
	case "list":
		return printRequest(http.MethodGet, "accounts", nil)
	case "ls":
		return cmdAccountsLs(args)
	case "use":
		if len(args.Positionals) < 2 || args.Positionals[1] == "" {
			return platformUsage("cdnctl accounts use <uuid>")
		}
		if err := checkAccountID(args.Positionals[1]); err != nil {
			return err
		}
		cfg := readConfig()
		cfg.Account = args.Positionals[1]
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Printf(T("Saved default account: %s")+"\n", cfg.Account)
		fmt.Println(T("Commands that need an account now use it (--account names another one)."))
		// Switching accounts is almost always a step inside a larger task — most
		// often "init told me this account cannot deploy, use another one". Saying
		// only what was saved leaves the person exactly where they were stuck, so
		// when the working directory is a project, say what to run next.
		printAccountSwitchNextStep(".")
		return nil
	case "current":
		if account := readConfig().Account; account != "" {
			fmt.Println(account)
		} else {
			fmt.Println(T("No default account. Set one with: cdnctl accounts use <uuid>"))
		}
		return nil
	case "clear":
		cfg := readConfig()
		cfg.Account = ""
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Println(T("Cleared the default account."))
		return nil
	default:
		return commandUsage("accounts", args)
	}
}

// cmdAccountsLs prints a compact, human-friendly account list (uuid, domain,
// type) instead of the full `accounts list` JSON, which is large. Handy for
// finding the uuid to pass to `accounts use`.
func cmdAccountsLs(args parsedArgs) error {
	resp, err := platformGet("accounts", T("The accounts could not be read: %s"))
	if err != nil {
		return err
	}
	list, ok := resp["accounts"].([]any)
	if !ok {
		return errExitAnswer(1, fmt.Sprintf(T("The accounts could not be read: %s"), T("unexpected response from the API")), resp)
	}
	if args.Bools["json"] {
		rows := make([]any, 0, len(list))
		for _, account := range arrayMap(list) {
			rows = append(rows, map[string]any{"uuid": account["uuid"], "domain": account["domain"], "type": account["cdn_method_type"]})
		}
		return printJSON(map[string]any{"accounts": rows})
	}
	if len(list) == 0 {
		fmt.Fprintln(os.Stderr, T("No accounts."))
		return nil
	}
	fmt.Fprintf(os.Stderr, "%-36s  %-32s  %s\n", "UUID", T("DOMAIN"), T("TYPE"))
	for _, item := range list {
		m, _ := item.(map[string]any)
		fmt.Printf("%-36s  %-32s  %s\n", strval(m["uuid"]), strval(m["domain"]), strval(m["cdn_method_type"]))
	}
	return nil
}

func strval(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}

// cmdCp is an scp-like alias for "files put": it takes a local file path and
// a "<account_uuid>:<remotepath>" destination and splits the destination on
// the FIRST colon (account UUIDs and remote paths never contain a colon, but
// this keeps the split unambiguous if a path ever does).
func cmdCp(args parsedArgs) error {
	// -r / -R (scp-style short flags) arrive as positionals because the parser
	// only recognizes --flags; pull them out here.
	recursive := args.Bools["recursive"]
	positionals := make([]string, 0, len(args.Positionals))
	for _, p := range args.Positionals {
		if p == "-r" || p == "-R" {
			recursive = true
			continue
		}
		positionals = append(positionals, p)
	}
	if len(positionals) < 2 {
		return fmt.Errorf("usage: cdnctl cp [-r] <localpath> [<account_uuid>:]<remotepath>  |  cdnctl cp [-r] [<account_uuid>]:<remotepath> <localpath>")
	}
	force := args.Bools["force"]

	// scp-style direction: a remote source ("<account>:path" or ":path") means download.
	// A local file whose name merely contains a colon
	// (backup-2026-09-25T10:30:00.tar.gz) is still an upload, as it was before
	// downloads existed: an existing local path wins over the account reading.
	if srcAccount, srcPath, isRemote := parseRemoteSpec(positionals[0]); isRemote && !(srcAccount != "" && localPathExists(positionals[0])) {
		if _, _, dstRemote := parseRemoteSpec(positionals[1]); dstRemote {
			return fmt.Errorf("both paths are remote; copy between accounts by downloading and uploading again")
		}
		if srcAccount == "" {
			resolved, err := resolveAccountE(args)
			if err != nil {
				return err
			}
			srcAccount = resolved
		}
		return cpDownload(srcAccount, srcPath, positionals[1], recursive, force)
	}

	localPath := positionals[0]
	destination := positionals[1]
	account, remotePath, hasColon := strings.Cut(destination, ":")
	if !hasColon {
		// No "<uuid>:" prefix: the whole token is the remote path and the
		// account comes from --account or the saved default account.
		remotePath = destination
		account = ""
	}
	if account == "" {
		resolved, err := resolveAccountE(args)
		if err != nil {
			return err
		}
		account = resolved
	}
	if remotePath == "" {
		return fmt.Errorf("destination must include a remote path, e.g. %q or %q", "uploads/pic.jpg", "<account_uuid>:uploads/pic.jpg")
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return fmt.Errorf("cannot read local path %s: %w (to download a remote file instead, put a colon in front of it: cdnctl cp :%s ./)", localPath, err, withoutDotSlash(filepath.ToSlash(localPath)))
	}

	if info.IsDir() {
		if !recursive {
			return fmt.Errorf("%s is a directory; pass -r to upload it recursively", localPath)
		}
		return cpRecursive(account, localPath, remotePath, force)
	}

	response, err := cpUploadFile(account, localPath, remotePath, force)
	if err != nil {
		return err
	}
	return printFileResponse(response)
}

// cpUploadFile uploads a single local file to accounts/<uuid>/files/put.
func cpUploadFile(account, localPath, target string, force bool) (map[string]any, error) {
	fields := map[string]string{"target_path": target}
	if force {
		fields["overwrite"] = "1"
	}
	return requestMultipart(http.MethodPost, fmt.Sprintf("accounts/%s/files/put", account), fields, "file", localPath)
}

// cpRecursive uploads everything under localDir to
// remoteBase/<path-relative-to-localDir>. Progress is written to stderr; a JSON
// summary is printed to stdout.
func cpRecursive(account, localDir, remoteBase string, force bool) error {
	// The folder goes as one tar in 32 MiB parts plus one apply call; file by
	// file is kept for servers that cannot apply a tar yet.
	if handled, err := cpUploadTree(account, filepath.Clean(localDir), remoteBase, force); handled {
		return err
	}
	return cpRecursivePerFile(account, localDir, remoteBase, force)
}

// cpRecursivePerFile uploads a folder one files/put per file (the way before
// tar-apply existed).
func cpRecursivePerFile(account, localDir, remoteBase string, force bool) error {
	localDir = filepath.Clean(localDir)
	remoteBase = strings.TrimRight(remoteBase, "/")
	uploaded, failed := 0, 0
	storageFullErr := errors.New("remote persistent storage is full")
	walkErr := filepath.Walk(localDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(localDir, path)
		if err != nil {
			return err
		}
		target := remoteBase + "/" + filepath.ToSlash(rel)
		resp, err := cpUploadFile(account, path, target, force)
		if err != nil {
			return err
		}
		if responseOK(resp) {
			uploaded++
			fmt.Fprintf(os.Stderr, "  uploaded  %s\n", target)
		} else {
			failed++
			msg := ""
			if m, ok := resp["message"].(string); ok && m != "" {
				msg = " — " + m
			}
			fmt.Fprintf(os.Stderr, "  FAILED    %s%s\n", target, msg)
			if responseStorageFull(resp) {
				return storageFullErr
			}
		}
		return nil
	})
	if errors.Is(walkErr, storageFullErr) {
		fmt.Fprintln(os.Stderr)
		_ = printJSON(map[string]any{
			"status":     false,
			"uploaded":   uploaded,
			"failed":     failed,
			"aborted":    true,
			"error_code": "storage_full",
			"message":    "Persistent storage is full; recursive upload stopped before creating more failed targets.",
		})
		return errExit(1)
	}
	if walkErr != nil {
		return walkErr
	}
	fmt.Fprintln(os.Stderr)
	if err := printJSON(map[string]any{"status": failed == 0, "uploaded": uploaded, "failed": failed}); err != nil {
		return err
	}
	if failed > 0 {
		return errExit(1)
	}
	return nil
}

// responseOK reads the {status: bool|string} envelope returned by the file API.
func responseOK(resp map[string]any) bool {
	switch v := resp["status"].(type) {
	case bool:
		return v
	case string:
		return v == "success" || v == "true"
	}
	return false
}

func responseStorageFull(resp map[string]any) bool {
	if strings.EqualFold(strval(resp["error_code"]), "storage_full") {
		return true
	}

	for _, key := range []string{"_http_status", "http_status"} {
		switch value := resp[key].(type) {
		case float64:
			if int(value) == http.StatusInsufficientStorage {
				return true
			}
		case int:
			if value == http.StatusInsufficientStorage {
				return true
			}
		case string:
			if value == strconv.Itoa(http.StatusInsufficientStorage) {
				return true
			}
		}
	}

	return false
}

func printFileResponse(response map[string]any) error {
	if err := printJSON(response); err != nil {
		return err
	}
	if sessionEnded(response) {
		return answeredRefusal(response)
	}
	if !responseOK(response) {
		return errExit(1)
	}
	return nil
}

func cmdFiles(args parsedArgs) error {
	if len(args.Positionals) < 1 || !containsString([]string{"put", "ls", "rm", "mkdir", "get"}, args.Positionals[0]) {
		return commandUsage("files", args)
	}
	action := args.Positionals[0]
	account := resolveAccount(args)
	switch action {
	case "put":
		localFile := required(args, "file")
		if _, err := os.Stat(localFile); err != nil {
			return fmt.Errorf("cannot read local file %s: %w", localFile, err)
		}
		fields := map[string]string{"target_path": required(args, "target_path")}
		if args.Bools["force"] {
			fields["overwrite"] = "1"
		}
		response, err := requestMultipart(http.MethodPost, fmt.Sprintf("accounts/%s/files/put", account), fields, "file", localFile)
		if err != nil {
			return err
		}
		return printFileResponse(response)
	case "ls":
		return printRequest(http.MethodPost, fmt.Sprintf("accounts/%s/files/list", account), map[string]any{
			"path": option(args, "path", ""),
		})
	case "rm":
		if err := requireYes(args, T("delete file")); err != nil {
			return err
		}
		return printRequest(http.MethodPost, fmt.Sprintf("accounts/%s/files/delete", account), map[string]any{
			"path": required(args, "path"),
		})
	case "mkdir":
		return printRequest(http.MethodPost, fmt.Sprintf("accounts/%s/files/mkdir", account), map[string]any{
			"path": required(args, "path"),
		})
	case "get":
		return cpDownload(account, required(args, "path"), option(args, "out", ""), false, args.Bools["force"])
	default:
		return commandUsage("files", args)
	}
}

func cmdPurge(args parsedArgs) error {
	if len(args.Positionals) >= 1 && args.Positionals[0] == "saved" {
		return cmdPurgeSaved(args)
	}
	account := resolveAccount(args)

	if len(args.Positionals) >= 1 && args.Positionals[0] == "all" {
		base := fmt.Sprintf("purge_management/%s", account)
		if args.Positionals[len(args.Positionals)-1] == "status" {
			return printRequest(http.MethodGet, base+"/purge_all_status", nil)
		}
		if err := requireYes(args, T("purge the entire account cache")); err != nil {
			return err
		}
		return printRequest(http.MethodPost, base+"/purge_all", map[string]any{})
	}

	// Collect paths from repeatable --path and/or comma-separated --paths.
	paths := []string{}
	for _, p := range args.Multi["path"] {
		if p != "" && p != "true" {
			paths = append(paths, p)
		}
	}
	if value, ok := args.Options["paths"]; ok && value != "" && value != "true" {
		for _, p := range strings.Split(value, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				paths = append(paths, trimmed)
			}
		}
	}
	if len(paths) == 0 {
		return fmt.Errorf("at least one --path is required (e.g. --path /sitemap.xml)")
	}

	payload := map[string]any{
		"paths": paths,
		// exact = single URL, prefix = everything under the path (wildcard),
		// variants = every stored variant of the cache key.
		//
		// NOT mobile/desktop: that dimension is gone. The edge cache key is
		// $scheme$host$uri$is_args$args — no device component — and the
		// $is_mobile map still emitted into each generated config is dead
		// leftover. The old comment here described a scheme that no longer
		// exists and sent people looking for a device split that cannot occur.
		"type": option(args, "type", "exact"),
		"save": args.Bools["save"],
	}
	return printRequest(http.MethodPost, fmt.Sprintf("purge_management/%s/purge", account), payload)
}

func cmdContainer(args parsedArgs) error {
	if len(args.Positionals) < 1 {
		return commandUsage("container", args)
	}
	resource := args.Positionals[0]

	// "preflight" and "usage" are standalone sub-commands with no further positional.
	if resource == "preflight" {
		account := resolveAccount(args)
		return printRequest(http.MethodGet, fmt.Sprintf("accounts/%s/platform/container/preflight", account), nil)
	}
	// Resources that live in their own files (container_extras.go,
	// container_backups.go): backups, image, activity, usage --refresh.
	if handled, err := containerExtra(resource, args); handled {
		return err
	}
	// The help centre documented `container usage` in seven locales while the CLI
	// had no such command — the endpoint existed, only the wiring was missing.
	if resource == "usage" {
		account := resolveAccount(args)
		return printRequest(http.MethodGet, fmt.Sprintf("accounts/%s/platform/container/usage", account), nil)
	}

	if len(args.Positionals) < 2 {
		return commandUsage("container", args)
	}
	action := args.Positionals[1]
	switch resource {
	case "apps":
		return cmdContainerApps(action, args)
	case "registry-credentials":
		return cmdRegistryCredentials(action, args)
	case "addons":
		return cmdAddons(action, args)
	case "imports":
		return cmdImports(action, args)
	case "jobs":
		return cmdJobs(action, args)
	case "compose":
		return cmdCompose(action, args)
	default:
		return commandUsage("container", args)
	}
}

func cmdContainerApps(action string, args parsedArgs) error {
	// Actions that live in their own files (container_extras.go).
	if handled, err := containerAppsExtra(action, args); handled {
		return err
	}
	account := resolveAccount(args)
	if action == "list" {
		response, err := requestJSON(http.MethodGet, fmt.Sprintf("accounts/%s/platform/container/apps", account), nil)
		if err != nil {
			return err
		}
		if wantsJSON(args) {
			if err := printJSON(response); err != nil {
				return err
			}
			return answeredRefusal(response)
		}
		if refused, reason := apiRefused(response); refused {
			return errExitMessage(1, fmt.Sprintf(T("The apps could not be read: %s"), reason))
		}
		printAppListSummary(response)
		return nil
	}
	if action == "create" {
		env, err := jsonMapOption(args, "env_json", false)
		if err != nil {
			return err
		}
		secrets, err := jsonMapOption(args, "secrets_json", false)
		if err != nil {
			return err
		}
		for _, pair := range args.Multi["secret"] {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k == "" {
				return fmt.Errorf("--secret expects KEY=VALUE, got %q", pair)
			}
			if secrets == nil {
				secrets = map[string]any{}
			}
			secrets[k] = v
		}
		for _, pair := range args.Multi["env"] {
			k, v, ok := strings.Cut(pair, "=")
			if !ok || k == "" {
				return fmt.Errorf("--env expects KEY=VALUE, got %q", pair)
			}
			if env == nil {
				env = map[string]any{}
			}
			env[k] = v
		}
		appDomains, err := domains(args)
		if err != nil {
			return err
		}
		payload := map[string]any{
			"name":                       required(args, "name"),
			"image":                      required(args, "image"),
			"tag":                        option(args, "tag", ""),
			"port":                       intOption(args, "port", 8080),
			"healthcheck_path":           option(args, "healthcheck", "/health"),
			"healthcheck_type":           nullableOption(args, "healthcheck_type"),
			"metrics_port":               nullableIntOption(args, "metrics_port"),
			"metrics_path":               nullableOption(args, "metrics_path"),
			"replicas":                   intOption(args, "replicas", 1),
			"resource_plan":              option(args, "plan", "starter"),
			"domains":                    appDomains,
			"env":                        env,
			"secrets":                    secrets,
			"registry_credential_uuid":   nullableOption(args, "registry_credential"),
			"persistent_storage_enabled": option(args, "persistent_mount_path", "") != "",
			"persistent_mount_path":      nullableOption(args, "persistent_mount_path"),
			"persistent_storage_size_gb": nullableIntOption(args, "persistent_storage_gb"),
		}
		return printRequest(http.MethodPost, fmt.Sprintf("accounts/%s/platform/container/apps", account), payload)
	}

	app := required(args, "app")
	base := fmt.Sprintf("accounts/%s/platform/container/apps/%s", account, app)
	switch action {
	case "update":
		return cmdContainerAppUpdate(base, args)
	case "deploy":
		return cmdAppsDeploy(account, app, args)
	case "expose":
		return printRequest(http.MethodPost, base+"/expose", map[string]any{})
	case "restart":
		return printRequest(http.MethodPost, base+"/restart", map[string]any{})
	case "scale":
		required(args, "replicas") // validates presence before building payload
		return printRequest(http.MethodPost, base+"/scale", map[string]any{
			"replicas": intOption(args, "replicas", 0),
		})
	case "show":
		response, err := requestJSON(http.MethodGet, base, nil)
		if err != nil {
			return err
		}
		if wantsJSON(args) {
			if err := printJSON(response); err != nil {
				return err
			}
			return answeredRefusal(response)
		}
		if refused, reason := apiRefused(response); refused {
			return errExitMessage(1, fmt.Sprintf(T("The app could not be read: %s"), reason))
		}
		printAppSummary(response)
		return nil
	case "rollback":
		return printRequest(http.MethodPost, base+"/rollback", map[string]any{
			"revision_uuid": required(args, "revision"),
		})
	case "create-preprod":
		state := "shared"
		if v, ok := args.Options["state"]; ok && v != "" {
			state = v
		}
		return printRequest(http.MethodPost, base+"/env/create-preprod", map[string]any{"state": state})
	case "promote":
		// data-strategy exists because a promote once silently pointed production
		// at the candidate's database. The server refuses on any stateful-binding
		// difference unless one of the two strategies is stated; the refusal text
		// lists every resource as SAME/DIFFERENT so the choice is informed.
		payload := map[string]any{}
		if strategy := option(args, "data_strategy", ""); strategy != "" {
			payload["data_strategy"] = strategy
		}
		return printRequest(http.MethodPost, base+"/env/promote", payload)
	case "rollback-promotion":
		return printRequest(http.MethodPost, base+"/env/rollback", map[string]any{})
	case "operations":
		return printRequest(http.MethodGet, base+"/operations", nil)
	case "status":
		return printRequest(http.MethodGet, base+"/status", nil)
	case "wait":
		return waitForApp(base, args)
	case "diagnose":
		tail := intOption(args, "tail", 120)
		return printRequest(http.MethodGet, fmt.Sprintf("%s/diagnose?tail=%d", base, tail), nil)
	case "logs":
		tail := intOption(args, "tail", 100)
		path := fmt.Sprintf("%s/logs?tail=%d", base, tail)
		if args.Bools["previous"] {
			path += "&previous=1"
		}
		return printRequest(http.MethodGet, path, nil)
	default:
		return commandUsage("container", args)
	}
}

func cmdContainerAppUpdate(base string, args parsedArgs) error {
	// The API refuses a disk size on update (422 prohibited): growing the disk
	// is a paid upgrade with its own command. Said here, before anything is sent.
	if _, given := args.Options["persistent_storage_gb"]; given {
		return errExitMessage(2, T("--persistent-storage-gb works only on apps create. A larger disk for an existing app is a paid upgrade: `cdnctl container apps resources upgrade --app <app_uuid> --storage-gb N` (N = GB to add). Nothing was sent."))
	}
	payload := map[string]any{}
	for _, key := range []string{"image", "tag"} {
		if value, ok := args.Options[key]; ok {
			payload[key] = value
		}
	}
	for _, key := range []string{"port", "replicas"} {
		if value, ok := args.Options[key]; ok {
			i, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("--%s must be an integer", strings.ReplaceAll(key, "_", "-"))
			}
			payload[key] = i
		}
	}
	if value, ok := args.Options["healthcheck"]; ok {
		payload["healthcheck_path"] = value
	}
	if value, ok := args.Options["healthcheck_type"]; ok {
		payload["healthcheck_type"] = value
	}
	if value, ok := args.Options["metrics_port"]; ok {
		i, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("--metrics-port must be an integer")
		}
		payload["metrics_port"] = i
	}
	if value, ok := args.Options["metrics_path"]; ok {
		payload["metrics_path"] = value
	}
	if _, ok := args.Options["domain"]; ok {
		list, err := domains(args)
		if err != nil {
			return err
		}
		payload["domains"] = list
	}
	env, err := jsonMapOption(args, "env_json", true)
	if err != nil {
		return err
	}
	// Repeatable --env KEY=VALUE pairs merge over --env-json values.
	for _, pair := range args.Multi["env"] {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return fmt.Errorf("--env expects KEY=VALUE, got %q", pair)
		}
		if env == nil {
			env = map[string]any{}
		}
		env[k] = v
	}
	unsetEnv := []string{}
	for _, key := range args.Multi["unset_env"] {
		if key != "" && key != "true" {
			unsetEnv = append(unsetEnv, key)
		}
	}
	if env != nil {
		payload["env"] = env
		// Safe default: merge into the existing env map. A full replace
		// (the old behaviour, which silently dropped every key not in the
		// payload) now requires the explicit --replace-env flag.
		if args.Bools["replace_env"] {
			payload["env_mode"] = "replace"
		} else {
			payload["env_mode"] = "merge"
		}
	}
	if len(unsetEnv) > 0 {
		payload["unset_env"] = unsetEnv
	}
	secrets, err := jsonMapOption(args, "secrets_json", true)
	if err != nil {
		return err
	}
	// Repeatable --secret KEY=VALUE pairs merge over --secrets-json. Use this
	// (not --env) for sensitive values like API keys: secrets are encrypted at
	// rest, and a key set as a secret takes precedence over the same env key.
	for _, pair := range args.Multi["secret"] {
		k, v, ok := strings.Cut(pair, "=")
		if !ok || k == "" {
			return fmt.Errorf("--secret expects KEY=VALUE, got %q", pair)
		}
		if secrets == nil {
			secrets = map[string]any{}
		}
		secrets[k] = v
	}
	if secrets != nil {
		payload["secrets"] = secrets
	}
	unsetSecrets := []string{}
	for _, key := range args.Multi["unset_secret"] {
		if key != "" && key != "true" {
			unsetSecrets = append(unsetSecrets, key)
		}
	}
	if len(unsetSecrets) > 0 {
		payload["unset_secrets"] = unsetSecrets
	}
	if value, ok := args.Options["registry_credential"]; ok {
		payload["registry_credential_uuid"] = emptyToNil(value)
	}
	if value, ok := args.Options["persistent_mount_path"]; ok {
		payload["persistent_storage_enabled"] = value != ""
		payload["persistent_mount_path"] = value
	}
	return printRequest(http.MethodPatch, base, payload)
}

func cmdRegistryCredentials(action string, args parsedArgs) error {
	account := resolveAccount(args)
	switch action {
	case "list":
		return printRequest(http.MethodGet, fmt.Sprintf("accounts/%s/platform/container/registry-credentials", account), nil)
	case "create":
		return printRequest(http.MethodPost, fmt.Sprintf("accounts/%s/platform/container/registry-credentials", account), map[string]any{
			"name":         required(args, "name"),
			"registry_url": option(args, "registry_url", "https://index.docker.io/v1/"),
			"username":     option(args, "username", ""),
			"password":     required(args, "password"),
		})
	case "delete":
		credential := required(args, "credential")
		if err := requireYes(args, T("delete registry credential")); err != nil {
			return err
		}
		return printRequest(http.MethodDelete, fmt.Sprintf("accounts/%s/platform/container/registry-credentials/%s", account, credential), nil)
	default:
		return commandUsage("container", args)
	}
}

func cmdAddons(action string, args parsedArgs) error {
	account := resolveAccount(args)
	app := required(args, "app")
	base := fmt.Sprintf("accounts/%s/platform/container/apps/%s/addons", account, app)
	switch action {
	case "list":
		return printRequest(http.MethodGet, base, nil)
	case "enable-database":
		return printRequest(http.MethodPost, base+"/database", map[string]any{
			"accept_divergence": args.Bools["accept_divergence"],
			"plan_code":         option(args, "plan", "starter"),
			"env_prefix":        option(args, "env_prefix", "DB"),
			"storage_mb":        nullableIntOption(args, "storage_mb"),
			"url_scheme":        option(args, "url_scheme", "mysql"),
		})
	case "disable-database":
		return printRequest(http.MethodDelete, base+"/database", nil)
	case "enable-redis":
		return printRequest(http.MethodPost, base+"/redis", map[string]any{
			"accept_divergence": args.Bools["accept_divergence"],
			"plan_code":         option(args, "plan", "starter"),
			"env_prefix":        option(args, "env_prefix", "REDIS"),
		})
	case "disable-redis":
		return printRequest(http.MethodDelete, base+"/redis", nil)
	case "enable-postgres":
		return printRequest(http.MethodPost, base+"/postgres", map[string]any{
			"accept_divergence": args.Bools["accept_divergence"],
			"plan_code":         option(args, "plan", "starter"),
			"env_prefix":        option(args, "env_prefix", "DATABASE"),
			"storage_mb":        nullableIntOption(args, "storage_mb"),
		})
	case "disable-postgres":
		return printRequest(http.MethodDelete, base+"/postgres", map[string]any{
			"delete_data":  args.Bools["delete_data"],
			"confirmation": nullableOption(args, "confirmation"),
		})
	case "enable-nats":
		return printRequest(http.MethodPost, base+"/nats", map[string]any{
			"accept_divergence": args.Bools["accept_divergence"],
			"plan_code":         option(args, "plan", "starter"),
			"env_prefix":        option(args, "env_prefix", "NATS"),
			"storage_mb":        nullableIntOption(args, "storage_mb"),
		})
	case "disable-nats":
		return printRequest(http.MethodDelete, base+"/nats", map[string]any{
			"delete_data": args.Bools["delete_data"],
		})
	default:
		return commandUsage("container", args)
	}
}

func cmdImports(action string, args parsedArgs) error {
	account := resolveAccount(args)
	app := required(args, "app")
	base := fmt.Sprintf("accounts/%s/platform/container/apps/%s/imports", account, app)
	switch action {
	case "list":
		return printRequest(http.MethodGet, base, nil)
	case "database":
		response, err := requestMultipart(http.MethodPost, base+"/database", nil, "file", required(args, "file"))
		if err != nil {
			return err
		}
		if err := printJSON(response); err != nil {
			return err
		}
		return answeredRefusal(response)
	case "files":
		response, err := requestMultipart(http.MethodPost, base+"/files", map[string]string{
			"target_path": option(args, "target_path", "/app/data"),
		}, "file", required(args, "file"))
		if err != nil {
			return err
		}
		if err := printJSON(response); err != nil {
			return err
		}
		return answeredRefusal(response)
	case "cancel":
		return printRequest(http.MethodDelete, fmt.Sprintf("%s/%s", base, required(args, "import")), nil)
	default:
		return commandUsage("container", args)
	}
}

func cmdJobs(action string, args parsedArgs) error {
	account := resolveAccount(args)
	app := required(args, "app")
	base := fmt.Sprintf("accounts/%s/platform/container/apps/%s/scheduled-jobs", account, app)
	switch action {
	case "list":
		return printRequest(http.MethodGet, base, nil)
	case "create":
		return printRequest(http.MethodPost, base, map[string]any{
			"name":               required(args, "name"),
			"schedule":           required(args, "schedule"),
			"method":             option(args, "method", "POST"),
			"path":               required(args, "path"),
			"secret_header_name": nullableOption(args, "secret_header_name"),
			"secret_source":      nullableOption(args, "secret_source"),
			"enabled":            args.Bools["enabled"],
		})
	case "run":
		job := required(args, "job")
		previous := ""
		if args.Bools["wait"] {
			// The job keeps the state of its last run until the new one is on
			// record: which run that was is read before this one starts.
			jobs, err := requestJSON(http.MethodGet, base, nil)
			if err != nil {
				return err
			}
			if refused, _ := apiRefused(jobs); refused {
				if err := printJSON(jobs); err != nil {
					return err
				}
				return answeredRefusal(jobs)
			}
			previous = strval(scheduledJob(jobs, job)["last_run_at"])
		}
		response, err := requestJSON(http.MethodPost, fmt.Sprintf("%s/%s/run", base, job), map[string]any{})
		if err != nil {
			return err
		}
		if refused, _ := apiRefused(response); refused || !args.Bools["wait"] {
			if err := printJSON(response); err != nil {
				return err
			}
			return answeredRefusal(response)
		}
		return waitForJob(base, job, previous, args, response)
	case "delete":
		job := required(args, "job")
		if err := requireYes(args, T("delete scheduled job")); err != nil {
			return err
		}
		return printRequest(http.MethodDelete, fmt.Sprintf("%s/%s", base, job), nil)
	default:
		return commandUsage("container", args)
	}
}

func cmdCompose(action string, args parsedArgs) error {
	account := resolveAccount(args)
	filePath := required(args, "file")

	const maxSize = 256 * 1024
	info, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("cannot read file %s: %w", filePath, err)
	}
	if info.Size() > maxSize {
		return fmt.Errorf("file %s exceeds 256 KB limit (%d bytes)", filePath, info.Size())
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("cannot read file %s: %w", filePath, err)
	}

	switch action {
	case "preview":
		return printRequest(http.MethodPost,
			fmt.Sprintf("accounts/%s/platform/container/compose/preview", account),
			map[string]any{"compose_yaml": string(data)},
		)
	case "apply":
		if err := requireYes(args, T("apply compose import")); err != nil {
			return err
		}
		return printRequest(http.MethodPost,
			fmt.Sprintf("accounts/%s/platform/container/compose/apply", account),
			map[string]any{"compose_yaml": string(data), "confirm": true},
		)
	default:
		return commandUsage("container", args)
	}
}

func cmdObjectStorage(args parsedArgs) error {
	if len(args.Positionals) < 2 {
		return commandUsage("object-storage", args)
	}
	resource := args.Positionals[0]
	action := args.Positionals[1]
	// Commands that live in their own file (object_storage_more.go): buckets
	// create/update/retry and access-keys list.
	if handled, err := objectStorageExtra(resource, action, args); handled {
		return err
	}
	account := resolveAccount(args)
	switch resource {
	case "buckets":
		bucketsBase := fmt.Sprintf("accounts/%s/platform/container/object-storage/buckets", account)
		switch action {
		case "list":
			return printRequest(http.MethodGet, bucketsBase, nil)
		case "usage":
			bucket := required(args, "bucket")
			return printRequest(http.MethodGet, fmt.Sprintf("%s/%s/usage", bucketsBase, bucket), nil)
		case "delete":
			bucket := required(args, "bucket")
			if err := requireYes(args, T("delete object storage bucket")); err != nil {
				return err
			}
			return printRequest(http.MethodDelete, fmt.Sprintf("%s/%s", bucketsBase, bucket), nil)
		}
	case "access-keys":
		keysBase := fmt.Sprintf("accounts/%s/platform/container/object-storage/access-keys", account)
		switch action {
		case "create":
			return printRequest(http.MethodPost, keysBase, map[string]any{
				"bucket_uuid": nullableOption(args, "bucket"),
				"name":        nullableOption(args, "name"),
			})
		case "rotate":
			key := required(args, "key")
			return printRequest(http.MethodPost, fmt.Sprintf("%s/%s/rotate", keysBase, key), map[string]any{})
		case "revoke":
			key := required(args, "key")
			if err := requireYes(args, T("revoke access key")); err != nil {
				return err
			}
			return printRequest(http.MethodDelete, fmt.Sprintf("%s/%s", keysBase, key), nil)
		}
	case "bindings":
		app := required(args, "app")
		bindingsBase := fmt.Sprintf("accounts/%s/platform/container/apps/%s/object-storage/bindings", account, app)
		switch action {
		case "create":
			return printRequest(http.MethodPost, bindingsBase, map[string]any{
				"bucket_uuid":     required(args, "bucket"),
				"access_key_uuid": nullableOption(args, "access_key"),
				"env_prefix":      option(args, "env_prefix", "S3"),
			})
		case "delete":
			binding := required(args, "binding")
			if err := requireYes(args, T("delete object storage binding")); err != nil {
				return err
			}
			return printRequest(http.MethodDelete, fmt.Sprintf("%s/%s", bindingsBase, binding), nil)
		}
	}
	return commandUsage("object-storage", args)
}

// refusedForGood reports a refusal that asking again does not change: signed
// out, not allowed, not found. A busy or failing server is asked again.
func refusedForGood(resp map[string]any) bool {
	status := httpStatusOf(resp)
	return status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests
}

func waitForApp(base string, args parsedArgs) error {
	target := option(args, "status", "running")
	timeout := intOption(args, "timeout", 300)
	interval := intOption(args, "interval", 5)
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	var last map[string]any
	for time.Now().Before(deadline) || time.Now().Equal(deadline) {
		response, err := requestJSON(http.MethodGet, base+"/status", nil)
		if err != nil {
			return err
		}
		if refusedForGood(response) {
			_ = printJSON(response)
			return answeredRefusal(response)
		}
		last = response
		current := appStatus(response)
		if current == target {
			return printJSON(map[string]any{
				"status":        true,
				"message":       "Target status reached: " + target,
				"target_status": target,
				"app_status":    current,
				"app":           response["app"],
			})
		}
		if current == "failed" || current == "deleted" {
			diagnose, _ := requestJSON(http.MethodGet, base+"/diagnose", nil)
			_ = printJSON(map[string]any{
				"status":        false,
				"message":       "App reached terminal status: " + current,
				"target_status": target,
				"app_status":    current,
				"diagnose":      diagnose,
			})
			return errExit(1)
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
	diagnose, _ := requestJSON(http.MethodGet, base+"/diagnose", nil)
	_ = printJSON(map[string]any{
		"status":        false,
		"message":       "Timed out waiting for app status.",
		"target_status": target,
		"last_response": last,
		"diagnose":      diagnose,
	})
	return errExit(1)
}

// scheduledJob finds one job in the answer of the jobs list (nil: not there).
func scheduledJob(jobs map[string]any, uuid string) map[string]any {
	for _, item := range arrayMap(jobs["scheduled_jobs"]) {
		if strval(item["uuid"]) == uuid {
			return item
		}
	}
	return nil
}

// waitForJob waits for the run just asked for: the job's last_run_at must have
// moved on from previous, or the state it shows is still the run before.
func waitForJob(base, job, previous string, args parsedArgs, first map[string]any) error {
	timeout := intOption(args, "timeout", 180)
	interval := intOption(args, "interval", 5)
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	last := first
	for time.Now().Before(deadline) || time.Now().Equal(deadline) {
		response, err := requestJSON(http.MethodGet, base, nil)
		if err != nil {
			return err
		}
		if refusedForGood(response) {
			_ = printJSON(response)
			return answeredRefusal(response)
		}
		last = response
		if item := scheduledJob(response, job); item != nil {
			ran := strval(item["last_run_at"])
			switch status := strval(item["status"]); {
			case ran == "" || ran == previous || status == "running":
			case status == "failed":
				_ = printJSON(map[string]any{"status": false, "message": "Scheduled job failed.", "scheduled_job": item})
				return errExit(1)
			default:
				return printJSON(map[string]any{
					"status":        true,
					"message":       "Scheduled job run reached a terminal API state.",
					"scheduled_job": item,
				})
			}
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
	_ = printJSON(map[string]any{"status": false, "message": "Timed out waiting for scheduled job status.", "last_response": last})
	return errExit(1)
}

func requestJSON(method, path string, payload map[string]any) (map[string]any, error) {
	return requestJSONWithHeaders(method, path, payload, nil)
}

// requestJSONWithHeaders is requestJSON plus extra request headers, e.g. the
// Accept-Language of an endpoint whose explanations are written for the reader.
func requestJSONWithHeaders(method, path string, payload map[string]any, headers map[string]string) (map[string]any, error) {
	cfg := readConfig()
	if cfg.Token == "" {
		return nil, errExitMessage(2, T("Missing token. Run: cdnctl login (opens a browser; add --password-login for email+password)"))
	}
	return requestJSONWithConfig(cfg, method, path, payload, true, headers)
}

func requestJSONPublic(cfg config, method, path string, payload map[string]any) (map[string]any, error) {
	return requestJSONWithConfig(cfg, method, path, payload, false, nil)
}

func requestJSONWithConfig(cfg config, method, path string, payload map[string]any, auth bool, headers map[string]string) (map[string]any, error) {
	var body io.Reader
	if method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut || method == http.MethodDelete {
		data, err := json.Marshal(payloadOrEmpty(payload))
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, endpoint(cfg, path), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if auth {
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return doRequest(req)
}

func requestMultipart(method, path string, fields map[string]string, fileField, filePath string) (map[string]any, error) {
	return requestMultipartTimeout(method, path, fields, fileField, filePath, 120*time.Second)
}

// requestMultipartTimeout is requestMultipart with a caller-chosen total
// timeout: a 32 MiB upload part needs longer than 120 s on a slow uplink.
func requestMultipartTimeout(method, path string, fields map[string]string, fileField, filePath string, timeout time.Duration) (map[string]any, error) {
	cfg := readConfig()
	if cfg.Token == "" {
		return nil, errExitMessage(2, T("Missing token. Run: cdnctl login (opens a browser; add --password-login for email+password)"))
	}
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			return nil, err
		}
	}
	part, err := writer.CreateFormFile(fileField, filepath.Base(filePath))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(part, file); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}

	req, err := http.NewRequest(method, endpoint(cfg, path), &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return doRequestTimeout(req, timeout)
}

func doRequest(req *http.Request) (map[string]any, error) {
	return doRequestTimeout(req, 120*time.Second)
}

func doRequestTimeout(req *http.Request, timeout time.Duration) (map[string]any, error) {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return map[string]any{"status": false, "http_status": 0, "error": err.Error()}, nil
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		decoded = map[string]any{"raw_body": string(data)}
	}
	decoded["_http_status"] = resp.StatusCode
	return decoded, nil
}

// printRequest sends one request and prints the API's answer as JSON. The
// answer is printed whatever it says; the exit code then tells a script whether
// the API did what was asked: 1 when it refused (apiRefused in registry.go: an
// HTTP status of 400 or more, a request that never arrived, or a body status of
// error, false, fail, failed, warning or confirm), 0 otherwise. Before this rule it
// returned 0 for every answer, so `cdnctl purge ... && deploy` went on after a
// refused purge.
func printRequest(method, path string, payload map[string]any) error {
	response, err := requestJSON(method, path, payload)
	if err != nil {
		return err
	}
	if err := printJSON(response); err != nil {
		return err
	}
	return answeredRefusal(response)
}

// answeredRefusal is the exit of a command that has printed the API's answer:
// 0 unless the API refused. The answer holds the reason; only an ended session
// needs a word on stderr, because the API's text does not say what to do.
func answeredRefusal(response map[string]any) error {
	refused, reason := apiRefused(response)
	switch {
	case !refused:
		return nil
	case sessionEnded(response):
		return errExitMessage(1, reason)
	}
	return errExit(1)
}

// marshalIndentNoHTMLEscape renders JSON for a terminal, not a browser. The
// default encoder escapes &, < and > into \u0026-style sequences, which turned
// a copy-pasteable hint ("brew update && brew upgrade cdnctl") into something
// nobody can read or paste. Nothing we print is interpolated into HTML.
func marshalIndentNoHTMLEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func printJSON(payload map[string]any) error {
	jsonAnswered = true
	data, err := marshalIndentNoHTMLEscape(payload)
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func readConfig() config {
	cfg := config{Endpoint: "https://cdn.com.tr"}
	if value := os.Getenv("CDN_ENDPOINT"); value != "" {
		cfg.Endpoint = value
	} else if value := os.Getenv("CDNCTL_ENDPOINT"); value != "" {
		cfg.Endpoint = value
	}
	if value := os.Getenv("CDN_ACCESS_TOKEN"); value != "" {
		cfg.Token = value
	} else if value := os.Getenv("CDNCTL_TOKEN"); value != "" {
		cfg.Token = value
	}
	if value := os.Getenv("CDN_ACCOUNT"); value != "" {
		cfg.Account = value
	}
	for _, path := range []string{configPath(), legacyConfigPath()} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var fileCfg config
		if json.Unmarshal(data, &fileCfg) == nil {
			if cfg.Endpoint == "https://cdn.com.tr" && fileCfg.Endpoint != "" {
				cfg.Endpoint = fileCfg.Endpoint
			}
			if cfg.Token == "" && fileCfg.Token != "" {
				cfg.Token = fileCfg.Token
			}
			if cfg.Account == "" && fileCfg.Account != "" {
				cfg.Account = fileCfg.Account
			}
			if cfg.Email == "" && fileCfg.Email != "" {
				cfg.Email = fileCfg.Email
			}
			if cfg.Lang == "" && fileCfg.Lang != "" {
				cfg.Lang = fileCfg.Lang
			}
		}
	}
	return cfg
}

func writeConfig(cfg config) error {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := marshalIndentNoHTMLEscape(cfg)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return nil
}

func configPath() string {
	return filepath.Join(homeDir(), ".cdn", "config.json")
}

func legacyConfigPath() string {
	return filepath.Join(homeDir(), ".cdnctl", "config.json")
}

func homeDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	if home := os.Getenv("HOME"); home != "" {
		return home
	}
	wd, _ := os.Getwd()
	return wd
}

func endpoint(cfg config, path string) string {
	p := strings.TrimLeft(path, "/")
	// Deploy-only token (cdnctl_…) yalnız /deploy-token yüzeyinde geçerlidir; aynı
	// komutlar tam-yetkili oturumla da çalışsın diye yönlendirme burada, şeffafça
	// yapılır. Kapsam dışı bir accounts/ ucu token'la 404 döner — bilerek: token
	// deploy dışında hiçbir şeye uzanamaz.
	// ACME-only token (cdnctl_acme_…, `cdnctl acme-token create`): only the /acme-token
	// surface, the _acme-challenge records of the account's zones.
	if strings.HasPrefix(cfg.Token, acmeTokenPrefix) && strings.HasPrefix(p, "accounts/") {
		p = "acme-token/" + p
	} else if strings.HasPrefix(cfg.Token, "cdnctl_") && strings.HasPrefix(p, "accounts/") {
		p = "deploy-token/" + p
	}
	return strings.TrimRight(cfg.Endpoint, "/") + "/api/" + p
}

// exitProcess ends the program from the few helpers that do so in the middle of
// a command (required, resolveAccount, intOption). A test replaces it to see
// such an ending instead of dying with it.
var exitProcess = os.Exit

func required(args parsedArgs, key string) string {
	value := option(args, key, "")
	if value == "" || value == "true" {
		fmt.Fprintf(os.Stderr, T("Missing required --%s.")+"\n", strings.ReplaceAll(key, "_", "-"))
		exitProcess(2)
	}
	return value
}

// requiredOrPrompt returns the flag value when provided; otherwise, on an
// interactive terminal, it prompts for the value (hiding secret input) so a
// password never has to appear on the command line — where it would leak into
// shell history and the process list. In non-interactive runs (pipes, cron) it
// falls back to required()'s hard error, so scripts fail loudly instead of
// hanging on a prompt nobody can answer.
func requiredOrPrompt(args parsedArgs, key, label string, hidden bool) string {
	if value := option(args, key, ""); value != "" && value != "true" {
		return value
	}
	if value, ok := promptValue(label, hidden); ok && value != "" {
		return value
	}
	return required(args, key)
}

// promptValue reads a single line from the controlling terminal. It opens
// /dev/tty directly so it still works when stdin is redirected, and for hidden
// input it disables terminal echo via stty (best effort). The bool is false
// when no interactive terminal is available (e.g. piped or cron runs), so the
// caller can fall back to a hard error rather than block.
func promptValue(label string, hidden bool) (string, bool) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", false
	}
	defer tty.Close()

	fmt.Fprintf(os.Stderr, "%s: ", label)

	restore := func() {}
	if hidden && runtime.GOOS != "windows" {
		if err := runStty(tty, "-echo"); err == nil {
			restore = func() {
				_ = runStty(tty, "echo")
				fmt.Fprintln(os.Stderr)
			}
		}
	}

	line, _ := bufio.NewReader(tty).ReadString('\n')
	restore()

	return strings.TrimRight(line, "\r\n"), true
}

// runStty toggles terminal echo on the given tty. Non-fatal by design: if stty
// is unavailable the prompt just echoes the input instead of hiding it.
func runStty(tty *os.File, arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = tty
	cmd.Stdout = tty
	return cmd.Run()
}

// resolveAccount returns the account UUID for an account-scoped command.
// Precedence: an explicit --account flag, then the saved default account
// (set once via `cdnctl accounts use <uuid>`). When the saved default is used
// it prints a short note to stderr so the user knows which account was picked.
// If neither is available it exits with guidance.
// resolveAccountE is the error-returning form (used by commands that already
// return errors, e.g. cp, so a missing account is a normal error, not a hard
// exit that would abort tests).
func resolveAccountE(args parsedArgs) (string, error) {
	value, given, err := accountFlag(args)
	if err != nil {
		return "", err
	}
	if given {
		return value, nil
	}
	if account := readConfig().Account; account != "" {
		if err := checkAccountID(account); err != nil {
			return "", err
		}
		fmt.Fprintf(os.Stderr, T("(using saved account %s)")+"\n", account)
		return account, nil
	}
	return "", errExitMessage(2, T("No account selected. Pass --account <uuid>, or pick one once with: cdnctl accounts use <uuid>"))
}

// accountFlag reads --account. A flag that is there without a value is an
// error, not the saved account: `--account "$ACCOUNT"` with an empty variable
// must not act on another account.
func accountFlag(args parsedArgs) (value string, given bool, err error) {
	raw, given := args.Options["account"]
	if !given {
		return "", false, nil
	}
	value = strings.TrimSpace(raw)
	if value == "" || value == "true" {
		return "", true, errExitMessage(2, T("--account needs a value: the account's UUID. Leave the flag out to use the saved account. Nothing was sent."))
	}
	return value, true, checkAccountID(value)
}

func resolveAccount(args parsedArgs) string {
	account, err := resolveAccountE(args)
	if err != nil {
		if exit, ok := isExitError(err); ok {
			if exit.message != "" {
				fmt.Fprintln(os.Stderr, exit.message)
			}
			exitProcess(exit.code)
		}
		fmt.Fprintln(os.Stderr, err.Error())
		exitProcess(2)
	}
	return account
}

func option(args parsedArgs, key, fallback string) string {
	if value, ok := args.Options[key]; ok {
		return value
	}
	return fallback
}

func nullableOption(args parsedArgs, key string) any {
	if value, ok := args.Options[key]; ok && value != "" {
		return value
	}
	return nil
}

func nullableIntOption(args parsedArgs, key string) any {
	value, ok := args.Options[key]
	if !ok || value == "" {
		return nil
	}
	i, err := strconv.Atoi(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, T("--%s must be a whole number")+"\n", strings.ReplaceAll(key, "_", "-"))
		exitProcess(2)
	}
	return i
}

func intOption(args parsedArgs, key string, fallback int) int {
	value, ok := args.Options[key]
	if !ok || value == "" {
		return fallback
	}
	i, err := strconv.Atoi(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, T("--%s must be a whole number")+"\n", strings.ReplaceAll(key, "_", "-"))
		exitProcess(2)
	}
	return i
}

func jsonMapOption(args parsedArgs, key string, nullable bool) (map[string]any, error) {
	value, ok := args.Options[key]
	if !ok || value == "" {
		if nullable {
			return nil, nil
		}
		return map[string]any{}, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(value), &decoded); err != nil {
		return nil, fmt.Errorf("--%s must be a JSON object: %w", strings.ReplaceAll(key, "_", "-"), err)
	}
	return decoded, nil
}

// hostnamePattern accepts a DNS hostname (labels of letters, digits and inner
// hyphens, at least one dot). It is a syntax check only, done before the call so
// a typo never reaches the platform as a "domain".
var hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// domains collects every --domain: the flag may repeat, and each value may hold
// several names separated by commas or spaces ("--domain example.com,www.example.com").
// Before this, only the last --domain was sent and a comma list went through as one
// invalid name (2026-10-24).
func domains(args parsedArgs) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, value := range args.Multi["domain"] {
		for _, name := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
			if name == "" || name == "true" {
				continue
			}
			if !hostnamePattern.MatchString(name) || len(name) > 253 {
				return nil, fmt.Errorf(T("--domain: %q is not a valid hostname"), name)
			}
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out, nil
}

func emptyToNil(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// requireYes returns an errExit(2) error if --yes was not supplied.  Use this
// before any destructive (delete / revoke) API call so the user must opt in
// explicitly.  Callers must propagate the returned error immediately. what is
// already translated: T("delete a certificate").
func requireYes(args parsedArgs, what string) error {
	if !args.Bools["yes"] {
		fmt.Fprintf(os.Stderr, T("Refusing to %s without --yes. This operation is destructive; re-run with --yes to confirm.")+"\n", what)
		return errExit(2)
	}
	return nil
}

func payloadOrEmpty(payload map[string]any) map[string]any {
	if payload == nil {
		return map[string]any{}
	}
	return payload
}

func firstString(payload map[string]any, keys ...string) string {
	fallback := ""
	if len(keys) > 0 {
		fallback = keys[len(keys)-1]
		keys = keys[:len(keys)-1]
	}
	for _, key := range keys {
		if value, ok := payload[key].(string); ok && value != "" {
			return value
		}
	}
	return fallback
}

func appStatus(response map[string]any) string {
	if app, ok := response["app"].(map[string]any); ok {
		if status, ok := app["status"].(string); ok {
			return status
		}
	}
	if status, ok := response["status"].(string); ok {
		return status
	}
	return ""
}

func arrayMap(value any) []map[string]any {
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if mapped, ok := item.(map[string]any); ok {
			out = append(out, mapped)
		}
	}
	return out
}

type exitError struct {
	code    int
	message string
	// answer is the API's refusal behind the message, for a caller that asked
	// for JSON (runChecked).
	answer map[string]any
}

func (e exitError) Error() string {
	return e.message
}

func errExit(code int) error {
	return exitError{code: code}
}

func errExitMessage(code int, message string) error {
	return exitError{code: code, message: message}
}

// errExitAnswer is errExitMessage for a refusal of the API that has not been
// printed: runChecked prints the answer when JSON was asked for.
func errExitAnswer(code int, message string, answer map[string]any) error {
	return exitError{code: code, message: message, answer: answer}
}

func isExitError(err error) (exitError, bool) {
	var target exitError
	ok := errors.As(err, &target)
	return target, ok
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
