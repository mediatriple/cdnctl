package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Strict flag parsing. parseArgs accepts any --word, so a flag a command does not
// have was read, stored and never looked at: `cdnctl deploy --dry-run` archived and
// uploaded the source, because "--dry-run" meant nothing to deploy and nothing said
// so. checkFlags runs in run() before the command does anything (no request, no
// file written, no prompt) and refuses a flag the command does not read.
//
// The table is per top-level command and holds the union over its subcommands (a
// finer table would have to track every `container ...` action by hand). Keys are
// normalized the way parseArgs stores them: dashes become underscores.
//
// sync is not listed: it parses its own flags strictly (parseSyncArgs). waf is checked
// on its own parse (parseArgsWithSwitches), see run().

// commonFlags are read for every command: --lang in run(), --help before dispatch.
var commonFlags = []string{"lang", "help"}

// containerFlags covers `container` and `object-storage`.
var containerFlags = []string{
	"account", "app", "name", "image", "tag", "port", "replicas", "domain", "state",
	"healthcheck", "healthcheck_type", "metrics_port", "metrics_path",
	"registry_credential", "registry_url", "username", "password", "credential",
	"persistent_mount_path", "persistent_storage_gb",
	"env", "env_json", "unset_env", "secret", "unset_secret", "secrets_json", "replace_env",
	"revision", "data_strategy", "no_wait", "timeout", "json", "wait", "interval", "status",
	"previous", "tail", "yes", "force", "file", "target_path", "import",
	"accept_divergence", "url_scheme", "env_prefix", "plan", "storage_mb",
	"delete_data", "confirmation", "enabled",
	"job", "schedule", "method", "path", "secret_header_name", "secret_source",
	"bucket", "key", "access_key", "binding", "visibility",
}

var commandFlags = map[string][]string{
	"configure":      {"endpoint", "token"},
	"login":          {"endpoint", "email", "password", "password_login"},
	"logout":         {},
	"whoami":         {},
	"status":         {},
	"mcp":            {},
	"update":         {"check", "yes", "version", "bin_dir", "allow_downgrade", "base_url"},
	"accounts":       {},
	"cp":             {"account", "recursive", "force"},
	"files":          {"account", "file", "target_path", "force", "path", "out", "yes"},
	"push":           {"account", "file", "target_path", "force", "path", "out", "yes"},
	"purge":          {"account", "path", "paths", "type", "save", "yes"},
	"packages":       {"owned", "format"},
	"cdn":            {"account", "file"},
	"logs":           {"account", "day", "format", "out", "cache", "cache_dir", "count", "country", "from", "to", "host", "ip", "method", "path", "status", "text"},
	"init":           {"account", "dir", "json", "dry_run", "method", "no_agent_bridge", "wait"},
	"check":          {"dir", "json"},
	"deploy":         {"account", "dir", "name", "dockerfile", "app", "skip_checks", "yes", "healthcheck", "healthcheck_type", "no_healthcheck", "no_wait", "timeout", "json"},
	"waf":            {"account", "range", "format", "rule", "path", "prefix", "field", "dry_run", "yes"},
	"deploy-token":   {"account", "name", "id"},
	"acme":           {"account", "domain", "wildcard", "email", "timeout", "verbose"},
	"acme-token":     {"account", "name", "id"},
	"cert":           {"account", "domain", "wildcard", "id", "out_dir", "reload", "print_cron", "json"},
	"container":      containerFlags,
	"object-storage": containerFlags,
}

// shortFlags are the single-dash switches a command reads from its positionals.
var shortFlags = map[string][]string{
	"cp": {"-r", "-R"},
}

var shortFlagLike = regexp.MustCompile(`^-[A-Za-z][A-Za-z0-9-]*$`)

// checkFlags returns an error (exit 2) naming the first flag the command does not
// have, with the closest valid flags. nil when every flag is known, or when the
// command parses its own flags.
func checkFlags(command string, args parsedArgs) error {
	allowed, ok := commandFlags[command]
	if !ok {
		return nil
	}
	valid := map[string]bool{}
	for _, key := range append(append([]string{}, allowed...), commonFlags...) {
		valid[key] = true
	}

	if valid["json"] || valid["format"] || containsString(jsonAlways, command) {
		for _, key := range jsonFlags {
			valid[key] = true
		}
	}

	var unknown []string
	for key := range args.Options {
		// "--" alone is a separator, not a flag.
		if key == "" || valid[key] {
			continue
		}
		unknown = append(unknown, "--"+strings.ReplaceAll(key, "_", "-"))
	}
	for _, p := range args.Positionals {
		if shortFlagLike.MatchString(p) && p != "-h" && !containsString(shortFlags[command], p) {
			unknown = append(unknown, p)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	bad := unknown[0]

	names := make([]string, 0, len(valid))
	for key := range valid {
		if !containsString(commonFlags, key) {
			names = append(names, "--"+strings.ReplaceAll(key, "_", "-"))
		}
	}
	sort.Strings(names)

	var b strings.Builder
	fmt.Fprintf(&b, T("cdnctl %s: unknown flag %s. Nothing was run."), command, bad)
	if near := closestFlags(bad, names); len(near) > 0 {
		b.WriteString("\n" + fmt.Sprintf(T("Did you mean: %s"), strings.Join(near, ", ")))
	}
	if len(names) > 0 {
		b.WriteString("\n" + fmt.Sprintf(T("Flags for cdnctl %s: %s"), command, strings.Join(names, " ")))
	} else {
		b.WriteString("\n" + fmt.Sprintf(T("cdnctl %s takes no flags."), command))
	}
	b.WriteString("\n" + fmt.Sprintf(T("Usage: cdnctl %s --help"), command))
	return errExitMessage(2, b.String())
}

// closestFlags returns up to three valid flags near bad: a shared prefix or a small
// edit distance.
func closestFlags(bad string, names []string) []string {
	bare := strings.ToLower(strings.TrimLeft(bad, "-"))
	type scored struct {
		name string
		dist int
	}
	var found []scored
	for _, name := range names {
		cand := strings.TrimLeft(name, "-")
		d := editDistance(bare, cand)
		limit := 2
		if len(bare) >= 7 {
			limit = 3
		}
		if d <= limit || (len(bare) >= 3 && (strings.HasPrefix(cand, bare) || strings.HasPrefix(bare, cand))) {
			found = append(found, scored{name, d})
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].dist < found[j].dist })
	var out []string
	for i := 0; i < len(found) && i < 3; i++ {
		out = append(out, found[i].name)
	}
	return out
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}
