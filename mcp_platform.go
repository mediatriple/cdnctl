package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// The MCP tools of package "platform": the first batch for commands that
// existed before the registry (whoami, purge, waf, logs, rules, cert, container
// apps, add-ons, jobs, buckets, files) and one tool per new command of this
// package that an assistant may run.
//
// Every tool is a command line: the handler checks its arguments, builds the
// words a person would type and runs them through run(), so a tool and its
// command cannot drift apart. The result is mcpRun's: succeeded, output (the
// command's JSON, decoded), messages (what it said on stderr) and, on failure,
// error and exit_code with isError set.
//
// The round's line: every read is a tool; a write needs "confirm": true or
// previews by default ("dry_run", true unless the call says false). Never a
// tool: account delete or pause, database restore, WAF off, team changes, and
// anything that answers with a secret (token create, access key create or
// rotate, password reset).

// platformTool describes one tool.
type platformTool struct {
	name  string
	about string
	// props are the tool's arguments besides account and confirm.
	props map[string]any
	// required lists the arguments a call must carry.
	required []string
	// noAccount is set for a tool that is not about one account.
	noAccount bool
	// confirm, when set, makes the tool a write: it names what would happen
	// (the sentence continues "this would ...") and the call needs confirm: true.
	confirm func(args map[string]any) string
	// line builds the command line. account is "" for a noAccount tool.
	line func(args map[string]any, account string) ([]string, *rpcError)
	// after, when set, changes the answer before it is sent.
	after func(answer any) any
}

func mcpProp(kind, description string) map[string]any {
	return map[string]any{"type": kind, "description": description}
}

func mcpEnum(description string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": description, "enum": values}
}

var mcpAccountProp = mcpProp("string", "Account UUID (default: the saved account; accounts_list shows them)")

func mcpInvalid(format string, values ...any) *rpcError {
	return &rpcError{Code: -32602, Message: fmt.Sprintf(format, values...)}
}

// mcpWord reads an argument that becomes a word of the command line: it must
// be there and must not look like a flag.
func mcpWord(args map[string]any, key string) (string, *rpcError) {
	value := mcpString(args, key)
	if value == "" {
		return "", mcpInvalid("%s is required", key)
	}
	if strings.HasPrefix(value, "-") {
		return "", mcpInvalid("%s must not start with a dash", key)
	}
	return value, nil
}

// mcpFlag appends --flag=value when the argument is a non-empty string or a number.
func mcpFlag(line []string, args map[string]any, key, flag string) []string {
	switch value := args[key].(type) {
	case string:
		if strings.TrimSpace(value) != "" {
			line = append(line, "--"+flag+"="+strings.TrimSpace(value))
		}
	case float64:
		line = append(line, "--"+flag+"="+strconv.FormatFloat(value, 'f', -1, 64))
	}
	return line
}

// mcpSwitch appends a bare --flag when the boolean argument is true.
func mcpSwitch(line []string, args map[string]any, key, flag string) []string {
	if mcpBool(args, key, false) {
		line = append(line, "--"+flag)
	}
	return line
}

// mcpStrings reads an argument that is a list of strings (a single string
// counts as a list of one).
func mcpStrings(args map[string]any, key string) []string {
	var out []string
	switch value := args[key].(type) {
	case string:
		if strings.TrimSpace(value) != "" {
			out = append(out, strings.TrimSpace(value))
		}
	case []any:
		for _, item := range value {
			if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
				out = append(out, strings.TrimSpace(text))
			}
		}
	}
	return out
}

// mcpRunLine runs a command line inside the MCP server. stdin is the protocol
// stream there: a command must never read it, so it gets an empty one.
func mcpRunLine(line []string) (any, *rpcError) {
	return mcpRun(func() error {
		if empty, closed, err := os.Pipe(); err == nil {
			closed.Close() // a read answers "end of input" at once
			previous := os.Stdin
			os.Stdin = empty
			defer func() {
				os.Stdin = previous
				empty.Close()
			}()
		}
		return run(line)
	})
}

// registerPlatformTool turns a description into a registered tool: the schema,
// the argument checks every tool shares, the confirmation, the command line.
func registerPlatformTool(tool platformTool) {
	props := map[string]any{}
	for key, prop := range tool.props {
		props[key] = prop
	}
	if !tool.noAccount {
		props["account"] = mcpAccountProp
	}
	description := tool.about
	if tool.confirm != nil {
		props["confirm"] = mcpConfirmProperty()
		description += " Changes something: needs \"confirm\": true."
	}
	required := append([]string{}, tool.required...)
	sort.Strings(required)
	registerMcpTool(mcpTool{Name: tool.name, Description: description, InputSchema: objSchema(props, required...)},
		func(args map[string]any) (any, *rpcError) {
			for _, key := range tool.required {
				if value, present := args[key]; !present || value == nil || value == "" {
					return nil, mcpInvalid("%s is required", key)
				}
			}
			account := ""
			if !tool.noAccount {
				var rerr *rpcError
				if account, rerr = mcpAccountArg(args); rerr != nil {
					return nil, rerr
				}
				if strings.HasPrefix(account, "-") {
					return nil, mcpInvalid("account must not start with a dash")
				}
			}
			line, rerr := tool.line(args, account)
			if rerr != nil {
				return nil, rerr
			}
			if tool.confirm != nil {
				if rerr := mcpConfirm(args, tool.confirm(args)); rerr != nil {
					return nil, rerr
				}
			}
			answer, rerr := mcpRunLine(line)
			if tool.after != nil {
				answer = tool.after(answer)
			}
			return answer, rerr
		})
}

// mcpAppLine is the line of a tool that is one `container apps <verb>` call on --app.
func mcpAppLine(words ...string) func(map[string]any, string) ([]string, *rpcError) {
	return func(args map[string]any, account string) ([]string, *rpcError) {
		app, rerr := mcpWord(args, "app")
		if rerr != nil {
			return nil, rerr
		}
		return append(append([]string{}, words...), "--account="+account, "--app="+app), nil
	}
}

var mcpAppProp = mcpProp("string", "App UUID (apps_list shows them)")

func init() {
	say := func(text string) func(map[string]any) string {
		return func(map[string]any) string { return text }
	}

	// ---- who and what ----
	registerPlatformTool(platformTool{
		name: "whoami", about: "The endpoint, the signed-in user and the saved default account. Read-only.",
		noAccount: true,
		line:      func(map[string]any, string) ([]string, *rpcError) { return []string{"whoami"}, nil },
	})
	registerPlatformTool(platformTool{
		name: "accounts_list", about: "Every account the user can reach, with uuid, domain and type. Read-only. The uuid is the \"account\" argument of the other tools.",
		noAccount: true,
		line:      func(map[string]any, string) ([]string, *rpcError) { return []string{"accounts", "list"}, nil },
	})
	registerPlatformTool(platformTool{
		name: "packages_list", about: "Paid packages that are not attached to an account yet. Read-only.",
		noAccount: true,
		line: func(map[string]any, string) ([]string, *rpcError) {
			return []string{"packages", "list", "--format=json"}, nil
		},
	})

	// ---- cache ----
	registerPlatformTool(platformTool{
		name: "purge_paths", about: "Remove paths from the edge cache of an account.",
		props: map[string]any{
			"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Paths to purge, each starting with / (for example /assets/app.css)"},
			"type":  mcpEnum("exact: just that URL (default); prefix: the path and everything under it; variants: every stored variant of the cache key", "exact", "prefix", "variants"),
		},
		required: []string{"paths"},
		confirm: func(args map[string]any) string {
			return "purge " + strings.Join(mcpStrings(args, "paths"), ", ") + " from the cache"
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			paths := mcpStrings(args, "paths")
			if len(paths) == 0 {
				return nil, mcpInvalid("paths is required: a list of paths such as [\"/assets/app.css\"]")
			}
			line := []string{"purge", "--account=" + account}
			for _, path := range paths {
				line = append(line, "--path="+path)
			}
			return mcpFlag(line, args, "type", "type"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "purge_all", about: "Empty the whole edge cache of an account. Every visitor then waits for the origin until the cache fills again.",
		confirm: say("purge the entire cache of the account"),
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"purge", "all", "--account=" + account, "--yes"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "purge_all_status", about: "How the last whole-cache purge of an account is going. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"purge", "all", "status", "--account=" + account}, nil
		},
	})

	// ---- firewall ----
	registerPlatformTool(platformTool{
		name: "waf_logs", about: "What the firewall matched in a window: rules, countries, client IPs, status codes. Read-only.",
		props: map[string]any{"range": mcpEnum("Window (default 1h)", "1h", "1d", "7d", "30d")},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"waf", "logs", "--account=" + account, "--format=json"}, args, "range", "range"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "waf_event_show", about: "One blocked request in detail, by the Reference ID of its block page (all 32 characters or the first 12). Last 30 days. Read-only.",
		props:    map[string]any{"ref": mcpProp("string", "Reference ID from the block page")},
		required: []string{"ref"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			ref, rerr := mcpWord(args, "ref")
			if rerr != nil {
				return nil, rerr
			}
			return []string{"waf", "show", ref, "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "waf_insights", about: "What keeps being blocked: the last 7 days grouped by rule, path and field, with the newest block's Reference ID. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"waf", "insights", "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "waf_exempt", about: "Add the firewall exception for one blocked request (the rule it matched, on that path, for that field). Previews by default: with dry_run true (the default) nothing is added and the answer says what the exception would cover; the real exception needs \"dry_run\": false and \"confirm\": true. An exception for the whole site is not added from here.",
		props: map[string]any{
			"ref":        mcpProp("string", "Reference ID of the blocked request"),
			"rule":       mcpProp("string", "Rule ID, when the request matched several"),
			"path":       mcpProp("string", "Another path than the blocked one"),
			"prefix":     mcpProp("boolean", "Cover everything under the path too"),
			"field":      mcpProp("string", "One request field such as ARGS:content"),
			"all_fields": mcpProp("boolean", "Every field of the path instead of the one that matched"),
			"dry_run":    mcpProp("boolean", "Default true: preview only. Set false (with confirm) to add the exception."),
			"confirm":    mcpConfirmProperty(),
		},
		required: []string{"ref"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			ref, rerr := mcpWord(args, "ref")
			if rerr != nil {
				return nil, rerr
			}
			if strings.Trim(mcpString(args, "path"), "/") == "" && mcpString(args, "path") != "" && mcpBool(args, "prefix", false) {
				return nil, mcpInvalid("An exception for the whole site is not added from here (path / with prefix). Name the path, or have the user run cdnctl waf exempt.")
			}
			if !mcpBool(args, "dry_run", true) {
				if rerr := mcpConfirm(args, "stop a WAF rule from applying to requests like "+ref+" of account "+account); rerr != nil {
					return nil, rerr
				}
			}
			line := []string{"waf", "exempt", ref, "--account=" + account, "--format=json"}
			line = mcpFlag(line, args, "rule", "rule")
			line = mcpFlag(line, args, "path", "path")
			line = mcpFlag(line, args, "field", "field")
			if mcpBool(args, "all_fields", false) {
				line = append(line, "--field=")
			}
			line = mcpSwitch(line, args, "prefix", "prefix")
			if mcpBool(args, "dry_run", true) {
				line = append(line, "--dry-run")
			}
			return line, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "waf_exclusions_list", about: "The account's firewall exceptions. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"waf", "exclusions", "list", "--account=" + account, "--format=json"}, nil
		},
	})

	// ---- access logs ----
	registerPlatformTool(platformTool{
		name: "logs_status", about: "Whether access-log delivery is on for the account, and how long logs are kept. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"logs", "status", "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "logs_grep", about: "Search the delivered edge access logs in a time window. Downloads the 5-minute files that overlap the window into a local cache folder, then filters. Without count it answers the matching lines as text, one JSON object per line: keep the window short. Read-only on the account.",
		props: map[string]any{
			"from":      mcpProp("string", "Start, e.g. 2026-09-25T14:00 or 14:00 (no zone = this computer's local time)"),
			"to":        mcpProp("string", "End (default: now)"),
			"ip":        mcpProp("string", "Client address or CIDR"),
			"status":    mcpProp("string", "Status codes, e.g. 404 or 5xx,403"),
			"host":      mcpProp("string", "Hostname"),
			"path":      mcpProp("string", "Text the path contains"),
			"method":    mcpProp("string", "HTTP method"),
			"cache":     mcpProp("string", "Cache status, e.g. HIT or MISS"),
			"country":   mcpProp("string", "Two-letter country code"),
			"text":      mcpProp("string", "Text anywhere in the line"),
			"count":     mcpProp("boolean", "Answer only how many lines match"),
			"cache_dir": mcpProp("string", "Folder for the downloaded files (default cdntr-logs in the working directory)"),
		},
		required: []string{"from"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line := []string{"logs", "grep", "--account=" + account, "--format=json"}
			for _, key := range []string{"from", "to", "ip", "status", "host", "path", "method", "cache", "country", "text"} {
				line = mcpFlag(line, args, key, key)
			}
			line = mcpFlag(line, args, "cache_dir", "cache-dir")
			return mcpSwitch(line, args, "count", "count"), nil
		},
	})

	// ---- delivery rules and certificates ----
	registerPlatformTool(platformTool{
		name: "rules_list", about: "List the account's delivery rules (cache, headers, origin and protection by domain and path): id, server_domain_names, path_regex, type and the stored settings. A rule's signed-URL secret and the values of the headers it sends to the origin read \"(set)\". One rule in the form rule_save takes: rule_show. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"cdn", "advanced-rules", "list", "--account=" + account, "--format=json"}, nil
		},
		after: mcpMaskRules,
	})
	registerPlatformTool(platformTool{
		name: "cert_list", about: "The account's origin server certificates: names, status, expiry, last download. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"cert", "list", "--account=" + account, "--json"}, nil
		},
	})

	// ---- container apps ----
	registerPlatformTool(platformTool{
		name: "app_logs", about: "The last log lines of a container app. Read-only.",
		props: map[string]any{
			"app":      mcpAppProp,
			"tail":     mcpProp("integer", "How many lines (default 100)"),
			"previous": mcpProp("boolean", "The container that ran before the last restart"),
		},
		required: []string{"app"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line, rerr := mcpAppLine("container", "apps", "logs")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			line = append(line, "--tail="+strconv.Itoa(mcpInt(args, "tail", 100)))
			return mcpSwitch(line, args, "previous", "previous"), nil
		},
	})
	for _, read := range []struct{ name, verb, about string }{
		{"app_status", "status", "State of a container app with its pods and current revision. Read-only."},
		{"app_diagnose", "diagnose", "Findings and next actions for a container app that does not come up. Read-only."},
		{"app_operations", "operations", "The recent operations of a container app (deploys, restarts, scaling) and how each ended. Read-only."},
	} {
		registerPlatformTool(platformTool{
			name: read.name, about: read.about,
			props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
			line: mcpAppLine("container", "apps", read.verb),
		})
	}
	registerPlatformTool(platformTool{
		name: "app_restart", about: "Restart a container app: its copies are replaced one after the other.",
		props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
		confirm: func(args map[string]any) string { return "restart app " + mcpString(args, "app") },
		line:    mcpAppLine("container", "apps", "restart"),
	})
	registerPlatformTool(platformTool{
		name: "app_scale", about: "Set how many copies of a container app run. 0 stops it.",
		props:    map[string]any{"app": mcpAppProp, "replicas": mcpProp("integer", "Copies to run, 0 to 10")},
		required: []string{"app", "replicas"},
		confirm: func(args map[string]any) string {
			return fmt.Sprintf("scale app %s to %d copies", mcpString(args, "app"), mcpInt(args, "replicas", -1))
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			replicas := mcpInt(args, "replicas", -1)
			if replicas < 0 {
				return nil, mcpInvalid("replicas must be a whole number, 0 or more")
			}
			line, rerr := mcpAppLine("container", "apps", "scale")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			return append(line, "--replicas="+strconv.Itoa(replicas)), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "app_rollback", about: "Put a container app back on an earlier revision (app_show lists the revisions).",
		props:    map[string]any{"app": mcpAppProp, "revision": mcpProp("string", "Revision UUID")},
		required: []string{"app", "revision"},
		confirm: func(args map[string]any) string {
			return "roll app " + mcpString(args, "app") + " back to revision " + mcpString(args, "revision")
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			revision, rerr := mcpWord(args, "revision")
			if rerr != nil {
				return nil, rerr
			}
			line, rerr := mcpAppLine("container", "apps", "rollback")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			return append(line, "--revision="+revision), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "addons_list", about: "The managed add-ons of a container app (database, cache, queue) and their state. Read-only.",
		props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
		line: mcpAppLine("container", "addons", "list"),
	})
	registerPlatformTool(platformTool{
		name: "addon_enable", about: "Enable a managed add-on for a container app. When it becomes active, a few minutes later, a running app is deployed again on its own with the connection variables; an app that was never deployed or is stopped gets them with its next deploy.",
		props: map[string]any{
			"app":               mcpAppProp,
			"type":              mcpEnum("postgres, redis, database (MySQL) or nats", "postgres", "redis", "database", "nats"),
			"env_prefix":        mcpProp("string", "Prefix of the variables the app gets (default DATABASE, REDIS, DB, NATS)"),
			"storage_mb":        mcpProp("integer", "Disk of the add-on in MB (postgres, database, nats)"),
			"url_scheme":        mcpProp("string", "database only: mysql, mysql+pymysql or mysql+mysqlconnector"),
			"accept_divergence": mcpProp("boolean", "Needed on a test copy that shares production's data: its data then differs from production"),
		},
		required: []string{"app", "type"},
		confirm: func(args map[string]any) string {
			return "enable the " + mcpString(args, "type") + " add-on of app " + mcpString(args, "app")
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			kind := mcpString(args, "type")
			if !containsString([]string{"postgres", "redis", "database", "nats"}, kind) {
				return nil, mcpInvalid("type must be one of postgres, redis, database, nats")
			}
			line, rerr := mcpAppLine("container", "addons", "enable-"+kind)(args, account)
			if rerr != nil {
				return nil, rerr
			}
			line = mcpFlag(line, args, "env_prefix", "env-prefix")
			if storage := mcpInt(args, "storage_mb", 0); storage > 0 && kind != "redis" {
				line = append(line, "--storage-mb="+strconv.Itoa(storage))
			}
			if kind == "database" {
				line = mcpFlag(line, args, "url_scheme", "url-scheme")
			}
			return mcpSwitch(line, args, "accept_divergence", "accept-divergence"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "jobs_list", about: "The scheduled jobs of a container app. Read-only.",
		props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
		line: mcpAppLine("container", "jobs", "list"),
	})
	registerPlatformTool(platformTool{
		name: "job_run", about: "Run a scheduled job of a container app now.",
		props: map[string]any{
			"app":  mcpAppProp,
			"job":  mcpProp("string", "Job UUID (jobs_list shows them)"),
			"wait": mcpProp("boolean", "Wait until the run ends and answer how it ended"),
		},
		required: []string{"app", "job"},
		confirm: func(args map[string]any) string {
			return "run job " + mcpString(args, "job") + " of app " + mcpString(args, "app")
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			job, rerr := mcpWord(args, "job")
			if rerr != nil {
				return nil, rerr
			}
			line, rerr := mcpAppLine("container", "jobs", "run")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			return mcpSwitch(append(line, "--job="+job), args, "wait", "wait"), nil
		},
	})

	// ---- object storage ----
	registerPlatformTool(platformTool{
		name: "buckets_list", about: "The account's object storage buckets with their state, size and access key IDs. Secret keys are never part of the answer. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"object-storage", "buckets", "list", "--account=" + account}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "bucket_create", about: "Create an object storage bucket. No key is created with it.",
		props: map[string]any{
			"name":       mcpProp("string", "Bucket name: 3 to 63 lowercase letters, digits, dots or hyphens"),
			"visibility": mcpEnum("private (default) or public: anyone can read a public bucket's objects", "private", "public"),
			"region":     mcpProp("string", "Storage region (default: the installation's)"),
			"quota_mb":   mcpProp("integer", "Size limit in MB"),
		},
		required: []string{"name"},
		confirm: func(args map[string]any) string {
			return "create the " + firstNonEmpty(mcpString(args, "visibility"), "private") + " bucket " + mcpString(args, "name")
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			name, rerr := mcpWord(args, "name")
			if rerr != nil {
				return nil, rerr
			}
			line := []string{"object-storage", "buckets", "create", "--account=" + account, "--name=" + name}
			line = mcpFlag(line, args, "region", "region")
			line = mcpFlag(line, args, "quota_mb", "quota-mb")
			return mcpFlag(line, args, "visibility", "visibility"), nil
		},
	})

	// ---- files (Push CDN) ----
	registerPlatformTool(platformTool{
		name: "files_list", about: "The files and folders of an account's storage under a path. Read-only.",
		props: map[string]any{"path": mcpProp("string", "Folder (default: the top)")},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"files", "ls", "--account=" + account}, args, "path", "path"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "files_put", about: "Upload one file from this computer to an account's storage.",
		props: map[string]any{
			"file":        mcpProp("string", "Path of the file on this computer"),
			"target_path": mcpProp("string", "Where it goes in the storage, e.g. /assets/app.css"),
			"force":       mcpProp("boolean", "Replace a file that is already there"),
		},
		required: []string{"file", "target_path"},
		confirm: func(args map[string]any) string {
			return "upload " + mcpString(args, "file") + " to " + mcpString(args, "target_path")
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			file, target := mcpString(args, "file"), mcpString(args, "target_path")
			if file == "" || target == "" {
				return nil, mcpInvalid("file and target_path are required")
			}
			line := []string{"files", "put", "--account=" + account, "--file=" + file, "--target-path=" + target}
			return mcpSwitch(line, args, "force", "force"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "files_get", about: "Download one file (up to 10 MB) from an account's storage into the working directory of this computer. Read-only on the account; it writes the local file. Replacing a local file (force) or writing outside the working directory needs \"confirm\": true.",
		props: map[string]any{
			"path":    mcpProp("string", "The file in the storage, e.g. /assets/app.css"),
			"out":     mcpProp("string", "Where to write it (default: its name, in the working directory)"),
			"force":   mcpProp("boolean", "Replace a local file that exists and differs"),
			"confirm": map[string]any{"type": "boolean", "description": "Needed with force, and for an out path outside the working directory. Ask the user first, naming the local file."},
		},
		required: []string{"path"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			path := mcpString(args, "path")
			if path == "" {
				return nil, mcpInvalid("path is required")
			}
			target := localTargetFor(mcpString(args, "out"), path)
			if !localInside(target) {
				if rerr := mcpConfirm(args, "write the local file "+target+", outside the working directory"); rerr != nil {
					return nil, rerr
				}
			}
			if mcpBool(args, "force", false) {
				if rerr := mcpConfirm(args, "replace the local file "+target+" if it exists"); rerr != nil {
					return nil, rerr
				}
			}
			line := mcpFlag([]string{"files", "get", "--account=" + account, "--path=" + path}, args, "out", "out")
			return mcpSwitch(line, args, "force", "force"), nil
		},
	})

	// ---- this package's own commands ----
	registerPlatformTool(platformTool{
		name: "team_list", about: "The team of the signed-in user: name, e-mail, roles and UUID of every member. Read-only. Adding, changing and removing a member stay commands a person types.",
		noAccount: true,
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"team", "list", "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "site_tokens_list", about: "The active connection keys of the account (for the WordPress plugin): ID, name, domain, what the key starts with, last use. Never the key itself. Read-only. Creating one answers with a secret and stays a command a person types.",
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"site-token", "list", "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "account_show", about: "One account: UUID, name, type, active or paused, package, CNAME target. Read-only. Creating, pausing and deleting an account stay commands a person types.",
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"accounts", "show", "--account=" + account, "--format=json"}, nil
		},
	})
	gitProps := map[string]any{
		"repo":                mcpProp("string", "The repository's https:// address"),
		"ref":                 mcpProp("string", "Branch or tag (default main)"),
		"compose_path":        mcpProp("string", "Path of the compose file in the repository (default docker-compose.yml)"),
		"env":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "NAME=value for the variables the compose file gives no value"},
		"github_installation": mcpProp("integer", "ID of a GitHub connection, for a repository it can reach"),
	}
	// The repository's access token is not an argument: a secret does not pass
	// through the conversation. The command reads CDNCTL_GIT_TOKEN from the
	// environment the server was started in.
	gitLine := func(verb string, args map[string]any, account string) ([]string, *rpcError) {
		repo, rerr := mcpWord(args, "repo")
		if rerr != nil {
			return nil, rerr
		}
		line := []string{"container", "git", verb, "--account=" + account, "--repo=" + repo, "--json"}
		line = mcpFlag(line, args, "ref", "ref")
		line = mcpFlag(line, args, "compose_path", "compose-path")
		line = mcpFlag(line, args, "github_installation", "github-installation")
		for _, pair := range mcpStrings(args, "env") {
			line = append(line, "--env="+pair)
		}
		return line, nil
	}
	registerPlatformTool(platformTool{
		name: "git_analyze", about: "Read the compose file of a git repository without deploying anything: its services, the variables that have no value, warnings. A private repository needs CDNCTL_GIT_TOKEN in the server's environment or a GitHub connection. Read-only.",
		props: gitProps, required: []string{"repo"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return gitLine("analyze", args, account)
		},
	})
	gitDeployProps := map[string]any{"keep_connected": mcpProp("boolean", "Keep the repository connected: a push to the branch deploys again")}
	for name, prop := range gitProps {
		gitDeployProps[name] = prop
	}
	registerPlatformTool(platformTool{
		name: "git_deploy", about: "Build and deploy the services of a git repository's compose file. Returns as soon as the deploy is queued; git_status shows how it goes. Builds take a few minutes and the apps count against the package.",
		props: gitDeployProps, required: []string{"repo"},
		confirm: func(args map[string]any) string {
			return "build and deploy the services of " + mcpString(args, "repo") + " on the account"
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line, rerr := gitLine("deploy", args, account)
			if rerr != nil {
				return nil, rerr
			}
			return mcpSwitch(append(line, "--yes", "--no-wait"), args, "keep_connected", "keep-connected"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "git_status", about: "The account's latest deploy from git: state, step, builds, addresses, error. The answer is marked as an error when that deploy failed. Read-only.",
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"container", "git", "status", "--account=" + account, "--json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "app_health", about: "The health of a container app as the panel's Health tab shows it: state, ready copies, CPU and memory against the limits, add-ons, the conditions that need attention and the last error. The answer is marked as an error when a condition is an error. Read-only.",
		props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line, rerr := mcpAppLine("container", "apps", "health")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			return append(line, "--json"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "image_inspect", about: "What a container image expects before an app is made from it: ports, volumes, the variables it reads and which of them are secrets. Read-only.",
		props: map[string]any{
			"image":               mcpProp("string", "Image, e.g. nginx or registry.example.com/acme/api"),
			"tag":                 mcpProp("string", "Tag (default latest)"),
			"registry_credential": mcpProp("string", "UUID of a saved registry credential, for a private image"),
		},
		required: []string{"image"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			image, rerr := mcpWord(args, "image")
			if rerr != nil {
				return nil, rerr
			}
			line := []string{"container", "image", "inspect", "--account=" + account, "--image=" + image, "--json"}
			line = mcpFlag(line, args, "tag", "tag")
			return mcpFlag(line, args, "registry_credential", "registry-credential"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "container_activity", about: "What happened on the account's container apps and buckets, newest first: when, what, how it ended, who asked for it. Read-only.",
		props: map[string]any{"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "description": "How many entries, 1 to 100 (default 50)"}},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return []string{"container", "activity", "--account=" + account, "--format=json", "--limit=" + strconv.Itoa(mcpInt(args, "limit", 50))}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "backups_list", about: "The daily backups of the account's managed databases, newest first: when, add-on, app, kind, size, file name. Read-only. Restoring one replaces data and stays a command a person types: cdnctl container backups restore.",
		props: map[string]any{"addon": mcpProp("string", "Only the backups of this add-on")},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"container", "backups", "list", "--account=" + account, "--format=json"}, args, "addon", "addon"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "access_keys_list", about: "The active access keys of the account's object storage buckets: key UUID, name, access key ID, bucket, last use. The secret of a key is never part of the answer. Read-only.",
		props: map[string]any{"bucket": mcpProp("string", "Only the keys of this bucket (UUID or name)")},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"object-storage", "access-keys", "list", "--account=" + account, "--format=json"}, args, "bucket", "bucket"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "bucket_update", about: "Change a bucket's visibility, size limit or CORS rules. Only what the call names changes, and it applies at once. Making a bucket public lets anyone on the internet read every object in it.",
		props: map[string]any{
			"bucket":     mcpProp("string", "Bucket UUID (buckets_list shows them)"),
			"visibility": mcpEnum("private or public", "private", "public"),
			"quota_mb":   mcpProp("integer", "Size limit in MB"),
			"no_quota":   mcpProp("boolean", "Remove the size limit"),
			"cors_file":  mcpProp("string", "Path of a JSON file with the CORS rules, on this computer"),
			"no_cors":    mcpProp("boolean", "Remove the CORS rules"),
		},
		required: []string{"bucket"},
		confirm: func(args map[string]any) string {
			what := "change the settings of bucket " + mcpString(args, "bucket")
			if mcpString(args, "visibility") == "public" {
				what += " and make it public: anyone on the internet could then read every object in it"
			}
			return what
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			bucket, rerr := mcpWord(args, "bucket")
			if rerr != nil {
				return nil, rerr
			}
			line := []string{"object-storage", "buckets", "update", "--account=" + account, "--bucket=" + bucket, "--json"}
			line = mcpFlag(line, args, "visibility", "visibility")
			line = mcpFlag(line, args, "quota_mb", "quota-mb")
			line = mcpFlag(line, args, "cors_file", "cors-file")
			line = mcpSwitch(line, args, "no_quota", "no-quota")
			line = mcpSwitch(line, args, "no_cors", "no-cors")
			if len(line) == 6 {
				return nil, mcpInvalid("Nothing to change: give visibility, quota_mb or no_quota, cors_file or no_cors")
			}
			// confirm: true is this tool's --yes.
			return append(line, "--yes"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "app_resources", about: "A container app's CPU, memory and disk limits, how far they can grow and what one more unit costs. Read-only. Buying units is the person's: cdnctl container apps resources upgrade, paid in the browser.",
		props: map[string]any{"app": mcpAppProp}, required: []string{"app"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line, rerr := mcpAppLine("container", "apps", "resources", "options")(args, account)
			if rerr != nil {
				return nil, rerr
			}
			return append(line, "--json"), nil
		},
	})
}
