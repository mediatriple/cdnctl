package main

import "strings"

// The read tools that close the list: commands that only read and had no tool
// after the three families were put together. The round's line is that every
// read is a tool; each one here is the command line a person would type, run
// through run() with its JSON output, like the tools of mcp_platform.go.
//
// None of these answers a secret: the token lists carry names and what a token
// starts with, the registry credentials come without their password, and the
// certificate tools answer no private key.
func init() {
	// mcpPlainWords reads a list argument as command-line words; a word that
	// starts with a dash is refused so that no argument is read as a flag.
	mcpPlainWords := func(args map[string]any, key string) ([]string, *rpcError) {
		words := mcpStrings(args, key)
		if len(words) == 0 {
			return nil, mcpInvalid("%s is required: a list with at least one value", key)
		}
		for _, word := range words {
			if strings.HasPrefix(word, "-") {
				return nil, mcpInvalid("%s must not hold a value that starts with a dash", key)
			}
		}
		return words, nil
	}
	accountLine := func(words ...string) func(map[string]any, string) ([]string, *rpcError) {
		return func(_ map[string]any, account string) ([]string, *rpcError) {
			return append(append([]string{}, words...), "--account="+account), nil
		}
	}

	// ---- team and tokens ----
	registerPlatformTool(platformTool{
		name: "team_roles", about: "The roles a team member can hold, with what each may do. Read-only. Changing the team is not a tool: the owner does it with cdnctl team.",
		noAccount: true,
		line: func(map[string]any, string) ([]string, *rpcError) {
			return []string{"team", "roles", "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "deploy_tokens_list", about: "The account's deploy tokens: id, name, what the token starts with and when it was made or last used. The token itself is never answered. Read-only. Creating one is not a tool: its plain text is shown once, to the person who runs cdnctl deploy-token create.",
		line: accountLine("deploy-token", "list"),
	})
	registerPlatformTool(platformTool{
		name: "acme_tokens_list", about: "The account's certificate (ACME) tokens: id, name, what the token starts with and when it was made or last used. The token itself is never answered. Read-only. Creating one is not a tool.",
		line: accountLine("acme-token", "list"),
	})

	registerPlatformTool(platformTool{
		name: "sessions_list", about: "The terminal sessions of the signed-in user that still work: a short id, when each was signed in and expires, and which one is in use. No token is answered. Read-only. Signing out is not a tool: it would end the session this server works with.",
		noAccount: true,
		line: func(map[string]any, string) ([]string, *rpcError) {
			return []string{"sessions", "list", "--format=json"}, nil
		},
	})

	// ---- container platform ----
	registerPlatformTool(platformTool{
		name: "container_preflight", about: "Whether the account is ready for container apps: the package, the platform's state and what is missing before a first deploy. Read-only.",
		line: accountLine("container", "preflight"),
	})
	registerPlatformTool(platformTool{
		name: "container_usage", about: "What the account's apps and add-ons use against the package, with the last measurements. Read-only (it never takes a new measurement; the hourly history is usage_platform).",
		line: accountLine("container", "usage"),
	})
	registerPlatformTool(platformTool{
		name: "registry_credentials_list", about: "The account's saved logins for private image registries: UUID, name, registry address and user name. The password is never answered. Read-only.",
		line: accountLine("container", "registry-credentials", "list"),
	})
	registerPlatformTool(platformTool{
		name: "imports_list", about: "The data imports of a container app (database dumps and file archives loaded into it): state, kind, size and when. Read-only.",
		props:    map[string]any{"app": mcpAppProp},
		required: []string{"app"},
		line:     mcpAppLine("container", "imports", "list"),
	})
	registerPlatformTool(platformTool{
		name: "compose_preview", about: "What a docker-compose file would become on the platform: the apps it would create, with the warnings about what cannot be carried over. Sends the content of the file for the check and creates nothing. Read-only.",
		props:    map[string]any{"file": mcpProp("string", "Path of the compose file on this computer, e.g. docker-compose.yml")},
		required: []string{"file"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			file := mcpString(args, "file")
			if file == "" {
				return nil, mcpInvalid("file is required")
			}
			return []string{"container", "compose", "preview", "--account=" + account, "--file=" + file}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "git_connections", about: "The account's GitHub connections and the repositories deployed from git, each with its deployment UUID, branch and whether a push deploys. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"container", "git", "connections", "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "git_repositories", about: "The repositories the account's GitHub connections can reach, to pick one for git_analyze or git_deploy. Read-only.",
		line: func(_ map[string]any, account string) ([]string, *rpcError) {
			return []string{"container", "git", "repositories", "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "bucket_usage", about: "How much one object storage bucket holds: size and object count, against its limit when it has one. Read-only.",
		props:    map[string]any{"bucket": mcpProp("string", "Bucket UUID (buckets_list shows them)")},
		required: []string{"bucket"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			bucket, rerr := mcpWord(args, "bucket")
			if rerr != nil {
				return nil, rerr
			}
			return []string{"object-storage", "buckets", "usage", "--account=" + account, "--bucket=" + bucket}, nil
		},
	})

	// ---- CDN ----
	cdnRead := func(words ...string) func(map[string]any, string) ([]string, *rpcError) {
		return func(_ map[string]any, account string) ([]string, *rpcError) {
			return append(append([]string{"cdn"}, words...), "--account="+account, "--format=json"), nil
		}
	}
	registerPlatformTool(platformTool{
		name: "domain_target", about: "The name every domain of the account points its CNAME record to. Read-only.",
		line: cdnRead("domains", "target"),
	})
	registerPlatformTool(platformTool{
		name: "domain_verify_route", about: "Ask the edge for each named domain and compare the answer with where the domain should be served from (the content source or an app). The answer fails when one does not answer as expected. At most 10 domains a call, and only a few calls a minute. Read-only.",
		props:    map[string]any{"domains": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "The domains to check, e.g. [\"www.example.com\"]"}},
		required: []string{"domains"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			domains, rerr := mcpPlainWords(args, "domains")
			if rerr != nil {
				return nil, rerr
			}
			line := append([]string{"cdn", "domains", "verify-route"}, domains...)
			return append(line, "--account="+account, "--format=json"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "ssl_dns01_status", about: "Where a certificate request by DNS record stands for a domain that does not point to the CDN yet: the TXT records to add at the DNS provider and the step the request is at. Read-only. Starting and finishing the request are the commands cdnctl cdn ssl dns01 start and finish.",
		props:    map[string]any{"domain": mcpProp("string", "The domain the certificate is for, e.g. example.com")},
		required: []string{"domain"},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			domain, rerr := mcpWord(args, "domain")
			if rerr != nil {
				return nil, rerr
			}
			return []string{"cdn", "ssl", "dns01", "status", "--domain=" + domain, "--account=" + account, "--format=json"}, nil
		},
	})
	registerPlatformTool(platformTool{
		name: "origin_tls_show", about: "How the edge and the account's origin server prove themselves to each other over HTTPS: whether the edge presents a client certificate and whether it checks the origin's certificate, against which CAs and for which name. Read-only. Where the installation does not offer this, the answer says so.",
		line: cdnRead("origin", "tls", "show"),
	})
	registerPlatformTool(platformTool{
		name: "source_show", about: "Where the account's content comes from now: an origin server (pull), uploaded files (push) or an app on the platform (hosting), and the transfer type. Read-only. What a change would do: source_preview.",
		line: cdnRead("source", "show"),
	})
	registerPlatformTool(platformTool{
		name: "mobile_redirect_show", about: "Whether visitors on mobile browsers are sent to another domain, and to which. Read-only.",
		line: cdnRead("mobile-redirect", "show"),
	})
	registerPlatformTool(platformTool{
		name: "cert_show", about: "One origin server certificate in full (the certificates of the cert commands, for the user's own server): names, status, expiry, its next renewal and its last error. Name it by id or by domain. Never answers a private key. Read-only.",
		props: map[string]any{
			"id":     mcpProp("string", "Certificate ID, from cert_list"),
			"domain": mcpProp("string", "The certificate's domain, in place of id"),
		},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			line := []string{"cert", "show", "--account=" + account, "--json"}
			id := siteMcpID(args, "id")
			domain := mcpString(args, "domain")
			switch {
			case id != "" && !strings.HasPrefix(id, "-"):
				return append(line, "--id="+id), nil
			case domain != "" && !strings.HasPrefix(domain, "-"):
				return append(line, "--domain="+domain), nil
			}
			return nil, mcpInvalid("id or domain is required")
		},
	})

	// ---- logs and notices ----
	registerPlatformTool(platformTool{
		name: "logs_list", about: "The delivered access-log files of one day (UTC): name and size of each 5-minute file. Read-only. Searching inside them: logs_grep.",
		props: map[string]any{"day": mcpProp("string", "The day as YYYY-MM-DD, UTC (default: today)")},
		line: func(args map[string]any, account string) ([]string, *rpcError) {
			return mcpFlag([]string{"logs", "list", "--account=" + account, "--format=json"}, args, "day", "day"), nil
		},
	})
	registerPlatformTool(platformTool{
		name: "notifications_count", about: "How many unread notices the panel's bell holds for the user. Read-only. The notices themselves: notifications_list.",
		noAccount: true,
		line: func(map[string]any, string) ([]string, *rpcError) {
			return []string{"notifications", "count", "--format=json"}, nil
		},
	})
}
