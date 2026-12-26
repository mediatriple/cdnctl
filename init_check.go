package main

// cdnctl init / cdnctl check — the local half of the vibe-coder deploy flow.
//
// Design (kb/notes/discovery_topics/cdnctl-init-vibe-deploy.md): the primary user is
// often not a human but the AI agent sitting next to them, working in this very
// directory. So both commands speak two languages: human text, and --json whose shape
// is a NEGOTIATION interface — "these decisions are open, these are the options" — so
// a local agent can pick (--method; package choice stays human, in the browser) instead of a human clicking through a
// wizard. Payment stays on cdn.com.tr in the browser; cdnctl only carries context
// there and picks the flow back up afterwards.
//
// Everything in this file runs locally. `check` never opens a network connection;
// `init` only calls the API to read entitlements, and only when a token exists.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------- project detection ----------

type projectInfo struct {
	Name          string `json:"name"`
	Language      string `json:"language"`
	Framework     string `json:"framework,omitempty"`
	Port          int    `json:"port,omitempty"`
	HasDockerfile bool   `json:"has_dockerfile"`
	HasCompose    bool   `json:"has_compose"`
	HasGit        bool   `json:"has_git"`
	// StaticRoot is the folder a static site is served from: "." when
	// index.html sits in the project root, otherwise public/, dist/, site/
	// or www/. Empty for every other stack.
	StaticRoot string `json:"static_root,omitempty"`
}

// staticRootDirs are the folders a plain HTML site is commonly kept in, in the
// order they are tried when the project root itself has no index.html.
var staticRootDirs = []string{"public", "dist", "site", "www"}

func detectProject(dir string) projectInfo {
	info := projectInfo{Name: filepath.Base(absOrSelf(dir))}
	exists := func(name string) bool {
		_, err := os.Stat(filepath.Join(dir, name))
		return err == nil
	}
	info.HasDockerfile = exists("Dockerfile")
	info.HasCompose = exists("docker-compose.yml") || exists("docker-compose.yaml") || exists("compose.yml") || exists("compose.yaml")
	info.HasGit = exists(".git")

	switch {
	// Laravel ships a package.json for its asset build; artisan + composer.json
	// is the stronger signal, so it is checked before the Node case.
	case exists("composer.json") && exists("artisan") && exists(filepath.Join("public", "index.php")):
		info.Language = "php"
		info.Framework = "laravel"
	case exists("package.json"):
		info.Language = "node"
		if raw, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
			var pkg struct {
				Name         string            `json:"name"`
				Dependencies map[string]string `json:"dependencies"`
			}
			if json.Unmarshal(raw, &pkg) == nil {
				if pkg.Name != "" {
					info.Name = pkg.Name
				}
				for _, fw := range []string{"next", "express", "fastify", "koa", "nest"} {
					if _, ok := pkg.Dependencies[fw]; ok {
						info.Framework = fw
						break
					}
				}
			}
		}
	case exists("requirements.txt") || exists("pyproject.toml"):
		info.Language = "python"
		for _, f := range []string{"requirements.txt", "pyproject.toml"} {
			if raw, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
				low := strings.ToLower(string(raw))
				for _, fw := range []string{"django", "fastapi", "flask"} {
					if strings.Contains(low, fw) {
						info.Framework = fw
						break
					}
				}
			}
			if info.Framework != "" {
				break
			}
		}
	case exists("go.mod"):
		info.Language = "go"
	case exists("composer.json"):
		info.Language = "php"
	case exists("index.html"):
		info.Language = "static"
		info.StaticRoot = "."
	default:
		info.Language = "unknown"
		// A static site kept in public/ (or dist/, site/, www/) with nothing
		// else in the root: no package.json, composer.json or other manifest
		// matched above, so serving that folder is the only sensible reading.
		for _, d := range staticRootDirs {
			if exists(filepath.Join(d, "index.html")) {
				info.Language = "static"
				info.StaticRoot = d
				break
			}
		}
	}

	info.Port = detectPort(dir)
	return info
}

var portPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)process\.env\.PORT\s*\|\|\s*(\d{2,5})`),
	regexp.MustCompile(`(?i)\.listen\(\s*(\d{2,5})`),
	// A bare PORT only: DB_PORT=3306, REDIS_PORT=6379 or MAIL_PORT=2525 in an
	// .env are ports the app connects to, not the one it listens on.
	regexp.MustCompile(`(?im)(?:^|[^a-z0-9_])port\s*[:=]\s*(\d{2,5})`),
	regexp.MustCompile(`(?i)^EXPOSE\s+(\d{2,5})`),
	// Go's own idiom: http.ListenAndServe(":8080", ...) or net.Listen("tcp",
	// ":8080") — neither of the two generic .listen(/port: patterns above
	// catches this, which otherwise left every Go project defaulting to
	// 8080 regardless of what the binary actually binds to.
	regexp.MustCompile(`(?i)listen(?:andserve)?\(\s*(?:"[a-z0-9]+"\s*,\s*)?['"]:(\d{2,5})`),
}

func detectPort(dir string) int {
	port := 0
	scanProjectFiles(dir, func(path string, content []byte) {
		if port != 0 {
			return
		}
		for _, re := range portPatterns {
			if m := re.FindSubmatch(content); m != nil {
				fmt.Sscanf(string(m[1]), "%d", &port)
				return
			}
		}
	})
	return port
}

// ---------- local AI agent detection ----------

type agentInfo struct {
	Name     string `json:"name"`
	Evidence string `json:"evidence"`
	// "project" = configured in this repo (the agent the user actually works with
	// here), "cli" = merely installed on this machine. Project evidence wins: that
	// is the agent worth talking to.
	Scope string `json:"scope"`
}

var agentProjectMarkers = []struct{ name, marker string }{
	{"claude-code", "CLAUDE.md"},
	{"claude-code", ".claude"},
	{"cursor", ".cursorrules"},
	{"cursor", ".cursor"},
	{"github-copilot", ".github/copilot-instructions.md"},
	{"gemini-cli", "GEMINI.md"},
	{"windsurf", ".windsurfrules"},
	{"aider", ".aider.conf.yml"},
	{"generic-agents-md", "AGENTS.md"},
}

var agentCLIs = []struct{ name, binary string }{
	{"claude-code", "claude"},
	{"cursor", "cursor-agent"},
	{"gemini-cli", "gemini"},
	{"aider", "aider"},
	{"codex", "codex"},
}

func detectAgents(dir string) []agentInfo {
	found := []agentInfo{}
	seen := map[string]bool{}
	for _, m := range agentProjectMarkers {
		if _, err := os.Stat(filepath.Join(dir, m.marker)); err == nil {
			key := m.name + "|project"
			if !seen[key] {
				seen[key] = true
				found = append(found, agentInfo{Name: m.name, Evidence: m.marker, Scope: "project"})
			}
		}
	}
	for _, c := range agentCLIs {
		if _, err := exec.LookPath(c.binary); err == nil {
			key := c.name + "|cli"
			if !seen[key] && !seen[c.name+"|project"] {
				seen[key] = true
				found = append(found, agentInfo{Name: c.name, Evidence: c.binary + " on PATH", Scope: "cli"})
			}
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Scope != found[j].Scope {
			return found[i].Scope == "project"
		}
		return found[i].Name < found[j].Name
	})
	return found
}

// ---------- check rules ----------

type finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // "error" | "warning" | "info"
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
	Fix      string `json:"fix"`
}

var (
	reListenLocalhost = regexp.MustCompile(`(?i)(listen|bind|host)[^\n]{0,60}(127\.0\.0\.1|(['"])localhost(['"]))`)
	reSecretAssign    = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*["'][A-Za-z0-9_\-\.\$]{8,}["']`)
	// reHealthRoute matches /health as a whole path — the exact path the
	// platform probes. It used to be a plain substring search for "/health",
	// "healthz" or "health_check", so a /healthz in a config counted as a
	// /health route, deploy configured an HTTP probe on /health, the probe got
	// 404 and Kubernetes restarted a perfectly healthy app until it gave up.
	// /healthz, /health-check, /api/health and /health/live are different
	// paths and answer nothing on /health; a trailing slash (/health/) is the
	// same route in every framework we detect.
	reHealthRoute   = regexp.MustCompile(`(?im)(?:^|[^A-Za-z0-9_./-])/health/?(?:[^A-Za-z0-9_./-]|$)`)
	rePortEnv       = regexp.MustCompile(`(?i)(process\.env\.PORT|os\.environ|getenv\(["']PORT)`)
	reListenLiteral = regexp.MustCompile(`\.listen\(\s*\d{2,5}\s*[,)]`)
	reSQLiteDep     = regexp.MustCompile(`(?i)(better-sqlite3|"sqlite3"|aiosqlite|go-sqlite3|'sqlite)`)
)

var checkSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, ".venv": true, "venv": true, "__pycache__": true, ".next": true,
}

var checkTextExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".py": true, ".rb": true, ".php": true, ".go": true, ".java": true,
	".yml": true, ".yaml": true, ".json": true, ".env": true, ".toml": true,
}

func scanProjectFiles(dir string, visit func(path string, content []byte)) {
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if checkSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		base := d.Name()
		if !checkTextExt[ext] && base != "Dockerfile" && base != ".env" {
			return nil
		}
		if strings.HasSuffix(base, "-lock.json") || base == "package-lock.json" || base == "yarn.lock" {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 512*1024 {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		visit(path, content)
		return nil
	})
}

// serverConfigHasHealthRoute reports whether a web server config in the
// project (nginx/Apache *.conf, Caddyfile) answers /health. A static site has
// no application code: its health route lives in the server config, which the
// code scan above does not read (and must not run the code rules on: an
// upstream at 127.0.0.1 in an nginx config is not an app bound to localhost).
func serverConfigHasHealthRoute(dir string) bool {
	found := false
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			if checkSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.ToLower(filepath.Ext(path)) != ".conf" && d.Name() != "Caddyfile" {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 512*1024 {
			return nil
		}
		if content, err := os.ReadFile(path); err == nil && findOutsideComments(content, reHealthRoute) != nil {
			found = true
		}
		return nil
	})
	return found
}

func lineOf(content []byte, idx int) int {
	return 1 + strings.Count(string(content[:idx]), "\n")
}

// runChecks is the local half of the "karne": every rule here is a fault we PLANTED
// in the measurement app and then met for real. They run before any code leaves the
// machine — which is also why an AI agent can run this in a fix loop for free.
func runChecks(dir string) []finding {
	findings := []finding{}
	rel := func(p string) string {
		if r, err := filepath.Rel(dir, p); err == nil {
			return r
		}
		return p
	}

	sawHealth := false
	sawPortEnv := false
	sawListen := false
	sawSQLite := false

	scanProjectFiles(dir, func(path string, content []byte) {
		base := filepath.Base(path)
		// Kendi ürettiğimiz manifest karneyi boyamasın: içindeki "healthcheck: /health"
		// satırı, uygulamada gerçekten route varmış gibi görünmesine yol açıyordu.
		if base == "cdnctl.yaml" {
			return
		}
		isEnvExample := strings.Contains(base, ".env.example") || strings.Contains(base, ".env.sample")

		if loc := findOutsideComments(content, reListenLocalhost); loc != nil && !strings.Contains(base, "test") {
			findings = append(findings, finding{
				Rule: "bind-localhost", Severity: "error", File: rel(path), Line: lineOf(content, loc[0]),
				Message: T("The app binds to 127.0.0.1/localhost — nothing outside the container can reach it, so the site will not open once deployed."),
				Fix:     T("Bind 0.0.0.0 instead (e.g. app.listen(PORT) — dropping the host argument is enough)."),
			})
		}
		if !isEnvExample && base != "Dockerfile" {
			if loc := reSecretAssign.FindIndex(content); loc != nil {
				findings = append(findings, finding{
					Rule: "secret-in-code", Severity: "error", File: rel(path), Line: lineOf(content, loc[0]),
					Message: T("A secret (API key, token or password) appears to be hard-coded."),
					Fix:     T("Move the value out of the code and pass it with `cdnctl container apps update --secret KEY=VALUE`; read it via process.env/os.environ."),
				})
			}
		}
		if findOutsideComments(content, reHealthRoute) != nil {
			sawHealth = true
		}
		if rePortEnv.Match(content) {
			sawPortEnv = true
		}
		if reListenLiteral.Match(content) {
			sawListen = true
		}
		if reSQLiteDep.Match(content) || strings.HasSuffix(base, ".db") || strings.HasSuffix(base, ".sqlite") {
			sawSQLite = true
		}
	})

	// SQLite dosyaları da (içerik taramasının dışında) sinyaldir.
	for _, pat := range []string{"*.db", "*.sqlite", "*.sqlite3"} {
		if matches, _ := filepath.Glob(filepath.Join(dir, pat)); len(matches) > 0 {
			sawSQLite = true
		}
	}

	if sawSQLite {
		findings = append(findings, finding{
			Rule: "sqlite-single-pod", Severity: "warning",
			Message: T("SQLite is in use. A file database loses data when the container restarts, and cannot be shared across replicas."),
			Fix:     T("Attach a persistent volume (--persistent-mount-path) or move to a managed MySQL/Postgres add-on — migration help: cdn.com.tr/help/platforms."),
		})
	}
	if !sawHealth && !serverConfigHasHealthRoute(dir) {
		findings = append(findings, finding{
			Rule: "no-healthcheck", Severity: "warning",
			Message: T("No healthcheck path (/health) found. The platform cannot tell whether your app is alive, so recovery after a crash is delayed."),
			Fix:     T("Add a simple GET /health that returns 200, and pass --healthcheck /health on deploy."),
		})
	}
	if sawListen && !sawPortEnv {
		findings = append(findings, finding{
			Rule: "hardcoded-port", Severity: "warning",
			Message: T("The port is hard-coded and the PORT environment variable is ignored."),
			Fix:     T("Use the const PORT = process.env.PORT || <port> pattern; the platform supplies the port through the environment."),
		})
	}
	if _, err := os.Stat(filepath.Join(dir, ".env")); err == nil {
		ignored := false
		if raw, err := os.ReadFile(filepath.Join(dir, ".gitignore")); err == nil {
			for _, l := range strings.Split(string(raw), "\n") {
				if strings.TrimSpace(l) == ".env" {
					ignored = true
					break
				}
			}
		}
		if !ignored {
			findings = append(findings, finding{
				Rule: "env-not-ignored", Severity: "error", File: ".env",
				Message: T("There is a .env file and .gitignore does not list it — secrets will land in the repository."),
				Fix:     T("Add a `.env` line to .gitignore and move the values to --secret."),
			})
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "Dockerfile")); err != nil {
		findings = append(findings, finding{
			Rule: "no-dockerfile", Severity: "info",
			Message: T("No Dockerfile."),
			Fix:     T("`cdnctl init` can write a template for the detected language."),
		})
	} else if regexp.MustCompile(`(?m)^\s*COPY\s+\.{1,2}/?\s`).Match(raw) {
		// Canlı çökmeden doğan kural (2026-08-25 deneyi): imaj içindeki npm install'ın
		// üstüne "COPY . ." lokalde derlenmiş node_modules'ı kopyalar; native modüller
		// (better-sqlite3 gibi) hedef libc/ABI'de ERR_DLOPEN_FAILED ile ölür.
		if _, err := os.Stat(filepath.Join(dir, "node_modules")); err == nil {
			ignored := false
			if di, err := os.ReadFile(filepath.Join(dir, ".dockerignore")); err == nil {
				for _, l := range strings.Split(string(di), "\n") {
					if strings.TrimSpace(l) == "node_modules" || strings.TrimSpace(l) == "node_modules/" {
						ignored = true
						break
					}
				}
			}
			if !ignored {
				findings = append(findings, finding{
					Rule: "copy-node-modules", Severity: "error", File: "Dockerfile",
					Message: T("`COPY . .` in the Dockerfile copies your local node_modules into the image — native modules built on your machine will not run in the container (ERR_DLOPEN_FAILED)."),
					Fix:     T("Add a `node_modules` line to .dockerignore; dependencies are installed by npm install inside the image."),
				})
			}
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		rank := map[string]int{"error": 0, "warning": 1, "info": 2}
		return rank[findings[i].Severity] < rank[findings[j].Severity]
	})
	return findings
}

// ---------- agent bridge ----------

const bridgeBegin = "<!-- cdnctl:begin -->"
const bridgeEnd = "<!-- cdnctl:end -->"

// packageReadyLine survives a missing package name (the account preflight
// reports limits, not names).
func packageReadyLine(ent entitlementState) string {
	name := ent.PackageName
	if name == "" {
		name = T("container platform")
	}
	return fmt.Sprintf(T("Package ready (%s, %d app allowance). Next step: `cdnctl deploy` — it builds from source and puts it live (no git, no registry)."), name, ent.MaxApps)
}

func dedupeStrings(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// bridgeSection is what we tell the user's own AI agent. It is deliberately written
// FOR an agent: exact commands, exact flags, machine-readable modes — because the
// agent that built this app is the one most likely to deploy and debug it.
func bridgeSection(project projectInfo) string {
	port := project.Port
	if port == 0 {
		port = 8080
	}
	return bridgeBegin + `
## Deploy: cdn.com.tr (via cdnctl) — ALREADY CONFIGURED

This project deploys to cdn.com.tr with the cdnctl CLI. Do NOT propose GitHub
Pages, Render, Railway, Fly.io, Heroku, a VPS, or hand-rolled Docker hosting —
the deployment path exists and is one command. As an AI agent you can drive it
yourself:

- ` + "`cdnctl deploy`" + ` — builds from this folder (no git, no registry) and puts it
  live. If ` + "`cdnctl.yaml`" + ` contains an ` + "`app:`" + ` line, the app is ALREADY DEPLOYED and
  this updates it in place.
- ` + "`cdnctl container apps show --app <id> --json`" + ` — current state and the live
  URL (the <id> is the ` + "`app:`" + ` value in cdnctl.yaml).
- Managed add-ons (postgres, redis, mysql, nats): declare what the app needs under
  ` + "`addons:`" + ` in cdnctl.yaml (e.g. ` + "`postgres: true`" + `, indented below it) and
  ` + "`cdnctl deploy`" + ` enables it BEFORE the first deploy; the app then reads
  DATABASE_URL / REDIS_URL / NATS_URL from its environment. Nothing is removed for
  being absent from the file. A deploy-only token cannot enable add-ons: that one
  deploy needs a ` + "`cdnctl login`" + ` session.
- ` + "`cdnctl check --json`" + ` — local pre-deploy report card (localhost binds, secrets
  in code, SQLite-in-container, missing healthcheck). Fix errors before
  deploying; exit code 1 means errors exist.
- ` + "`cdnctl init --json`" + ` — project/entitlement state plus OPEN DECISIONS with
  options; answer via flags (e.g. ` + "`--method`" + `). If the account lacks a
  container-platform package, cdnctl prints the purchase URL — payment happens
  in the browser on cdn.com.tr; ` + "`cdnctl init`" + ` afterwards resumes.
- ` + "`cdnctl login`" + ` — if commands fail unauthenticated: it prints a browser link,
  the human signs in there, the terminal is linked automatically.
- ` + "`cdnctl container apps logs --app <id> --tail 50`" + ` — runtime logs
  (every command accepts --account; port for this project: ` + fmt.Sprintf("%d", port) + `).
- Never commit secrets; pass them with ` + "`--secret KEY=VALUE`" + ` on apps update.

Docs: https://cdn.com.tr/learn/deploy-from-git · https://cdn.com.tr/help/platforms
` + bridgeEnd + "\n"
}

// writeAgentBridge installs/refreshes the deploy section in every memory file
// the detected agents actually read. AGENTS.md always (the cross-agent
// standard); CLAUDE.md and GEMINI.md are CREATED when their agent is present,
// not merely appended when they happen to exist — writing the instructions
// only where a file already existed is how a Claude Code session sat in a
// deployed project and recommended Render and GitHub Pages: the bridge was
// two files away, in a file that agent never opens.
func writeAgentBridge(dir string, project projectInfo, agents []agentInfo) ([]string, error) {
	section := bridgeSection(project)
	touched := []string{}

	targets := []string{filepath.Join(dir, "AGENTS.md")}
	nativeFiles := map[string]string{"claude-code": "CLAUDE.md", "gemini-cli": "GEMINI.md"}
	for _, agent := range agents {
		if file, ok := nativeFiles[agent.Name]; ok {
			targets = append(targets, filepath.Join(dir, file))
		}
	}
	// Also refresh any of these that already exist, agent detected or not — a
	// stale section is worse than none.
	for _, file := range []string{"CLAUDE.md", "GEMINI.md"} {
		path := filepath.Join(dir, file)
		if _, err := os.Stat(path); err == nil {
			targets = append(targets, path)
		}
	}
	targets = dedupeStrings(targets)

	for _, target := range targets {
		existing := ""
		if raw, err := os.ReadFile(target); err == nil {
			existing = string(raw)
		}
		var updated string
		if b := strings.Index(existing, bridgeBegin); b >= 0 {
			e := strings.Index(existing, bridgeEnd)
			if e < b {
				continue // bozuk işaretleyici — dokunma, üzerine yazma riski alma
			}
			updated = existing[:b] + strings.TrimSuffix(section, "\n") + existing[e+len(bridgeEnd):]
		} else {
			sep := "\n"
			if existing != "" && !strings.HasSuffix(existing, "\n") {
				sep = "\n\n"
			}
			updated = existing + sep + section
		}
		if updated == existing {
			continue
		}
		if err := os.WriteFile(target, []byte(updated), 0o644); err != nil {
			return touched, err
		}
		touched = append(touched, filepath.Base(target))
	}
	return touched, nil
}

// projectHasHealthRoute reports whether the code actually answers a health
// path. It is the same signal the no-healthcheck rule warns about, exposed so
// deploy can stop configuring a probe the app cannot satisfy.
func projectHasHealthRoute(dir string) bool {
	found := false
	scanProjectFiles(dir, func(path string, content []byte) {
		if found || filepath.Base(path) == "cdnctl.yaml" {
			return
		}
		// A commented-out route answers nothing.
		if findOutsideComments(content, reHealthRoute) != nil {
			found = true
		}
	})
	return found || serverConfigHasHealthRoute(dir)
}

// ---------- manifest ----------

func writeManifest(dir string, project projectInfo, method string) (bool, error) {
	path := filepath.Join(dir, "cdnctl.yaml")
	if _, err := os.Stat(path); err == nil {
		return false, nil
	}
	port := project.Port
	if port == 0 {
		port = 8080
	}
	// Only claim a health path the code actually serves. Writing "/health" into
	// the manifest of an app that has no such route makes the platform kill a
	// perfectly healthy container for failing a probe it was never going to pass.
	health := "healthcheck: /health"
	if !projectHasHealthRoute(dir) {
		health = "# healthcheck: /health   # add a route that returns 200, then uncomment"
	}
	manifest := fmt.Sprintf(`# cdnctl project manifest — `+"`cdnctl deploy`"+` reads this.
name: %s
language: %s
port: %d
%s
deploy:
  method: %s   # source (tarball -> platform build) | git | compose
`, project.Name, project.Language, port, health, method)
	manifest += addonManifestHint(detectAddonNeeds(dir))
	return true, os.WriteFile(path, []byte(manifest), 0o644)
}

// ---------- add-on needs ----------

// addonNeed is a service the project's own dependency list says it talks to.
type addonNeed struct {
	Type     string // postgres | mysql | redis | nats
	Evidence string // "pg in package.json"
}

// addonEnvHint names the variable an app reads for each add-on with its default
// prefix.
var addonEnvHint = map[string]string{
	"postgres": "DATABASE_URL",
	"mysql":    "DATABASE_URL",
	"redis":    "REDIS_URL",
	"nats":     "NATS_URL",
}

// Client libraries that exist to talk to one service. An ORM is left out on
// purpose: it says a database is used, not which one.
var addonJSONSignals = map[string]map[string]string{
	"package.json": {
		"pg": "postgres", "pg-promise": "postgres", "pg-pool": "postgres", "postgres": "postgres",
		"mysql": "mysql", "mysql2": "mysql",
		"redis": "redis", "ioredis": "redis",
		"nats": "nats",
	},
	"composer.json": {
		"ext-pdo_pgsql": "postgres", "ext-pgsql": "postgres",
		"ext-pdo_mysql": "mysql", "ext-mysqli": "mysql",
		"predis/predis": "redis", "ext-redis": "redis",
	},
}

var addonPythonSignals = map[string]string{
	"psycopg2": "postgres", "psycopg2-binary": "postgres", "psycopg": "postgres", "asyncpg": "postgres", "pg8000": "postgres",
	"pymysql": "mysql", "mysqlclient": "mysql", "mysql-connector-python": "mysql", "aiomysql": "mysql",
	"redis": "redis", "aioredis": "redis",
	"nats-py": "nats",
}

var addonGoSignals = map[string]string{
	"github.com/lib/pq": "postgres", "github.com/jackc/pgx": "postgres",
	"github.com/go-sql-driver/mysql": "mysql",
	"github.com/redis/go-redis":      "redis", "github.com/go-redis/redis": "redis", "github.com/gomodule/redigo": "redis",
	"github.com/nats-io/nats.go": "nats",
}

// A requirement at the start of a line, bare or quoted, as requirements.txt and
// pyproject.toml write it: "redis", "redis>=5", "redis[hiredis]==5.0", redis = "^5".
var rePythonRequirement = regexp.MustCompile(`(?m)^\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[=<>~!,;@"']|$)`)

// detectAddonNeeds reads the dependency manifests for database, cache and
// messaging clients. It is a hint for a person or an agent to act on, never a
// reason to create a billed add-on by itself: an app may just as well point the
// same client at a database hosted elsewhere.
func detectAddonNeeds(dir string) []addonNeed {
	found := map[string]string{}
	note := func(kind, evidence string) {
		if _, seen := found[kind]; !seen {
			found[kind] = evidence
		}
	}

	// A fixed order: the first evidence found for a type is the one reported,
	// and it must be the same on every run.
	for _, file := range []string{"package.json", "composer.json"} {
		signals := addonJSONSignals[file]
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			continue
		}
		var manifest struct {
			Dependencies map[string]any `json:"dependencies"`
			Require      map[string]any `json:"require"`
		}
		if json.Unmarshal(raw, &manifest) != nil {
			continue
		}
		names := []string{}
		for name := range manifest.Dependencies {
			names = append(names, name)
		}
		for name := range manifest.Require {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if kind, ok := signals[strings.ToLower(name)]; ok {
				note(kind, name+" in "+file)
			}
		}
	}
	for _, file := range []string{"requirements.txt", "pyproject.toml"} {
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			continue
		}
		for _, match := range rePythonRequirement.FindAllStringSubmatch(string(raw), -1) {
			name := strings.ToLower(strings.ReplaceAll(match[1], "_", "-"))
			if kind, ok := addonPythonSignals[name]; ok {
				note(kind, name+" in "+file)
			}
		}
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		modules := make([]string, 0, len(addonGoSignals))
		for module := range addonGoSignals {
			modules = append(modules, module)
		}
		sort.Strings(modules)
		for _, module := range modules {
			if strings.Contains(string(raw), module) {
				note(addonGoSignals[module], module+" in go.mod")
			}
		}
	}

	needs := []addonNeed{}
	for _, kind := range []string{"postgres", "mysql", "redis", "nats"} {
		if evidence, ok := found[kind]; ok {
			needs = append(needs, addonNeed{Type: kind, Evidence: evidence})
		}
	}
	return needs
}

// addonManifestHint is the commented block init adds to a new cdnctl.yaml. It
// stays commented because an add-on is billed and the app may use a database
// hosted elsewhere: the same rule as the health path above, which is written
// active only when the code answers it.
func addonManifestHint(needs []addonNeed) string {
	if len(needs) == 0 {
		return ""
	}
	evidence := make([]string, 0, len(needs))
	for _, need := range needs {
		evidence = append(evidence, need.Evidence)
	}
	hint := "# Managed add-ons (" + strings.Join(evidence, "; ") + "). Uncomment the ones the platform\n" +
		"# should provide: `cdnctl deploy` enables them before the first deploy. For a service\n" +
		"# hosted elsewhere write false instead of true.\n" +
		"# addons:\n"
	for _, need := range needs {
		hint += fmt.Sprintf("#   %s: true   # the app receives %s\n", need.Type, addonEnvHint[need.Type])
	}
	return hint
}

// undeclaredAddonNeeds is what the dependencies point at and cdnctl.yaml does not
// mention, as one phrase: "postgres (pg in package.json), redis (ioredis in package.json)".
// An add-on the file declares off (`postgres: false`) is mentioned: the app uses
// a database hosted elsewhere, and saying so ends the suggestion.
func undeclaredAddonNeeds(dir string) ([]string, string) {
	declared := map[string]bool{}
	if raw, err := os.ReadFile(filepath.Join(dir, "cdnctl.yaml")); err == nil {
		if specs, off, err := parseManifestAddonSection(string(raw)); err == nil {
			for _, spec := range specs {
				declared[spec.Type] = true
			}
			for _, name := range off {
				declared[name] = true
			}
		}
	}
	kinds, phrases := []string{}, []string{}
	for _, need := range detectAddonNeeds(dir) {
		if declared[need.Type] {
			continue
		}
		kinds = append(kinds, need.Type)
		phrases = append(phrases, need.Type+" ("+need.Evidence+")")
	}
	return kinds, strings.Join(phrases, ", ")
}

// writeDockerfile generates the container recipe when the project has none.
// init used to promise this ("`cdnctl init` bir şablon üretebilir" is what
// deploy tells you) without ever writing the file, so a first-time user was
// bounced between init and deploy with no way forward. An existing Dockerfile
// is never touched — a hand-written one is the author's decision, not ours.
//
// The templates deliberately install dependencies inside the build rather than
// copying whatever sits in the project folder: host node_modules or a local
// virtualenv carry binaries built for the wrong platform, which is the
// ERR_DLOPEN_FAILED crashloop we hit in testing.
func writeDockerfile(dir string, project projectInfo) ([]string, error) {
	path := filepath.Join(dir, "Dockerfile")
	if _, err := os.Stat(path); err == nil {
		return nil, nil
	}
	port := project.Port
	if port == 0 {
		port = 8080
	}

	body, ignore := dockerfileTemplate(dir, project, port)
	if body == "" {
		return nil, nil
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		return nil, err
	}
	wrote := []string{"Dockerfile"}

	// The .dockerignore is half the fix: without it `COPY . .` bakes the host's
	// dependency directory into the image no matter how good the Dockerfile is.
	if ignore != "" {
		ignorePath := filepath.Join(dir, ".dockerignore")
		if _, err := os.Stat(ignorePath); err != nil {
			if err := os.WriteFile(ignorePath, []byte(ignore), 0o644); err != nil {
				return wrote, err
			}
			wrote = append(wrote, ".dockerignore")
		}
	}
	return wrote, nil
}

// dockerfileTemplate returns the Dockerfile body and matching .dockerignore for
// a detected stack. An empty body means "we do not know this stack well enough
// to guess" — better to say so than to write something that fails at build time.
func dockerfileTemplate(dir string, project projectInfo, port int) (dockerfile, dockerignore string) {
	commonIgnore := ".git\n.gitignore\n.env\n.env.*\n!.env.example\nDockerfile\n.dockerignore\ncdnctl.yaml\n"

	switch project.Language {
	case "node":
		if project.Framework == "next" {
			return nextjsDockerfileTemplate(dir, port)
		}
		return genericNodeDockerfileTemplate(dir, port, commonIgnore)

	case "python":
		app := "app:app"
		cmd := fmt.Sprintf(`CMD ["gunicorn", "--bind", "0.0.0.0:%d", "%s"]`, port, app)
		extra := "RUN pip install --no-cache-dir gunicorn\n"
		switch project.Framework {
		case "fastapi":
			cmd = fmt.Sprintf(`CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "%d"]`, port)
			extra = "RUN pip install --no-cache-dir uvicorn\n"
		case "django":
			cmd = fmt.Sprintf(`CMD ["gunicorn", "--bind", "0.0.0.0:%d", "config.wsgi:application"]`, port)
		}
		return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
FROM python:3.12-slim
WORKDIR /app

# Dependencies install inside the image: a local venv or site-packages copied
# from the host carries binaries built for the wrong platform.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
%s
COPY . .

ENV PORT=%d
EXPOSE %d
# Bind 0.0.0.0, not 127.0.0.1: the platform reaches the container from outside
# its loopback interface. Adjust the module path below if your entrypoint
# is not app.py's `+"`app`"+` object.
%s
`, extra, port, port, cmd), commonIgnore + "__pycache__\n*.pyc\n.venv\nvenv\n.pytest_cache\n"

	case "go":
		return goDockerfileTemplate(dir, port, commonIgnore)

	case "php":
		return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
# PHP 8.4: current Laravel and Symfony releases require it. If your
# composer.lock was resolved on another PHP line, set the same one here.
FROM php:8.4-apache
WORKDIR /var/www/html

# unzip lets composer unpack --prefer-dist archives; without it (and without
# git) the install has no way to fetch a package.
RUN apt-get update && apt-get install -y --no-install-recommends unzip \
 && rm -rf /var/lib/apt/lists/*

# Composer installs in two passes. The first copies only the manifest and
# fetches the dependency tree (cached unless composer.json/lock change, and
# runs before any project file exists in the image — fine, since it does not
# touch the autoloader or run scripts yet). The second runs after the full
# source is copied: a classmap or PSR-4 directory that does not exist yet
# builds an autoloader that silently maps zero classes, and post-install
# scripts commonly expect the project's own files to be there.
COPY composer.json composer.lock* ./
RUN if [ -f composer.json ]; then \
      curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer && \
      composer install --no-dev --no-interaction --prefer-dist --no-scripts --no-autoloader; \
    fi

COPY . .
RUN if [ -f composer.json ]; then \
      composer install --no-dev --no-interaction --prefer-dist; \
    fi
RUN chown -R www-data:www-data /var/www/html
%s
# Apache's own default config listens on 80, not the port below — rewrite
# both so the server inside the container actually binds the port cdnctl
# declares for this app (cdnctl.yaml's `+"`port:`"+`, the same one EXPOSE states).
RUN sed -ri "s/^Listen 80$/Listen %d/" /etc/apache2/ports.conf \
 && sed -ri "s/:80>/:%d>/" /etc/apache2/sites-available/000-default.conf
EXPOSE %d
`, phpFrameworkBlock(project.Framework), port, port, port), commonIgnore + "vendor\n"

	case "static":
		root := project.StaticRoot
		if root == "" {
			root = "."
		}
		src := "."
		if root != "." {
			src = root + "/"
		}
		// The agent notes init writes into the project root must not be
		// published along with the site when the root itself is served.
		ignore := commonIgnore + "AGENTS.md\nCLAUDE.md\n"
		return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
FROM nginx:alpine
COPY %s /usr/share/nginx/html
# nginx's own default config listens on 80, not the port below — rewrite it
# so the server inside the container actually binds the port cdnctl declares
# for this app (cdnctl.yaml's `+"`port:`"+`, the same one EXPOSE states).
RUN sed -i "s/listen\s*80;/listen %d;/" /etc/nginx/conf.d/default.conf
# The platform probes /health; a static site has no code to answer it, so
# nginx answers it: a location inserted into the default server, before location /.
RUN sed -i "s#^\(\s*\)location / {#\1location = /health { access_log off; default_type text/plain; return 200 ok; }\n\1location / {#" /etc/nginx/conf.d/default.conf
EXPOSE %d
`, src, port, port), ignore

	default:
		return "", ""
	}
}

// phpFrameworkBlock is the framework-specific part of the PHP template. Laravel
// gets its document root moved to public/, mod_rewrite for its front
// controller, and the MySQL PDO driver; plain PHP keeps Apache's defaults.
// Migrations are not run here: a build has no database, so they belong in the
// app's own release step.
func phpFrameworkBlock(framework string) string {
	if framework != "laravel" {
		return ""
	}
	return `
# Laravel: serve public/ only, so the source tree and .env are never
# web-reachable; mod_rewrite routes every path to public/index.php.
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
RUN sed -ri "s!/var/www/html!${APACHE_DOCUMENT_ROOT}!g" /etc/apache2/sites-available/*.conf \
 && sed -ri "s!/var/www/!${APACHE_DOCUMENT_ROOT}!g" /etc/apache2/apache2.conf /etc/apache2/conf-available/*.conf \
 && a2enmod rewrite \
 && docker-php-ext-install pdo_mysql
`
}

// nextNodeImage is the Node LTS line the generated templates build on. Kept as
// one constant so the Next.js template and the generic node template age the
// same way.
const nextNodeImage = "node:20-alpine"

// nodePMSteps is the handful of per-package-manager commands the Next.js
// template needs: how to install from the checked-in lockfile without
// touching it (CI-style, so a stale lockfile fails loud instead of drifting),
// how to run the build, how to run the production server, and which lockfile
// to copy into the image before `npm ci`/equivalent needs it.
type nodePMSteps struct {
	install     string // keeps devDependencies — needed whenever a build step runs
	prodInstall string // --omit=dev equivalent, for a project with no build step
	build       string
	start       string
	lockfile    string
}

// detectNodePackageManager reads the lockfile the project actually checked
// in — the same signal every JS tool (npm, Vercel, Netlify, CI caches) uses —
// rather than guessing from package.json, which says nothing about which
// client last resolved the tree. Default to npm when no lockfile is present.
func detectNodePackageManager(dir string) string {
	switch {
	case fileExists(dir, "pnpm-lock.yaml"):
		return "pnpm"
	case fileExists(dir, "yarn.lock"):
		return "yarn"
	default:
		return "npm"
	}
}

func fileExists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func nodePackageManagerSteps(pm string) nodePMSteps {
	switch pm {
	case "yarn":
		return nodePMSteps{
			install:     "yarn install --frozen-lockfile || yarn install",
			prodInstall: "yarn install --frozen-lockfile --production || yarn install --production",
			build:       "yarn build",
			start:       "yarn start",
			lockfile:    "yarn.lock*",
		}
	case "pnpm":
		// corepack ships with the node:20 image but is not enabled by default;
		// this is the documented way to get a pinned pnpm without a separate
		// `npm install -g pnpm` (which would install whatever is "latest" the
		// day the image was built, not what the project was resolved with).
		return nodePMSteps{
			install:     "corepack enable && corepack prepare pnpm@latest --activate && (pnpm install --frozen-lockfile || pnpm install)",
			prodInstall: "corepack enable && corepack prepare pnpm@latest --activate && (pnpm install --frozen-lockfile --prod || pnpm install --prod)",
			build:       "pnpm build",
			start:       "pnpm start",
			lockfile:    "pnpm-lock.yaml*",
		}
	default:
		return nodePMSteps{
			install:     "npm ci || npm install",
			prodInstall: "npm ci --omit=dev || npm install --omit=dev",
			build:       "npm run build",
			start:       "npm run start",
			lockfile:    "package-lock.json*",
		}
	}
}

// nodePackageHasScript reports whether package.json declares a non-empty
// script under the given name — the signal for "this project has a build
// step" (or any other script cdnctl needs to decide around).
func nodePackageHasScript(dir, name string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return false
	}
	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if json.Unmarshal(raw, &pkg) != nil {
		return false
	}
	return strings.TrimSpace(pkg.Scripts[name]) != ""
}

// genericNodeDockerfileTemplate covers every Node project that is not
// Next.js (which has its own template above). The defect this fixes: the old
// version never ran a build step at all, so a project whose "start" script
// expects compiled output (`tsc`, esbuild, webpack, ...) shipped the
// unbuilt TypeScript/source straight into the image and crashed on first
// request. It now mirrors the Next.js template's own logic — detect the
// package manager from the checked-in lockfile, and when a "build" script
// exists, install WITH devDependencies (the compiler/bundler is commonly
// one) and run the build before starting. Projects with no build script
// keep the lean --omit=dev install the old template always did.
func genericNodeDockerfileTemplate(dir string, port int, commonIgnore string) (string, string) {
	pm := nodePackageManagerSteps(detectNodePackageManager(dir))
	ignore := commonIgnore + "node_modules\nnpm-debug.log\n.next\ndist\n"

	install := pm.prodInstall
	runBuild := ""
	if nodePackageHasScript(dir, "build") {
		install = pm.install
		runBuild = fmt.Sprintf("RUN %s\n\n", pm.build)
	}

	return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
FROM %[1]s
WORKDIR /app

# Dependencies install inside the image: copying host node_modules ships
# native modules built for your machine, which crash in the container.
COPY package.json %[2]s ./
RUN %[3]s

COPY . .
%[4]sENV PORT=%[5]d
EXPOSE %[5]d
# Listen on 0.0.0.0, not localhost: platform traffic arrives from outside the
# container's loopback interface.
CMD ["sh", "-c", "%[6]s"]
`, nextNodeImage, pm.lockfile, install, runBuild, port, pm.start), ignore
}

// reGoPackageMain matches a Go source file's package clause declaring
// "main" — gofmt always puts it alone on its own line at the top of the
// file, with no leading indentation.
var reGoPackageMain = regexp.MustCompile(`(?m)^package\s+main\s*$`)

// findGoMainPackages returns the directories (relative to dir, "/"-separated,
// "" meaning dir itself) that contain at least one non-test *.go file
// declaring `package main`. A `cmd/*` layout with more than one such
// directory is exactly the case the old Go template got wrong.
func findGoMainPackages(dir string) []string {
	seen := map[string]bool{}
	var mains []string
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if checkSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil || !reGoPackageMain.Match(content) {
			return nil
		}
		rel, err := filepath.Rel(dir, filepath.Dir(path))
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			rel = ""
		}
		if !seen[rel] {
			seen[rel] = true
			mains = append(mains, rel)
		}
		return nil
	})
	sort.Strings(mains)
	return mains
}

// goPrimaryEntrypoint picks which of several `main` packages is the one the
// platform should run to answer HTTP traffic on the declared port. It is a
// guess by necessity — nothing marks one cmd/* binary as "the server" — so
// it prefers the conventional names first, then falls back to whichever
// package's own source matches the same port/listen patterns detectPort
// uses, and finally the alphabetically first directory.
func goPrimaryEntrypoint(dir string, mains []string) string {
	if len(mains) == 0 {
		return ""
	}
	preferred := []string{"server", "api", "web", "app", "http", "main", "cmd"}
	for _, want := range preferred {
		for _, m := range mains {
			if strings.EqualFold(filepath.Base(m), want) {
				return m
			}
		}
	}
	for _, m := range mains {
		pkgDir := dir
		if m != "" {
			pkgDir = filepath.Join(dir, m)
		}
		found := false
		scanProjectFiles(pkgDir, func(_ string, content []byte) {
			if found {
				return
			}
			for _, re := range portPatterns {
				if re.Match(content) {
					found = true
					return
				}
			}
		})
		if found {
			return m
		}
	}
	return mains[0]
}

// goDockerfileTemplate covers Go projects. The defect this fixes: `go build
// -o /out/app ./...` only works when the module builds to a single
// executable — a `cmd/api` + `cmd/worker` layout (several `main` packages)
// makes `-o` ambiguous ("-o" naming one file while `./...` matches several
// mains), and the build either fails outright or (depending on the Go
// version) silently produces the wrong one. With exactly zero or one `main`
// package this keeps the original single-binary shape; with several, it
// builds every one of them into /out — so none are silently dropped — and
// picks one to actually run via goPrimaryEntrypoint, explaining the choice
// in a comment so it's obvious how to run a different one instead.
func goDockerfileTemplate(dir string, port int, commonIgnore string) (string, string) {
	mains := findGoMainPackages(dir)
	if len(mains) <= 1 {
		// Build the main package itself, never ./...: with -o naming a file, ./...
		// fails as soon as the module has any other package ("cannot write
		// multiple packages to non-directory"), i.e. main.go plus internal/.
		target := "."
		if len(mains) == 1 && mains[0] != "" {
			target = "./" + mains[0]
		}
		return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -o /out/app %s

FROM alpine:3.20
COPY --from=build /out/app /app
ENV PORT=%d
EXPOSE %d
CMD ["/app"]
`, target, port, port), commonIgnore
	}

	names := make([]string, 0, len(mains))
	builds := make([]string, 0, len(mains))
	for _, m := range mains {
		name, path := "app", "."
		if m != "" {
			name, path = filepath.Base(m), "./"+m
		}
		names = append(names, name)
		builds = append(builds, fmt.Sprintf("go build -o /out/%s %s", name, path))
	}
	primary := "app"
	if primaryDir := goPrimaryEntrypoint(dir, mains); primaryDir != "" {
		primary = filepath.Base(primaryDir)
	}

	return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
# %[1]d main packages found (%[2]s) — serving traffic through %[3]q.
# Every binary ships in /out; change the CMD line to run a different one.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 sh -c "%[4]s"

FROM alpine:3.20
COPY --from=build /out/ /out/
ENV PORT=%[5]d
EXPOSE %[5]d
CMD ["/out/%[3]s"]
`, len(mains), strings.Join(names, ", "), primary, strings.Join(builds, " && "), port), commonIgnore
}

var reNextStandaloneOutput = regexp.MustCompile(`(?i)output\s*:\s*['"]standalone['"]`)

// nextConfigFiles covers every extension `next.config.*` is allowed to use,
// including the TypeScript config Next.js 15 accepts.
var nextConfigFiles = []string{"next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts"}

// nextConfigIsStandalone reports whether the project opted into Next's
// `output: 'standalone'` build — a trimmed server plus only the node_modules
// the build's own file tracing found it needs, instead of the full
// node_modules tree. The Dockerfile shape differs enough (three stages
// instead of one, a different final CMD) that it has to be known before the
// template is written, not worked around after.
func nextConfigIsStandalone(dir string) bool {
	for _, name := range nextConfigFiles {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if reNextStandaloneOutput.Match(raw) {
			return true
		}
	}
	return false
}

// nextStandaloneHint is the one-line nudge cmdInit prints after writing a
// Next.js Dockerfile when the project has not opted into `output:
// 'standalone'` — the generated image is correct either way, but the
// standalone one is smaller and faster to build. Empty means nothing to say
// (not Next.js, or standalone already set).
func nextStandaloneHint(dir, framework string) string {
	if framework != "next" || nextConfigIsStandalone(dir) {
		return ""
	}
	return T("Add `output: 'standalone'` to next.config.js and re-run `cdnctl init` for a smaller, faster-building image.")
}

// nextjsDockerfileTemplate is split out of the generic node case because a
// Next.js app genuinely needs a different Dockerfile shape, not just a
// different CMD:
//
//   - `next start` reads a `.next` build directory that must exist. The old
//     generic template never ran a build, and its .dockerignore excluded
//     .next from the build context too — so even copying a host build would
//     not have reached the image. The container crash-looped on first
//     request (`next start` immediately exits: "Could not find a production
//     build").
//   - devDependencies are needed to BUILD (typescript, the Next compiler's
//     plugins, etc.) even though they must not ship in a generic node
//     template's --omit=dev install, so this template never passes
//     --omit=dev.
//   - when the project opts into `output: 'standalone'`, Next's own build
//     already traces the minimal node_modules the app needs — shipping the
//     full tree on top of that is pure waste, so that case gets its own
//     multi-stage shape that ends in just the standalone server.
func nextjsDockerfileTemplate(dir string, port int) (dockerfile, dockerignore string) {
	pm := nodePackageManagerSteps(detectNodePackageManager(dir))
	ignore := ".git\n.gitignore\n.env\n.env.*\n!.env.example\nDockerfile\n.dockerignore\ncdnctl.yaml\n" +
		"node_modules\nnpm-debug.log\n.next\n"

	if nextConfigIsStandalone(dir) {
		return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
# Next.js (output: 'standalone'): the build runs inside the image; the final
# stage ships only the trimmed .next/standalone server Next's build already
# traced the dependencies for — the full node_modules tree never reaches it.
FROM %[1]s AS deps
WORKDIR /app
COPY package.json %[2]s ./
RUN %[3]s

FROM %[1]s AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN %[4]s

FROM %[1]s AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup --system --gid 1001 nodejs && adduser --system --uid 1001 nextjs
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static
USER nextjs

# Next.js reads PORT and HOSTNAME from the environment; HOSTNAME must be
# 0.0.0.0 — the platform reaches the container from outside its loopback
# interface, and the standalone server's own default is 127.0.0.1 (silently
# unreachable, not an error) without it.
ENV PORT=%[5]d
ENV HOSTNAME="0.0.0.0"
EXPOSE %[5]d
CMD ["node", "server.js"]
`, nextNodeImage, pm.lockfile, pm.install, pm.build, port), ignore
	}

	return fmt.Sprintf(`# Generated by cdnctl init — edit freely, it is yours now.
# Next.js: the build runs inside the image. Dependencies install inside too —
# copying host node_modules ships native modules built for your machine
# (ERR_DLOPEN_FAILED) — and this install deliberately keeps devDependencies,
# because the build step below needs them (the Next.js compiler, TypeScript,
# etc. are commonly devDependencies).
#
# Tip: add `+"`output: 'standalone'`"+` to next.config.js and re-run `+"`cdnctl init`"+` for
# a smaller image that does not carry the full node_modules tree at runtime.
FROM %[1]s
WORKDIR /app

COPY package.json %[2]s ./
RUN %[3]s

COPY . .
RUN %[4]s

ENV NODE_ENV=production
# Next.js reads PORT and HOSTNAME from the environment; 0.0.0.0 is required —
# the platform reaches the container from outside its loopback interface.
ENV PORT=%[5]d
ENV HOSTNAME="0.0.0.0"
EXPOSE %[5]d
CMD ["sh", "-c", "%[6]s"]
`, nextNodeImage, pm.lockfile, pm.install, pm.build, port, pm.start), ignore
}

// readManifestValue reads one flat key from cdnctl.yaml. The manifest is
// deliberately a handful of top-level scalars, so this stays a line scan rather
// than pulling in a YAML dependency.
func readManifestValue(dir, key string) string {
	raw, err := os.ReadFile(filepath.Join(dir, "cdnctl.yaml"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || !strings.HasPrefix(trimmed, key+":") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trimmed, key+":"))
		if idx := strings.Index(value, " #"); idx >= 0 {
			value = strings.TrimSpace(value[:idx])
		}
		return strings.Trim(value, `"'`+"`")
	}
	return ""
}

// setManifestValue records a key in cdnctl.yaml, appending it when absent.
// Writing the app id after the first deploy is what makes later deploys
// unambiguous: "the app this folder created" instead of "some app with a
// matching name", which is the difference between a routine redeploy and
// overwriting someone else's running service.
func setManifestValue(dir, key, value string) error {
	path := filepath.Join(dir, "cdnctl.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), key+":") {
			lines[i] = key + ": " + value
			return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644)
		}
	}
	body := strings.TrimRight(string(raw), "\n") + "\n" + key + ": " + value + "\n"
	return os.WriteFile(path, []byte(body), 0o644)
}

// printAccountSwitchNextStep continues the sentence `cdnctl accounts use`
// starts. Outside a project folder there is nothing useful to say, so it stays
// quiet; inside one it answers the question the switch was made to answer —
// can this account deploy, and what do I run now.
func printAccountSwitchNextStep(dir string) {
	project := detectProject(dir)
	hasManifest := readManifestValue(dir, "name") != ""
	if project.Language == "unknown" && !hasManifest {
		return
	}

	ent := checkEntitlement()
	switch {
	case !ent.LoggedIn:
		return
	case ent.CheckError != "":
		fmt.Println()
		fmt.Printf(T("→ Whether this account can deploy could not be checked: %s")+"\n", ent.CheckError)
	case !ent.PlatformEnabled:
		fmt.Println()
		fmt.Println(T("→ This account has no package that includes the container platform. `cdnctl init` shows the detail and your options."))
	case !ent.PlatformActive:
		fmt.Println()
		fmt.Println(T("→ The container platform is not active on this account either. Run `cdnctl init` to see your options."))
	case hasManifest:
		fmt.Println()
		fmt.Printf(T("✓ The container platform is ready on this account (%s). Next step: `cdnctl deploy`\n"), ent.PackageName)
	default:
		fmt.Println()
		fmt.Printf(T("✓ The container platform is ready on this account (%s). Next step: `cdnctl init`\n"), ent.PackageName)
	}
}

// ---------- entitlement ----------

type entitlementState struct {
	LoggedIn        bool   `json:"logged_in"`
	PlatformEnabled bool   `json:"platform_enabled"`
	PackageName     string `json:"package_name,omitempty"`
	MaxApps         int    `json:"max_container_apps,omitempty"`
	CheckError      string `json:"check_error,omitempty"`
	// PlatformActive separates "your package allows container apps" from "this
	// account actually has the Managed Container Apps platform". Only the first
	// was ever checked, so init reported "Paket hazır" and deploy then died at
	// upload time with a 409 the user had no way to anticipate.
	PlatformActive bool   `json:"platform_active"`
	ActivateBlock  string `json:"activate_blocked_reason,omitempty"`
	// What the user could switch to instead of being told "no". Accounts here
	// are ones that can already run container apps; SparePackages are packages
	// they have paid for and not yet assigned to any account.
	ReadyAccounts []readyAccount `json:"ready_accounts,omitempty"`
	SparePackages []sparePackage `json:"spare_packages,omitempty"`
	// How many accounts the user has in total, and the uuid when there is
	// exactly one — a brand-new user should not be asked to "select" from a
	// list of one, or to hand-assemble an account the CLI can create for them.
	AccountCount int    `json:"account_count"`
	OnlyAccount  string `json:"only_account,omitempty"`
}

type readyAccount struct {
	UUID  string `json:"uuid"`
	Label string `json:"label,omitempty"`
}

type sparePackage struct {
	Name    string `json:"package_name"`
	MaxApps int    `json:"max_container_apps,omitempty"`
	// The user_orders id — what accounts/store expects as "package" when
	// assigning this purchase to a new account.
	OrderID int `json:"order_id,omitempty"`
}

func checkEntitlement() entitlementState {
	state := entitlementState{}
	cfg := readConfig()
	if cfg.Token == "" {
		return state
	}
	state.LoggedIn = true
	resp, err := requestJSON(http.MethodGet, "accounts", nil)
	if err != nil {
		state.CheckError = err.Error()
		return state
	}
	if refused, reason := apiRefused(resp); refused {
		// No list of packages came, which is not the same as having none: a
		// refusal must never send someone to buy what they may already own.
		state.LoggedIn = httpStatusOf(resp) != http.StatusUnauthorized
		state.CheckError = reason
		return state
	}
	// account_packages is NOT this account's package — the endpoint returns the
	// packages the user has paid for and not yet assigned to any account
	// (its query is literally "account_packages row IS NULL"). Reading it as an
	// entitlement is why init announced "Paket hazır" to someone whose account
	// could not deploy at all. It is still worth reading: an unassigned package
	// is the cheapest way out of a blocked account, so we offer it as a choice.
	packages, _ := resp["account_packages"].([]any)
	for _, raw := range packages {
		pkg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if enabled, ok := pkg["managed_platform_enabled"].(float64); !ok || enabled != 1 {
			continue
		}
		spare := sparePackage{}
		if name, ok := pkg["package_name"].(string); ok {
			spare.Name = name
		}
		if max, ok := pkg["managed_max_container_apps"].(float64); ok {
			spare.MaxApps = int(max)
		}
		if id, ok := pkg["id"].(float64); ok {
			spare.OrderID = int(id)
		}
		state.SparePackages = append(state.SparePackages, spare)
		if !state.PlatformEnabled {
			state.PlatformEnabled = true
			state.PackageName = spare.Name
			state.MaxApps = spare.MaxApps
		}
	}

	// Accounts that already carry the container platform: switching to one of
	// these needs no purchase and no activation.
	if accounts, ok := resp["accounts"].([]any); ok {
		cfg := readConfig()
		state.AccountCount = len(accounts)
		if len(accounts) == 1 {
			if acc, ok := accounts[0].(map[string]any); ok {
				state.OnlyAccount, _ = acc["uuid"].(string)
			}
		}
		for _, raw := range accounts {
			acc, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			enabled := false
			switch flag := acc["platform_apps_enabled"].(type) {
			case bool:
				enabled = flag
			case float64:
				enabled = flag == 1
			}
			uuid, _ := acc["uuid"].(string)
			if !enabled || uuid == "" || uuid == cfg.Account {
				continue
			}
			label, _ := acc["domain"].(string)
			state.ReadyAccounts = append(state.ReadyAccounts, readyAccount{UUID: uuid, Label: label})
		}
	}

	// The selected account's own platform is the primary truth. Deriving
	// "enabled" only from the unassigned-package list has a blind spot at the
	// exact moment of success: assigning the package empties that list, so the
	// freshly provisioned account read as "no platform" one line after we
	// created it.
	if readConfig().Account != "" {
		active, block := containerPlatformActive()
		state.PlatformActive = active
		state.ActivateBlock = block
		if active {
			state.PlatformEnabled = true
		}
	} else if state.PlatformEnabled {
		state.PlatformActive, state.ActivateBlock = containerPlatformActive()
	}
	// When the account really can deploy, its own limits come from the
	// account-scoped preflight — not from the unassigned-package list above,
	// which describes packages sitting in the user's basket rather than
	// anything this account is entitled to.
	if state.PlatformActive {
		if name, max, ok := accountEntitlement(); ok {
			if name != "" {
				state.PackageName = name
			}
			if max > 0 {
				state.MaxApps = max
			}
		}
	}
	return state
}

// accountEntitlement reads the limits the platform will actually enforce for
// the selected account.
func accountEntitlement() (string, int, bool) {
	cfg := readConfig()
	if !accountIDPattern.MatchString(cfg.Account) {
		return "", 0, false
	}
	resp, err := requestJSON(http.MethodGet, "accounts/"+cfg.Account+"/platform/container/preflight", nil)
	if err != nil {
		return "", 0, false
	}
	ent, _ := resp["entitlements"].(map[string]any)
	if ent == nil {
		return "", 0, false
	}
	name, _ := ent["package_name"].(string)
	limits, _ := ent["limits"].(map[string]any)
	max := 0
	if limits != nil {
		if v, ok := limits["max_container_apps"].(float64); ok {
			max = int(v)
		}
	}
	return name, max, true
}

// containerPlatformActive reports whether this account really has the managed
// container platform. The entitlement flag on the package is necessary but not
// sufficient: the platform row is created by a separate activation step, and
// the container endpoints answer 409 until it exists.
//
// It reads accounts/{uuid}/platform, which reports both the platform type and
// the additive platform_apps_enabled flag. Probing the apps listing instead
// looks like it works and is useless: that endpoint does not require the
// platform, so it answers 200 for an account that cannot deploy at all.
func containerPlatformActive() (bool, string) {
	cfg := readConfig()
	if !accountIDPattern.MatchString(cfg.Account) {
		return false, ""
	}
	resp, err := requestJSON(http.MethodGet, "accounts/"+cfg.Account+"/platform", nil)
	if err != nil {
		// Unknown state: do not invent a blocker the user cannot act on.
		return true, ""
	}
	platform, _ := resp["platform"].(map[string]any)
	if platform == nil {
		return false, ""
	}
	kind, _ := platform["type"].(string)
	if kind == "managed-container" {
		return true, ""
	}
	// Container apps can run alongside another delivery type, but only once the
	// additive flag is set — that is what activation does.
	if enabled, ok := platform["platform_apps_enabled"].(bool); ok && enabled {
		return true, ""
	}
	if kind != "" {
		return false, fmt.Sprintf(T("this account runs the %s platform"), kind)
	}
	return false, ""
}

// activateContainerPlatform turns the entitlement into a usable platform. The
// panel button does exactly this call; doing it from the CLI keeps a first
// deploy from dead-ending on a step nobody told the user about.
func activateContainerPlatform() (string, error) {
	cfg := readConfig()
	if cfg.Account == "" {
		return "", fmt.Errorf(T("no account selected"))
	}
	if err := checkAccountID(cfg.Account); err != nil {
		return "", err
	}
	resp, err := requestJSON(http.MethodPost, "accounts/"+cfg.Account+"/platform/enable-apps", map[string]any{})
	if err != nil {
		return "", err
	}
	if status, _ := resp["status"].(string); status != "success" {
		msg, _ := resp["message"].(string)
		if msg == "" {
			msg = "aktivasyon reddedildi"
		}
		return "", fmt.Errorf("%s", msg)
	}
	msg, _ := resp["message"].(string)
	return msg, nil
}

// ensureAccountReady removes the two pieces of busywork a brand-new purchaser
// was handed: "assign your package to an account in the panel" and "now select
// that account". With exactly one account, selecting it is not a decision — it
// is done silently. With zero accounts and exactly one unassigned
// container-platform package, the account is created and the package assigned
// through the same accounts/store endpoint the panel wizard uses (account
// shell, subdomain, managed-container platform, package attach, entitlement
// sync — one call, server-side, atomic). Any ambiguity — several accounts,
// several packages — stays a human decision and falls through to the messages.
func ensureAccountReady(ent *entitlementState, projectName string) {
	cfg := readConfig()
	if cfg.Account != "" || !ent.LoggedIn {
		return
	}

	if ent.AccountCount == 1 && ent.OnlyAccount != "" {
		cfg.Account = ent.OnlyAccount
		if writeConfig(cfg) == nil {
			fmt.Printf(T("✓ Your only account was selected automatically: %s\n"), ent.OnlyAccount)
			refreshed := checkEntitlement()
			*ent = refreshed
		}
		return
	}

	if ent.AccountCount == 0 && len(ent.SparePackages) == 1 && ent.SparePackages[0].OrderID > 0 {
		fmt.Println(T("→ Creating an account and assigning your package to it..."))
		resp, err := requestJSON(http.MethodPost, "accounts/store", map[string]any{
			"withoutDomain":  1,
			"content_source": "hosting",
			"platform_type":  "managed-container",
			"alias":          projectName,
			"package":        ent.SparePackages[0].OrderID,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, T("Could not create the account automatically (%v) — the panel wizard can do it: cdn.com.tr\n"), err)
			return
		}
		uuid := findString(resp, "uuid")
		if uuid == "" {
			fmt.Fprintln(os.Stderr, T("Could not create the account automatically — the panel wizard can do it: cdn.com.tr"))
			return
		}
		cfg.Account = uuid
		if writeConfig(cfg) == nil {
			fmt.Printf(T("✓ Account created, package assigned and selected: %s\n"), uuid)
		}

		// Creation alone leaves the account dark at the edge: platform_apps_enabled
		// is 0 (ca-* routes not generated) and status is 0 (the edge serves the
		// "no service configured" page for inactive accounts). The panel wizard
		// flips both after its own store; so do we — enable-apps is DB-only, and
		// status/1 activates the account and queues the edge config deploy that
		// makes the app's subdomain actually serve.
		if _, err := requestJSON(http.MethodPost, "accounts/"+uuid+"/platform/enable-apps", map[string]any{}); err != nil {
			fmt.Fprintf(os.Stderr, T("warning: could not enable container routes automatically: %v\n"), err)
		}
		if _, err := requestJSON(http.MethodGet, "accounts/"+uuid+"/status/1", nil); err != nil {
			fmt.Fprintf(os.Stderr, T("warning: could not activate the account automatically: %v\n"), err)
		}

		refreshed := checkEntitlement()
		*ent = refreshed
	}
}

// buyNowURL carries the need as context. The panel does not read these parameters
// YET (measured 2026-08-25) — sending them anyway is harmless today and turns into
// package pre-selection the day the page learns to read them.
func buyNowURL(endpoint string) string {
	return strings.TrimRight(endpoint, "/") + "/buy-now?ref=cdnctl&need=container-platform"
}

// ---------- decisions (the negotiation surface) ----------

type decision struct {
	ID       string   `json:"id"`
	Question string   `json:"question"`
	Options  []string `json:"options"`
	Chosen   string   `json:"chosen,omitempty"`
	Flag     string   `json:"flag"`
}

func openDecisions(project projectInfo, ent entitlementState, method string) []decision {
	methods := []string{}
	if project.HasGit {
		methods = append(methods, "git")
	}
	if project.HasCompose {
		methods = append(methods, "compose")
	}
	methods = append(methods, "source (tarball -> platform build; works with a plain folder)")
	decisions := []decision{{
		ID:       "deploy-method",
		Question: T("How should this project be deployed?"),
		Options:  methods,
		Chosen:   method,
		Flag:     "--method",
	}}
	if ent.LoggedIn && ent.CheckError == "" && !ent.PlatformEnabled {
		// This decision is deliberately not answerable with a flag: package choice
		// and payment happen in the browser, on cdn.com.tr, by a human. The agent's
		// move is to hand over the URL and wait — advertising a --package flag here
		// promised an automation that must not exist.
		decisions = append(decisions, decision{
			ID:       "package",
			Question: T("This account has no package with the container platform — which one do you want? (payment happens in the browser, on cdn.com.tr)"),
			Options:  []string{T("have a human pick and pay on the buy-now page, then `cdnctl init --wait` resumes by itself")},
			Flag:     "",
		})
	}
	return decisions
}

// ---------- commands ----------

type initReport struct {
	Project     projectInfo      `json:"project"`
	Agents      []agentInfo      `json:"agents"`
	Entitlement entitlementState `json:"entitlement"`
	Decisions   []decision       `json:"decisions"`
	Findings    []finding        `json:"findings"`
	Wrote       []string         `json:"wrote"`
	Notes       []string         `json:"notes,omitempty"`
	NextSteps   []string         `json:"next_steps"`
}

func cmdInit(args parsedArgs) error {
	dir := option(args, "dir", ".")
	jsonOut := args.Bools["json"]
	dryRun := args.Bools["dry_run"]
	method := option(args, "method", "auto")

	report := initReport{
		Project: detectProject(dir),
		Agents:  detectAgents(dir),
	}
	report.Entitlement = checkEntitlement()

	// --wait: el sıkışmasının dönüş bacağı. Ödeme tarayıcıda biterken cdnctl burada
	// entitlement'ı yoklar ve paket aktifleşir aktifleşmez kaldığı yerden sürer —
	// panel tarafına hiçbir ek uç gerekmeden (accounts list bunu zaten görüyor).
	// Interactive init should not end at "go buy a package and run me again":
	// open the purchase page and wait right here — the same handshake --wait
	// always did, now the default whenever a human is at the terminal.
	if (args.Bools["wait"] || isInteractive()) && report.Entitlement.CheckError == "" && !report.Entitlement.PlatformEnabled {
		cfg := readConfig()
		fmt.Println(T("✗ This account has no package that includes the container platform."))
		fmt.Println(T("  → Purchase: ") + buyNowURL(cfg.Endpoint))
		tryOpenBrowser(buyNowURL(cfg.Endpoint))
		fmt.Println(T("  I will continue here automatically once the payment completes (Ctrl+C to stop waiting)..."))
		deadline := time.Now().Add(30 * time.Minute)
		for time.Now().Before(deadline) {
			time.Sleep(15 * time.Second)
			report.Entitlement = checkEntitlement()
			if report.Entitlement.PlatformEnabled {
				fmt.Printf(T("✓ Package active: %s — continuing.\n\n"), report.Entitlement.PackageName)
				break
			}
			fmt.Println(T("  ... waiting for payment"))
		}
		if !report.Entitlement.PlatformEnabled {
			fmt.Println(T("Timed out: no payment seen. After paying, `cdnctl init` is enough — it resumes where it left off."))
		}
	}
	if !dryRun {
		ensureAccountReady(&report.Entitlement, report.Project.Name)
	}
	report.Findings = runChecks(dir)
	report.Decisions = openDecisions(report.Project, report.Entitlement, method)
	// A database or cache client among the dependencies: say that the platform
	// can provide it and where to declare it. Like the package, this is not a
	// flag: the answer is a line in cdnctl.yaml, written by whoever knows whether
	// the app's database lives here or elsewhere.
	if kinds, phrase := undeclaredAddonNeeds(dir); len(kinds) > 0 {
		text := fmt.Sprintf(T("This project uses %s. Declare it under `addons:` in cdnctl.yaml and `cdnctl deploy` enables it before the first deploy, so the app never starts without it."), phrase)
		report.Decisions = append(report.Decisions, decision{ID: "addons", Question: text, Options: kinds})
		report.Notes = append(report.Notes, text)
	}

	if !dryRun {
		if wrote, err := writeManifest(dir, report.Project, method); err != nil {
			return err
		} else if wrote {
			report.Wrote = append(report.Wrote, "cdnctl.yaml")
		}
		wroteDocker, err := writeDockerfile(dir, report.Project)
		if err != nil {
			return err
		}
		report.Wrote = append(report.Wrote, wroteDocker...)
		if len(wroteDocker) > 0 {
			report.Project.HasDockerfile = true
			if hint := nextStandaloneHint(dir, report.Project.Framework); hint != "" {
				report.Notes = append(report.Notes, hint)
			}
		}
		if !args.Bools["no_agent_bridge"] {
			touched, err := writeAgentBridge(dir, report.Project, report.Agents)
			if err != nil {
				return err
			}
			report.Wrote = append(report.Wrote, touched...)
		}
	}

	cfg := readConfig()
	switch {
	case !report.Entitlement.LoggedIn:
		report.NextSteps = append(report.NextSteps,
			T("`cdnctl login` — opens the browser: sign in there, or register if you have no account; approving links this terminal. A package purchase also finishes in the browser, and `cdnctl init` resumes afterwards."))
	case report.Entitlement.CheckError != "":
		report.NextSteps = append(report.NextSteps,
			fmt.Sprintf(T("Your packages could not be read: %s. Run `cdnctl init` again; nothing has to be bought before that answer."), report.Entitlement.CheckError))
	case !report.Entitlement.PlatformEnabled:
		report.NextSteps = append(report.NextSteps,
			T("A package that includes the container platform is required: ")+buyNowURL(cfg.Endpoint)+T(" (payment in the browser; then `cdnctl init` again — it continues)"))
	case !report.Entitlement.PlatformActive && report.Entitlement.ActivateBlock != "":
		// A different platform type already owns this account; that is a decision
		// for a human, not something the CLI should silently rearrange. Dead-ending
		// there is not enough though — the way out is usually already paid for, so
		// list it.
		report.NextSteps = append(report.NextSteps,
			T("Container apps are not available on this account: ")+report.Entitlement.ActivateBlock+T(" — an account runs a single platform type."))
		for _, acc := range report.Entitlement.ReadyAccounts {
			label := acc.Label
			if label == "" {
				label = acc.UUID
			}
			report.NextSteps = append(report.NextSteps,
				fmt.Sprintf(T("Ready account: %s → `cdnctl accounts use %s`"), label, acc.UUID))
		}
		if len(report.Entitlement.SparePackages) > 0 {
			names := []string{}
			for _, pkg := range report.Entitlement.SparePackages {
				if pkg.MaxApps > 0 {
					names = append(names, fmt.Sprintf("%s (%d app)", pkg.Name, pkg.MaxApps))
				} else {
					names = append(names, pkg.Name)
				}
			}
			report.NextSteps = append(report.NextSteps,
				fmt.Sprintf(T("You own %d package(s) not assigned to any account: %s — assign one to a new account in the panel, then `cdnctl accounts use <uuid>`. No new purchase needed."),
					len(names), strings.Join(names, ", ")))
		}
		if len(report.Entitlement.ReadyAccounts) == 0 && len(report.Entitlement.SparePackages) == 0 {
			report.NextSteps = append(report.NextSteps,
				T("Create a separate account for container apps and assign a package to it (panel → Accounts)."))
		}
	case !report.Entitlement.PlatformActive && readConfig().Account == "":
		// Logged in with no account chosen. Nothing about the platform can be
		// decided yet — every account-scoped check is meaningless — so ask for the
		// account instead of reporting an activation that could not even be tried.
		report.NextSteps = append(report.NextSteps,
			T("No account selected yet — pick one: `cdnctl accounts use <uuid>` (list them: `cdnctl accounts ls`)"))
		for _, acc := range report.Entitlement.ReadyAccounts {
			label := acc.Label
			if label == "" {
				label = acc.UUID
			}
			report.NextSteps = append(report.NextSteps,
				fmt.Sprintf(T("Ready account: %s → `cdnctl accounts use %s`"), label, acc.UUID))
		}
	case !report.Entitlement.PlatformActive:
		// The package allows container apps but the platform was never activated.
		// Do it here: it is one idempotent call, and finding out at upload time
		// (409, mid-deploy) is exactly the dead-end this command exists to avoid.
		if msg, err := activateContainerPlatform(); err != nil {
			report.NextSteps = append(report.NextSteps,
				T("Your package covers container apps but the platform is not active, and activating it automatically failed: ")+err.Error()+T(" — enable Managed Container Apps from the panel."))
		} else {
			report.Entitlement.PlatformActive = true
			if msg != "" {
				report.Notes = append(report.Notes, T("Managed Container Apps has been enabled on this account."))
			}
			report.NextSteps = append(report.NextSteps,
				fmt.Sprintf(T("Package ready (%s, %d app allowance). Next step: `cdnctl deploy` — it builds from source and puts it live (no git, no registry)."),
					report.Entitlement.PackageName, report.Entitlement.MaxApps))
		}
	default:
		report.NextSteps = append(report.NextSteps,
			packageReadyLine(report.Entitlement))
	}
	// Deploy needs a Dockerfile and init could not write one for this stack:
	// say so here rather than letting deploy fail with a message that points
	// back at init, which is a loop with no exit.
	if !report.Project.HasDockerfile && report.Entitlement.PlatformEnabled {
		report.NextSteps = append([]string{
			fmt.Sprintf(T("We have no Dockerfile template for this project type (%s) — write a Dockerfile, then `cdnctl deploy`. (We can template: node, python, go, php, static sites.)"), report.Project.Language),
		}, report.NextSteps...)
	}
	if hasErrors(report.Findings) {
		report.NextSteps = append([]string{T("Fix the `cdnctl check` errors first (otherwise the site will not open after deploy).")}, report.NextSteps...)
	}

	if jsonOut {
		return printJSONValue(report)
	}
	printInitHuman(report)
	return nil
}

func cmdCheck(args parsedArgs) error {
	dir := option(args, "dir", ".")
	findings := runChecks(dir)
	if args.Bools["json"] {
		if err := printJSONValue(map[string]any{"findings": findings, "errors": countSeverity(findings, "error"), "warnings": countSeverity(findings, "warning")}); err != nil {
			return err
		}
	} else {
		if len(findings) == 0 {
			fmt.Println(T("✓ Clean: none of the known deploy blockers were found."))
		}
		for _, f := range findings {
			loc := ""
			if f.File != "" {
				loc = " (" + f.File
				if f.Line > 0 {
					loc += fmt.Sprintf(":%d", f.Line)
				}
				loc += ")"
			}
			fmt.Printf("[%s] %s%s\n        %s\n        → %s\n", strings.ToUpper(f.Severity), f.Rule, loc, f.Message, f.Fix)
		}
	}
	if hasErrors(findings) {
		return errExit(1)
	}
	return nil
}

// findOutsideComments matches a rule against code only, skipping comment lines.
// A comment is documentation, not behaviour: the generated Dockerfile explains
// "bind 0.0.0.0, not 127.0.0.1" and the bind-localhost rule read its own advice
// as the defect, blocking deploy on a file cdnctl had just written. A user
// writing the same note in their own code hit it too.
func findOutsideComments(content []byte, re *regexp.Regexp) []int {
	offset := 0
	for _, line := range bytes.SplitAfter(content, []byte("\n")) {
		trimmed := bytes.TrimLeft(line, " \t")
		isComment := bytes.HasPrefix(trimmed, []byte("#")) ||
			bytes.HasPrefix(trimmed, []byte("//")) ||
			bytes.HasPrefix(trimmed, []byte("*")) ||
			bytes.HasPrefix(trimmed, []byte("/*"))
		if !isComment {
			if loc := re.FindIndex(line); loc != nil {
				return []int{offset + loc[0], offset + loc[1]}
			}
		}
		offset += len(line)
	}
	return nil
}

func hasErrors(findings []finding) bool {
	return countSeverity(findings, "error") > 0
}

func countSeverity(findings []finding, sev string) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

func printInitHuman(r initReport) {
	fmt.Printf(T("Project  : %s (%s"), r.Project.Name, r.Project.Language)
	if r.Project.Framework != "" {
		fmt.Printf("/%s", r.Project.Framework)
	}
	if r.Project.Port != 0 {
		fmt.Printf(", port %d", r.Project.Port)
	}
	fmt.Println(")")
	if len(r.Agents) > 0 {
		names := []string{}
		for _, a := range r.Agents {
			names = append(names, a.Name+" ("+a.Evidence+")")
		}
		fmt.Printf(T("Agents   : %s\n"), strings.Join(names, ", "))
	}
	if r.Entitlement.LoggedIn {
		if r.Entitlement.PlatformEnabled {
			if r.Entitlement.PlatformActive {
				if r.Entitlement.PackageName != "" {
					fmt.Printf(T("Package  : ✓ %s (max %d apps)\n"), r.Entitlement.PackageName, r.Entitlement.MaxApps)
				} else {
					// The account-scoped preflight reports limits but no package
					// name; print what we know instead of "✓  (max 1 app)".
					fmt.Printf(T("Package  : ✓ container platform active (max %d apps)\n"), r.Entitlement.MaxApps)
				}
			} else {
				// Do not dress an unassigned package up as this account's plan:
				// that is the line that told a blocked user everything was ready.
				fmt.Printf(T("Package  : the container platform is not active on this account (unassigned package you own: %s)\n"), r.Entitlement.PackageName)
			}
		} else if r.Entitlement.CheckError != "" {
			fmt.Printf(T("Package  : could not be checked: %s")+"\n", r.Entitlement.CheckError)
		} else {
			fmt.Println(T("Package  : ✗ no container platform"))
		}
	} else {
		fmt.Println(T("Session  : ✗ login required"))
	}
	if n := countSeverity(r.Findings, "error"); n > 0 {
		fmt.Printf(T("Report   : %d ERROR(S), %d warning(s) — detail: cdnctl check\n"), n, countSeverity(r.Findings, "warning"))
	} else if n := countSeverity(r.Findings, "warning"); n > 0 {
		fmt.Printf(T("Report   : %d warning(s) — detail: cdnctl check\n"), n)
	}
	for _, note := range r.Notes {
		fmt.Printf(T("Note     : %s\n"), note)
	}
	if len(r.Wrote) > 0 {
		fmt.Printf(T("Written  : %s\n"), strings.Join(r.Wrote, ", "))
	}
	fmt.Println()
	for _, s := range r.NextSteps {
		fmt.Println("→ " + s)
	}
}

func printJSONValue(v any) error {
	jsonAnswered = true
	data, err := marshalIndentNoHTMLEscape(v)
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func absOrSelf(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		return abs
	}
	return dir
}
