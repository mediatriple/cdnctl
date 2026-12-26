package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of what the review of the parity round found in the commands. The
// ones about `cdnctl mcp` are in fix_mcp_test.go.

// fixRun runs a command line and returns its output and its ending, also when
// the command ends the process itself (resolveAccount and required do).
func fixRun(t *testing.T, line ...string) (stdout, said string, code int) {
	t.Helper()
	previous := exitProcess
	exitProcess = func(code int) { panic(bannerProcessExit{code}) }
	defer func() { exitProcess = previous }()
	stdout, stderr, err := captureOutput(t, func() (err error) {
		defer func() {
			if caught := recover(); caught != nil {
				exit, isExit := caught.(bannerProcessExit)
				if !isExit {
					panic(caught)
				}
				err = errExit(exit.code)
			}
		}()
		return run(line)
	})
	return stdout, stderr + exitMessageOf(err), exitCodeOf(err)
}

// ---- every command: endings and flags ----

// bannerLine is a banner command with the arguments its own line asks for.
func bannerLine(command bannerCommand) []string {
	extra, given := bannerArgs[strings.Join(command.words, " ")]
	if !given {
		extra = bannerRequiredArgs(command)
	}
	return append(append([]string{}, command.words...), extra...)
}

// A command that asked the API and was refused must not end with 0: a script
// goes on as if it had its answer. And with JSON asked for, stdout holds an
// object that says so.
func TestEveryCommandEndsWithTheRefusal(t *testing.T) {
	// logout forgets the token whatever the server says; the updater asks
	// another server.
	skip := map[string]bool{"login": true, "logout": true, "update": true, "configure": true, "init": true, "check": true, "mcp": true, "accounts use": true}
	asked := 0
	for _, command := range bannerCommands(t) {
		name := strings.Join(command.words, " ")
		if skip[name] {
			continue
		}
		line := bannerLine(command)
		plain := bannerRun(t, line)
		if len(plain.requests) == 0 {
			continue
		}
		asked++
		if plain.exit == 0 {
			t.Errorf("cdnctl %s: the API refused and the exit is 0\n%s%s", strings.Join(line, " "), plain.stdout, plain.stderr)
		}
		allowed := append(append([]string{}, commandFlags[command.words[0]]...), jsonAlways...)
		if !containsString(allowed, "json") && !containsString(allowed, "format") && !containsString(jsonAlways, command.words[0]) {
			continue
		}
		if jsonRows(command.words[0], parseArgs(line[1:])) {
			continue
		}
		for _, form := range [][]string{{"--json"}, {"--format", "json"}} {
			if containsString(line, "--format") {
				continue
			}
			got := bannerRun(t, append(append([]string{}, line...), form...))
			var answer map[string]any
			if got.exit == 1 && json.Unmarshal([]byte(got.stdout), &answer) != nil {
				t.Errorf("cdnctl %s %s: a refusal without a JSON object on stdout: %q (stderr %q)", strings.Join(line, " "), strings.Join(form, " "), got.stdout, got.stderr)
			}
			if got.exit == 0 || strings.Contains(got.stderr, "unknown flag") {
				t.Errorf("cdnctl %s %s: exit %d, %s", strings.Join(line, " "), strings.Join(form, " "), got.exit, got.stderr)
			}
		}
	}
	if asked < 120 {
		t.Errorf("only %d commands asked the API: the reader is broken", asked)
	}
}

// --dry-run on a command without one used to be accepted and ignored: `cdn
// domains rm ... --yes --dry-run` deleted the domain.
func TestDryRunIsNeverIgnored(t *testing.T) {
	refused := 0
	for _, command := range bannerCommands(t) {
		able, listed := dryRunCommands[command.words[0]]
		if !listed || containsString(able, strings.Join(command.words[1:], " ")) {
			continue
		}
		line := append(bannerLine(command), "--dry-run")
		got := bannerRun(t, line)
		if got.exit != 2 || len(got.requests) != 0 || !strings.Contains(got.stderr, "--dry-run") {
			t.Errorf("cdnctl %s: exit %d, requests %v, %q", strings.Join(line, " "), got.exit, got.requests, got.stderr)
		}
		refused++
	}
	if refused < 40 {
		t.Errorf("only %d commands were tried", refused)
	}
	fake := newCdnFake(t)
	_, _, code, message := cdnRun(t, "cdn", "domains", "rm", "www.example.com", "--yes", "--dry-run", "--account", "acct-uuid")
	if code != 2 || message != "cdnctl cdn domains rm has no --dry-run. Nothing was sent." || fake.log() != "" {
		t.Errorf("exit %d, %q, calls %q", code, message, fake.log())
	}
}

// An ID goes into the path of a call, and some of the API's plain GETs change
// things ("…/destroy", "…/status/0").
func TestAnIDIsNeverAPieceOfAURL(t *testing.T) {
	fake := newCdnFake(t)
	for _, line := range [][]string{
		{"accounts", "show", "acct-uuid/destroy?x="},
		{"accounts", "show", "--account", "acct-uuid/destroy?x="},
		{"accounts", "use", "acct-uuid/destroy?x="},
		{"cdn", "domains", "list", "--account", "../accounts/acct-uuid/destroy?x="},
		{"purge", "all", "status", "--account", "acct-uuid#"},
		{"waf", "status", "--account", "a b"},
		{"deploy-token", "list", "--account", "acct-uuid/x"},
		{"operations", "list", "--account", "acct-uuid/x"},
		{"container", "apps", "show", "--account", "acct-uuid", "--app", "app-1/restart?x="},
		{"container", "jobs", "run", "--account", "acct-uuid", "--app", "app-1", "--job", "../x"},
		{"object-storage", "buckets", "usage", "--account", "acct-uuid", "--bucket", "b/../../x"},
		{"object-storage", "access-keys", "revoke", "--yes", "--account", "acct-uuid", "--key", "k?x"},
		{"deploy-token", "revoke", "--account", "acct-uuid", "--id", "3/x"},
	} {
		if _, message, code := fixRun(t, line...); code != 2 || message == "" {
			t.Errorf("%v: exit %d, %q; want 2 and a reason", line, code, message)
		}
	}
	t.Setenv("CDN_ACCOUNT", "acct-uuid/destroy?x=")
	if _, _, code := fixRun(t, "cdn", "domains", "list"); code != 2 {
		t.Errorf("a saved account that is no UUID: exit %d", code)
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
}

// `--account ""` is what `--account "$ACCOUNT"` becomes when the variable is
// not set. It used to fall back to the saved account.
func TestAnEmptyAccountIsNotTheSavedOne(t *testing.T) {
	fake := newCdnFake(t)
	t.Setenv("CDN_ACCOUNT", "saved-uuid")
	for _, line := range [][]string{
		{"cdn", "domains", "list", "--account", ""},
		{"cdn", "domains", "list", "--account="},
		{"accounts", "pause", "--yes", "--account", ""},
		{"purge", "all", "--yes", "--account"},
		{"deploy-token", "list", "--account", ""},
		{"deploy", "--account", ""},
		{"operations", "list", "--account", ""},
	} {
		if _, message, code := fixRun(t, line...); code != 2 || !strings.Contains(message, "--account needs a value") {
			t.Errorf("%v: exit %d, %q", line, code, message)
		}
	}
	if fake.log() != "" {
		t.Errorf("requests were sent: %s", fake.log())
	}
}

// The session has ended: every command says how to sign in again, not the
// API's bare "Unauthenticated.".
func TestAnEndedSessionNamesTheWayBack(t *testing.T) {
	inFolder(t, t.TempDir())
	for _, name := range []string{"rule.json", "cert.pem", "key.pem", "ca.pem", "ops.json", "cors.json"} {
		if err := os.WriteFile(name, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	skip := map[string]bool{"login": true, "logout": true, "update": true, "configure": true, "mcp": true}
	asked := 0
	for _, command := range bannerCommands(t) {
		if skip[strings.Join(command.words, " ")] {
			continue
		}
		line := bannerLine(command)
		hits := exitCodeFake(t, 401, `{"message":"Unauthenticated."}`)
		t.Setenv("CDN_ACCOUNT", "acct-uuid")
		stdout, said, code := fixRun(t, line...)
		if command.words[0] == "whoami" || command.words[0] == "init" { // a report on stdout
			said += stdout
		}
		if *hits == 0 {
			continue
		}
		asked++
		// `cert` also runs on a server, with a token of its own to replace.
		if command.words[0] != "cert" && !strings.Contains(said, "cdnctl login") || !strings.Contains(said, "`cdnctl ") && !strings.Contains(said, "cdnctl login") {
			t.Errorf("cdnctl %s: exit %d, %q", strings.Join(line, " "), code, said)
		}
	}
	if asked < 150 {
		t.Errorf("only %d commands asked the API: the reader is broken", asked)
	}
}

func TestAMissingSubcommandIsNamed(t *testing.T) {
	hits := exitCodeFake(t, 200, `{"status":"success"}`)
	t.Setenv("CDN_ACCOUNT", "acct-uuid")
	cases := []struct{ line, want string }{
		{"container", "cdnctl container needs a subcommand. See: cdnctl help container"},
		{"container apps", "cdnctl container apps needs a subcommand. See: cdnctl help container apps"},
		{"container apps bogus --app app-1", "Unknown command: cdnctl container apps bogus. See: cdnctl help container apps"},
		{"object-storage buckets", "cdnctl object-storage buckets needs a subcommand. See: cdnctl help object-storage buckets"},
		{"waf bogus", "Unknown command: cdnctl waf bogus. See: cdnctl help waf"},
		{"files", "cdnctl files needs a subcommand. See: cdnctl help files"},
		{"logs", "cdnctl logs needs a subcommand. See: cdnctl help logs"},
	}
	for _, c := range cases {
		if stdout, said, code := fixRun(t, strings.Fields(c.line)...); code != 2 || !strings.HasSuffix(said, c.want) || stdout != "" {
			t.Errorf("cdnctl %s: exit %d, %q (stdout %d bytes)", c.line, code, said, len(stdout))
		}
	}
	// --help prints that command's lines, not the whole text.
	stdout, _, err := captureOutput(t, func() error { return run([]string{"cdn", "ssl", "--help"}) })
	if err != nil || !strings.Contains(stdout, "cdnctl cdn ssl list") || strings.Contains(stdout, "cdnctl login") {
		t.Errorf("cdn ssl --help: %v\n%s", err, stdout)
	}
	if *hits != 0 {
		t.Errorf("%d requests", *hits)
	}
}

// ---- accounts ----

// `cdnctl accounts pause <uuid>` read the saved account and paused that one.
func TestAccountsWordNamesTheAccount(t *testing.T) {
	const answer = `{"status":"success","message":"Done.","account":{"uuid":"named-uuid","domain":"shop.example.com","status":1}}`
	for _, line := range [][]string{
		{"accounts", "show", "named-uuid"},
		{"accounts", "rename", "named-uuid", "--name", "Shop"},
		{"accounts", "pause", "named-uuid", "--yes"},
		{"accounts", "resume", "named-uuid"},
		{"accounts", "cancel-deletion", "named-uuid"},
		{"accounts", "delete", "named-uuid", "--yes", "--confirmation", "shop.example.com"},
	} {
		requests := mcpAnyAPI(t, 200, answer)
		t.Setenv("CDN_ACCOUNT", "saved-uuid")
		_, _, _ = captureOutput(t, func() error { return run(line) })
		sent := strings.Join(*requests, ", ")
		if !strings.Contains(sent, "named-uuid") || strings.Contains(sent, "saved-uuid") {
			t.Errorf("%v sent %q", line, sent)
		}
		for _, more := range [][]string{{"--account", "other-uuid"}, {"third-uuid"}} {
			*requests = nil
			words := append(append(append([]string{}, line[:3]...), more...), line[3:]...)
			_, _, err := captureOutput(t, func() error { return run(words) })
			if exitCodeOf(err) != 2 || len(*requests) != 0 {
				t.Errorf("%v: exit %d, sent %v; want 2 and nothing", words, exitCodeOf(err), *requests)
			}
		}
	}
}

func TestAccountsAttachPackageNamesTheAccountInItsBody(t *testing.T) {
	const route = "/api/accounts/account_package_change"
	fake := newCdnFake(t)
	fake.on("POST", route, `{"status":"success","message":"Done."}`)
	t.Setenv("CDN_ACCOUNT", "saved-uuid")
	_, _, code, message := cdnRun(t, "accounts", "attach-package", "named-uuid", "--package", "41", "--yes")
	if body := fake.body("POST", route); code != 0 || body["account_uuid"] != "named-uuid" {
		t.Errorf("exit %d, %q, body %v", code, message, body)
	}
}

func TestAccountsCreateSaysWhatTheAPISaid(t *testing.T) {
	line := []string{"accounts", "create", "--package", "41", "--type", "pull", "--domain", "example.com", "--origin", "origin.example.com"}
	exitCodeFake(t, 200, `{"status":"error","message":"The operation failed.","detail":"The domain is on another account."}`)
	_, _, err := captureOutput(t, func() error { return run(line) })
	if said := exitMessageOf(err); exitCodeOf(err) != 1 || !strings.Contains(said, "The domain is on another account.") || strings.Contains(said, "packages list") {
		t.Errorf("detail: %q", said)
	}
	exitCodeFake(t, 200, `{"status":"warning","code":"account_closed","message":"This domain belonged to a closed account."}`)
	_, _, err = captureOutput(t, func() error { return run(line) })
	if said := exitMessageOf(err); strings.Contains(said, "packages list") {
		t.Errorf("a closed domain is no package problem: %q", said)
	}
	exitCodeFake(t, 200, `{"status":"warning","message":"Check your input."}`)
	_, _, err = captureOutput(t, func() error { return run(line) })
	if said := exitMessageOf(err); !strings.Contains(said, "packages list") {
		t.Errorf("a refused package should name the command that lists them: %q", said)
	}
}

func TestPackagesListNeverCallsARefusalAnEmptyList(t *testing.T) {
	for _, format := range []string{"table", "json"} {
		exitCodeFake(t, 401, `{"message":"Unauthenticated."}`)
		stdout, stderr, err := captureOutput(t, func() error { return run([]string{"packages", "list", "--format", format}) })
		if exitCodeOf(err) != 1 || strings.Contains(stderr, "No paid package") || strings.Contains(stdout, `"account_packages"`) || !strings.Contains(exitMessageOf(err), "The paid packages could not be read") {
			t.Errorf("%s, 401: exit %d, %q\n%s", format, exitCodeOf(err), exitMessageOf(err), stdout)
		}
		t.Setenv("CDN_ENDPOINT", closedPort(t))
		_, stderr, err = captureOutput(t, func() error { return run([]string{"packages", "list", "--format", format}) })
		if exitCodeOf(err) != 1 || strings.Contains(stderr, "No paid package") {
			t.Errorf("%s, offline: exit %d, %q", format, exitCodeOf(err), stderr)
		}
	}
}

func TestWhoami(t *testing.T) {
	exitCodeFake(t, 401, `{"message":"Unauthenticated."}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"whoami"}) })
	if exitCodeOf(err) != 1 || !strings.Contains(stdout, "the token was refused, HTTP 401") {
		t.Errorf("rejected token: exit %d\n%s", exitCodeOf(err), stdout)
	}
	exitCodeFake(t, 200, `{"status":"success","user":{"email":"ada@example.com","name":"Ada"}}`)
	stdout, _, err = captureOutput(t, func() error { return run([]string{"whoami", "--json"}) })
	if got := oneJSONObject(t, stdout); err != nil || got["logged_in"] != true || got["user"] != "ada@example.com (Ada)" {
		t.Errorf("json: %v %v", err, got)
	}
}

// ---- dns ----

// The stored type of a name on the CDN is the CDN's own: a CNAME, an A at the
// zone itself. Taken off the CDN with new content, the type follows the content.
func TestDnsClassicNoCdnChoosesTheTypeFromTheContent(t *testing.T) {
	cases := []struct {
		id, content, wantType string
	}{{"12", "203.0.113.9", "A"}, {"12", "2001:db8::9", "AAAA"}, {"12", "origin.example.net", "CNAME"}, {"17", "203.0.113.9", "A"}}
	body := strings.Replace(dnsClassicRecordsBody, "\n]}", `,
 {"id":17,"domain_id":5,"name":"example.com","type":"A","content":"198.51.100.20","ttl":60,"prio":0,"on_cloud":1}
]}`, 1)
	for _, c := range cases {
		fake := dnsClassicFake(t)
		fake.on("GET /api/domain/acct-uuid/example.com", 200, body)
		stdout, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", c.id, "--no-cdn", "--content", c.content, "--account", protectAccount)
		if code != 0 {
			t.Fatalf("%v: exit %d, %q", c, code, message)
		}
		record := childMap(fake.only("POST", "/api/dns_settings/record_update").Body, "record")
		if record["type"] != c.wantType || record["content"] != c.content || !strings.Contains(stdout, " "+c.wantType+" "+c.content) {
			t.Errorf("%v: stored as %v %v\n%s", c, record["type"], record["content"], stdout)
		}
	}

	// A host name at the zone itself would be a CNAME there, and nonsense is
	// neither: refused before the name leaves the CDN.
	for _, c := range [][2]string{{"17", "origin.example.net"}, {"12", "not a host"}} {
		fake := dnsClassicFake(t)
		fake.on("GET /api/domain/acct-uuid/example.com", 200, body)
		_, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", c[0], "--no-cdn", "--content", c[1], "--account", protectAccount)
		if code == 0 || !strings.Contains(message, "Nothing was changed") || fake.count("POST", "/api/") != 0 {
			t.Errorf("%v: exit %d, %q, requests %s", c, code, message, fake.seen())
		}
	}

	// The second write failed: the name is off the CDN by then, and that is said.
	fake := dnsClassicFake(t)
	fake.on("POST /api/dns_settings/record_update", 200, `{"status":"error","message":"The operation failed."}`)
	_, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "example.com", "--id", "12", "--no-cdn", "--content", "203.0.113.9", "--account", protectAccount)
	if code != 1 || !strings.Contains(message, "The name is off the CDN") {
		t.Errorf("half done: exit %d, %q", code, message)
	}
}

// The zone's own name on the CDN is among the rows the API pins, not among the
// records: the list did not show it and no command could name it.
func TestDnsGeoListHoldsTheZonesOwnNameOnTheCdn(t *testing.T) {
	fake := dnsGeoFake(t)
	stdout, _, code, _ := protectRun(t, "dns", "records", "list", "--zone", "geo.example", "--account", protectAccount)
	if code != 0 || !strings.Contains(dnsFlat(stdout), "104 geo.example CNAME 198.51.100.20 198.51.100.21 60") || strings.Contains(stdout, "SOA") {
		t.Fatalf("exit %d\n%s", code, stdout)
	}
	stdout, _, _, _ = protectRun(t, "dns", "records", "list", "--zone", "geo.example", "--type", "MX", "--account", protectAccount)
	if strings.Contains(stdout, "104") {
		t.Errorf("--type MX shows the CNAME:\n%s", stdout)
	}
	fake.calls = nil
	if _, _, code, message := protectRun(t, "dns", "records", "update", "--zone", "geo.example", "--id", "104", "--no-cdn", "--content", "203.0.113.9", "--account", protectAccount); code != 0 {
		t.Fatalf("update --id 104: exit %d, %q", code, message)
	}
	op := dnsOp(t, fake.only("POST", "/api/accounts/acct-uuid/dns/zones/42/changes/preview"), 0)
	if op["op"] != "set_target" || op["name"] != "@" {
		t.Errorf("op: %v", op)
	}
}

// ---- cdn ----

// The preview route takes no app: the save answers a named app with a preview
// of its own, whose token the change needs.
func TestCdnSourceSetWithAnAppConfirmsTheAnsweredPreview(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnSourcePreview, cdnSourcePreviewed)
	asked := strings.NewReplacer(`"status":"success"`, `"status":"confirm","message":"Check the list and confirm."`, `prev-tok`, `app-tok`, `"detail":"shop"`, `"detail":"blog"`).Replace(cdnSourcePreviewed)
	fake.on("POST", cdnSourceSetPath, asked, `{"status":"success","message":"Done."}`)
	stdout, _, code, message := cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--app", "app-2", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "app (blog)") || !strings.Contains(stdout, "Content source is now hosting") {
		t.Fatalf("exit %d, %q\n%s", code, message, stdout)
	}
	sent := fake.sent("POST", cdnSourceSetPath)
	if len(sent) != 2 || sent[0].Body["confirm_token"] != "prev-tok" || sent[1].Body["confirm_token"] != "app-tok" || sent[1].Body["app_uuid"] != "app-2" {
		t.Fatalf("saves: %+v", sent)
	}

	// The account itself changed in between: another domain is on the list.
	fake.reset()
	fake.on("POST", cdnSourceSetPath, strings.Replace(asked, "static.example.com", "new.example.com", 1))
	_, _, code, message = cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--app", "app-2", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "something changed on the account since the preview") || len(fake.sent("POST", cdnSourceSetPath)) != 1 {
		t.Errorf("changed: exit %d, %q, calls %s", code, message, fake.log())
	}
}

// --wait follows the first deploy after a moment read before the save. When
// that moment cannot be read, the deploy already at the edge would pass for the
// new one: the save is not sent.
func TestWaitWithoutAMarkStopsBeforeTheSave(t *testing.T) {
	cases := []struct {
		line []string
		get  map[string]string
	}{
		{[]string{"cdn", "origin", "set", "--timeout", "30"}, map[string]string{cdnOriginShowPath: cdnOriginStored}},
		{[]string{"cdn", "origin", "tls", "set", "--verify", "on"}, map[string]string{cdnOriginTlsPath: cdnOriginTlsState("shared", false, "")}},
		{[]string{"cdn", "source", "set", "hosting", "--yes"}, map[string]string{cdnSourcePreview: cdnSourcePreviewed}},
		{[]string{"cdn", "transfer", "set", "cname", "--yes"}, nil},
		{[]string{"cdn", "ssl", "upload", "--host", "www.example.com", "--cert", "@cert", "--key", "@key"}, map[string]string{cdnSslBase: cdnSslRowsAnswer}},
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"cert": cdnTestCert, "key": cdnTestKey} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range cases {
		fake := newCdnFake(t)
		for path, body := range c.get {
			fake.on("GET", path, body)
		}
		fake.on("GET", cdnStatusPath, cdnAnswer(500, `{"message":"Server Error"}`))
		line := []string{}
		for _, word := range c.line {
			line = append(line, strings.Replace(word, "@", dir+"/", 1))
		}
		_, _, code, message := cdnRun(t, append(line, "--wait", "--account", "acct-uuid")...)
		if code != 1 || !strings.Contains(message, "so nothing was changed") {
			t.Errorf("%v: exit %d, %q", c.line, code, message)
		}
		if log := fake.log(); strings.Contains(log, "POST") || strings.Contains(log, "PUT") || !strings.Contains(log, cdnStatusPath) {
			t.Errorf("%v: calls %s", c.line, log)
		}
	}
	// An account that was never deployed has an empty moment: that is a mark.
	fake := newCdnFake(t)
	fake.on("GET", cdnStatusPath, `{"status":"success","state":"unpublished","config_read_at":null}`)
	if mark, err := cdnDeployMark("acct-uuid"); err != nil || mark != "mark:" {
		t.Errorf("never deployed: %q, %v", mark, err)
	}
}

func TestCdnOriginTlsLeavesTheNameOutForAHostNameOrigin(t *testing.T) {
	state := func(isIP string) string {
		return strings.Replace(cdnOriginTlsState("shared", true, ""), `"verify_name":null,`, `"verify_name":"old.example.com","origin":{"address":"x","is_ip":`+isIP+`},`, 1)
	}
	fake := newCdnFake(t)
	fake.on("PUT", cdnOriginTlsPath, cdnOriginTlsState("off", true, `,"deployed":true`))
	for isIP, want := range map[string]any{"false": nil, "true": "old.example.com"} {
		fake.reset()
		fake.on("GET", cdnOriginTlsPath, state(isIP))
		cdnRun(t, "cdn", "origin", "tls", "set", "--client-cert", "off", "--account", "acct-uuid")
		if body := fake.body("PUT", cdnOriginTlsPath); body["verify_name"] != want {
			t.Errorf("is_ip %s: verify_name %v, want %v", isIP, body["verify_name"], want)
		}
	}
}

func TestCdnRouteDryRunAndTheSwitchedOffFeature(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("POST", cdnDestPath+"/preview", strings.Replace(cdnDestPreview, `"rules":[]`, `"rules":[{"path":"/","kind":"default"}]`, 1))
	stdout, _, code, _ := cdnRun(t, "cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--dry-run", "--format", "json", "--account", "acct-uuid")
	if got := oneJSONObject(t, stdout); code != 0 || childMap(got, "preview")["token"] == nil {
		t.Errorf("--dry-run json: exit %d\n%s", code, stdout)
	}

	refusal := cdnAnswer(422, `{"status":"error","error_code":"invalid_change","message":"The change is not valid."}`)
	fake.on("POST", cdnDestPath+"/preview", refusal)
	fake.on("POST", cdnDestPath+"/verify", refusal)
	for enabled, want := range map[string]string{"false": "This feature is not available on this installation.", "true": "The change is not valid."} {
		fake.on("GET", cdnDestPath, `{"status":"success","enabled":`+enabled+`,`+cdnDestState+`}`)
		for _, line := range [][]string{
			{"cdn", "domains", "route", "www.example.com", "--to", "app:app-1", "--yes", "--account", "acct-uuid"},
			{"cdn", "domains", "verify-route", "www.example.com", "--account", "acct-uuid"},
		} {
			if _, _, code, message := cdnRun(t, line...); code != 1 || !strings.Contains(message, want) {
				t.Errorf("enabled %s, %v: exit %d, %q", enabled, line, code, message)
			}
		}
	}
}

func TestCdnImagesCheckNamesTheStatusWhenThereIsNoMessage(t *testing.T) {
	exitCodeFake(t, 503, `{}`)
	_, _, err := captureOutput(t, func() error {
		return run([]string{"cdn", "images", "check", "--host", "www.example.com", "--account", "acct-uuid"})
	})
	if said := exitMessageOf(err); exitCodeOf(err) != 1 || !strings.Contains(said, "HTTP 503") {
		t.Errorf("exit %d, %q", exitCodeOf(err), said)
	}
}

// ---- security ----

func TestSecurityIPBlockRefusesTheWholeInternet(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("GET /api/accounts/acct-uuid/ip_list", 200, `{"status":"success","ip_lists":{"blacklist":["0.0.0.0/0"]}}`)
	fake.on("POST /api/accounts/acct-uuid/ip_list_update", 200, `{"status":"success","message":"Done."}`)
	block := func(value string, more ...string) (int, string) {
		fake.calls = nil
		_, _, code, message := protectRun(t, append([]string{"security", "ip", "block", value, "--account", protectAccount}, more...)...)
		return code, message
	}
	for _, all := range []string{"0.0.0.0/0", "::/0", "203.0.113.7/0"} {
		if code, message := block(all, "--yes"); code != 2 || !strings.Contains(message, "every address there is") || len(fake.calls) != 0 {
			t.Errorf("%s: exit %d, %q, %s", all, code, message, fake.seen())
		}
	}
	for _, wide := range []string{"203.0.0.0/7", "2001::/15"} {
		if code, message := block(wide); code != 2 || !strings.Contains(message, "--yes") || len(fake.calls) != 0 {
			t.Errorf("%s: exit %d, %q, %s", wide, code, message, fake.seen())
		}
		if code, message := block(wide, "--yes"); code != 0 || fake.count("POST", "/api/") != 1 {
			t.Errorf("%s --yes: exit %d, %q", wide, code, message)
		}
	}
	for _, usual := range []string{"203.0.0.0/8", "2001:db8::/32", "203.0.113.7"} {
		if code, message := block(usual); code != 0 {
			t.Errorf("%s: exit %d, %q", usual, code, message)
		}
	}
	// One that is on the list can always be taken off.
	if _, _, code, message := protectRun(t, "security", "ip", "unblock", "0.0.0.0/0", "--yes", "--account", protectAccount); code != 0 {
		t.Errorf("unblock: exit %d, %q", code, message)
	}
}

// ---- operations, notifications, logs ----

func TestOperationsWithoutAnAnswer(t *testing.T) {
	for _, line := range [][]string{{"operations", "list"}, {"operations", "show", "op-1"}, {"operations", "wait", "op-1", "--timeout", "2"}} {
		for _, format := range []string{"table", "json"} {
			englishMessages(t)
			t.Setenv("CDN_ENDPOINT", closedPort(t))
			t.Setenv("CDN_ACCESS_TOKEN", "test-token")
			t.Setenv("CDN_ACCOUNT", "")
			stdout, stderr, err := captureOutput(t, func() error { return run(append(append([]string{}, line...), "--format", format)) })
			if exitCodeOf(err) != 1 || strings.Contains(stdout+stderr, "No operations") {
				t.Errorf("%v %s: exit %d\n%s%s", line, format, exitCodeOf(err), stdout, stderr)
			}
			if format == "json" {
				oneJSONObject(t, stdout)
			} else if !strings.Contains(exitMessageOf(err), "refused") {
				t.Errorf("%v: %q does not say what went wrong", line, exitMessageOf(err))
			}
		}
	}
}

func TestNotificationsCountWhatTheAPIChanged(t *testing.T) {
	fake := newProtectFake(t)
	fake.on("POST /api/notification/delete_selected_id", 200, `{"status":"success","affected":1}`)
	fake.on("POST /api/notification/read/selectedId", 200, `{"status":"success"}`)
	stdout, stderr, code, _ := protectRun(t, "notifications", "rm", "5", "6", "6", "--yes")
	if code != 0 || !strings.Contains(stdout, "Deleted 1 notifications.") || !strings.Contains(stderr, "1 of the ids are not notifications of yours.") {
		t.Errorf("exit %d\n%s%s", code, stdout, stderr)
	}
	// An installation that does not count yet.
	if stdout, _, _, _ = protectRun(t, "notifications", "read", "5", "6"); !strings.Contains(stdout, "Marked 2 notifications as read.") {
		t.Errorf("without a count: %s", stdout)
	}
}

func TestLogsAndWafLogsRefusals(t *testing.T) {
	for _, line := range [][]string{{"logs", "status"}, {"logs", "list"}, {"waf", "logs"}} {
		for _, format := range []string{"table", "json"} {
			exitCodeFake(t, 403, `{"status":"error","message":"Your role is read-only."}`)
			stdout, _, err := captureOutput(t, func() error {
				return run(append(append([]string{}, line...), "--account", "acct-uuid", "--format", format))
			})
			if exitCodeOf(err) != 1 || !strings.Contains(exitMessageOf(err), "Your role is read-only.") || (format == "json") != strings.Contains(stdout, "read-only") {
				t.Errorf("%v %s: exit %d, %q\n%s", line, format, exitCodeOf(err), exitMessageOf(err), stdout)
			}
		}
	}
}

// ---- container and storage ----

const jobPath = "accounts/acct/platform/container/apps/app-1/scheduled-jobs"

func TestJobRunFollowsItsOwnRun(t *testing.T) {
	job := func(status, ran string) string {
		return `{"status":"success","scheduled_jobs":[{"uuid":"job-1","status":"` + status + `","last_run_at":` + ran + `}]}`
	}
	run1 := func(t *testing.T, posted string, code int, lists ...string) (int, map[string]any, []string) {
		fake := newCdnFake(t)
		answers := make([]any, 0, len(lists))
		for _, list := range lists {
			answers = append(answers, list)
		}
		fake.on("GET", "/api/"+jobPath, answers...)
		fake.on("POST", "/api/"+jobPath+"/job-1/run", cdnAnswer(code, posted))
		stdout, _, exit, _ := cdnRun(t, "container", "jobs", "run", "--account", "acct", "--app", "app-1", "--job", "job-1", "--wait", "--interval", "0", "--timeout", "2")
		return exit, oneJSONObject(t, stdout), strings.Split(fake.log(), ", ")
	}
	const queued = `{"status":"success","message":"Scheduled job run queued."}`
	const before, after = `"2026-12-25T09:00:00+03:00"`, `"2026-12-25T10:00:00+03:00"`

	// The run before failed: its state is not this run's.
	exit, answer, _ := run1(t, queued, 202, job("failed", before), job("failed", before), job("running", after), job("enabled", after))
	if exit != 0 || answer["status"] != true {
		t.Errorf("an old failure: exit %d, %v", exit, answer)
	}
	// The run before succeeded, this one fails.
	exit, answer, _ = run1(t, queued, 202, job("enabled", before), job("enabled", before), job("failed", after))
	if exit != 1 || answer["message"] != "Scheduled job failed." {
		t.Errorf("an old success: exit %d, %v", exit, answer)
	}
	// Refused: exit 1 and no waiting.
	exit, answer, log := run1(t, `{"status":"error","message":"Scheduled job not found"}`, 404, job("enabled", before))
	if exit != 1 || answer["message"] != "Scheduled job not found" || len(log) != 2 {
		t.Errorf("refused: exit %d, %v, %v", exit, answer, log)
	}
	exitCodeFake(t, 403, `{"status":"error","message":"no"}`)
	_, _, err := captureOutput(t, func() error {
		return run([]string{"container", "jobs", "run", "--account", "acct", "--app", "app-1", "--job", "job-1"})
	})
	if exitCodeOf(err) != 1 {
		t.Errorf("refused without --wait: exit %d", exitCodeOf(err))
	}
}

// A wait ends at a refusal that asking again does not change, and goes on
// through one that may pass.
func TestAWaitEndsAtARefusal(t *testing.T) {
	const status = "/api/accounts/acct/platform/container/apps/app-1/status"
	line := []string{"container", "apps", "wait", "--account", "acct", "--app", "app-1", "--interval", "0", "--timeout", "5"}
	fake := newCdnFake(t)
	fake.on("GET", status, cdnAnswer(404, `{"status":"error","message":"App not found."}`))
	stdout, _, code, _ := cdnRun(t, line...)
	if code != 1 || oneJSONObject(t, stdout)["message"] != "App not found." || len(fake.sent("GET", status)) != 1 {
		t.Errorf("404: exit %d, %d requests\n%s", code, len(fake.sent("GET", status)), stdout)
	}
	fake = newCdnFake(t)
	fake.on("GET", status, cdnAnswer(502, `{}`), cdnAnswer(429, `{}`), `{"status":"success","app":{"status":"running"}}`)
	if stdout, _, code, _ = cdnRun(t, line...); code != 0 {
		t.Errorf("a passing 502: exit %d\n%s", code, stdout)
	}
}

func TestBackupsRestoreTellsTheReasonAndNeverTheInternals(t *testing.T) {
	line := []string{"container", "backups", "restore", "--account", "acct", "--addon", "shop-pg", "--file", "shop-pg-20261225.sql.gz.enc", "--confirmation", "shop"}
	const internal = `"status":false,"message":"SERVER_API request failed","request_url":"https://internal.example/api/container-apps/db-restore","timeout":30,"exception_class":"GuzzleHttp\\Exception\\X","error":"cURL error for https://internal.example/"`
	cases := []struct {
		name, body, want string
		status           int
		unknown          bool
	}{
		{"the service's own no", `{` + internal + `,"http_status":422,"response_body":"{\"status\":false,\"message\":\"Restore failed.\",\"output\":\"pg_restore: error: out of memory\"}"}`, "The backup was not restored: Restore failed.\npg_restore: error: out of memory", 200, false},
		{"no answer", `{` + internal + `}`, "Do not start another one.", 200, true},
		{"the service broke", `{` + internal + `,"http_status":502,"response_body":"<html>"}`, "Do not start another one.", 200, true},
		{"the panel says so itself", `{"status":false,"error_code":"restore_result_unknown","message":"No result came back."}`, "Do not start another one.", 200, true},
		{"a gateway in front", `<html>504</html>`, "Do not start another one.", 504, true},
		{"a refusal of the panel", `{"status":"error","message":"Your role is read-only."}`, "The backup was not restored: Your role is read-only.", 403, false},
	}
	for _, c := range cases {
		for _, person := range []bool{true, false} {
			rec := backupsFake(t)
			rec.on("POST "+containerBase+"/db-restore", c.status, c.body)
			previous := platformTerminal
			platformTerminal = func() bool { return person }
			stdout, stderr, err := captureOutput(t, func() error { return run(line) })
			platformTerminal = previous
			if exitCodeOf(err) != 1 || !strings.Contains(exitMessageOf(err), c.want) {
				t.Errorf("%s: exit %d, %q", c.name, exitCodeOf(err), exitMessageOf(err))
			}
			if all := stdout + stderr + exitMessageOf(err); strings.Contains(all, "internal.example") || strings.Contains(all, "SERVER_API") {
				t.Errorf("%s: the internal call is printed:\n%s", c.name, all)
			}
			if !person {
				if got := oneJSONObject(t, stdout); (got["error_code"] == "restore_result_unknown") != c.unknown || got["status"] != false {
					t.Errorf("%s: json %v", c.name, got)
				}
			}
		}
	}
}

func TestBucketsCreateLooksAtTheBucket(t *testing.T) {
	line := []string{"object-storage", "buckets", "create", "--account", "acct", "--name", "media"}
	exitCodeFake(t, 202, `{"status":"success","bucket":{"uuid":"b-9","name":"media","status":"failed","last_error":"The name is taken."}}`)
	stdout, _, err := captureOutput(t, func() error { return run(line) })
	if said := exitMessageOf(err); exitCodeOf(err) != 1 || !strings.Contains(said, "The name is taken.") || !strings.Contains(said, "buckets retry --bucket b-9") || oneJSONObject(t, stdout)["bucket"] == nil {
		t.Errorf("failed: exit %d, %q", exitCodeOf(err), said)
	}
	exitCodeFake(t, 202, `{"status":"success","bucket":{"uuid":"b-9","name":"media","status":"pending"}}`)
	_, stderr, err := captureOutput(t, func() error { return run(line) })
	if err != nil || !strings.Contains(stderr, "still being created") {
		t.Errorf("pending: %v, %q", err, stderr)
	}
}

func TestDownloadKeepsThePermissionsOfTheFileItReplaces(t *testing.T) {
	target := filepath.Join(t.TempDir(), "secret.env")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeDownloaded(target, []byte("new"), true); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0o600 {
		t.Errorf("a private file became %v", info.Mode().Perm())
	}
	fresh := filepath.Join(t.TempDir(), "a.css")
	if err := writeDownloaded(fresh, []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(fresh); info.Mode().Perm() != 0o644 {
		t.Errorf("a new file is %v, want 0644", info.Mode().Perm())
	}
}

func TestDeployTokenCreateRefused(t *testing.T) {
	exitCodeFake(t, 403, `{"status":"error","message":"Only the owner can create one."}`)
	stdout, _, err := captureOutput(t, func() error { return run([]string{"deploy-token", "create", "--account", "acct"}) })
	if exitCodeOf(err) != 1 || oneJSONObject(t, stdout)["message"] != "Only the owner can create one." {
		t.Errorf("exit %d\n%s", exitCodeOf(err), stdout)
	}
}

func TestImportsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "dump.sql")
	if err := os.WriteFile(file, []byte("select 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"database", "files"} {
		exitCodeFake(t, 422, `{"status":"error","message":"The add-on is not ready."}`)
		_, _, err := captureOutput(t, func() error {
			return run([]string{"container", "imports", what, "--account", "acct", "--app", "app-1", "--file", file})
		})
		if exitCodeOf(err) != 1 {
			t.Errorf("imports %s: exit %d", what, exitCodeOf(err))
		}
	}
}

// ---- rules ----

// "(set)" in an origin header stands for the stored value, on an update only.
func TestRuleOriginHeadersMarkedSetKeepTheStoredValue(t *testing.T) {
	stored := `{"type":["http"],"path_regex":"/","server_domain_names":["www.example.com"],"proxy_origin_headers":"X-Origin-Key s3cret-value\nX-Country $geoip_country"}`
	fake := newCdnFake(t)
	fake.on("GET", cdnRulesBase+"/71/edit", `{"status":"success","id":71,"rule":`+stored+`,"masked":[]}`)
	fake.on("POST", cdnRulesBase+"/validate", `{"status":"success","valid":true}`)
	fake.on("POST", cdnRulesBase+"/71/update", `{"status":"success","advanced_management":{"id":71},`+cdnReceipt+`}`)
	file := cdnRuleFile(t, `{"type":["http"],"path_regex":"/","server_domain_names":["www.example.com"],"proxy_origin_headers":"x-origin-key (set)\nX-New 1"}`)
	if _, _, code, message := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid"); code != 0 {
		t.Fatalf("exit %d, %q", code, message)
	}
	for _, route := range []string{"/validate", "/71/update"} {
		if got := fake.body("POST", cdnRulesBase+route)["proxy_origin_headers"]; got != "X-Origin-Key s3cret-value\nX-New 1" {
			t.Errorf("%s was sent %q", route, got)
		}
	}

	// No such stored header, or a new rule: nothing is saved.
	fake.reset()
	file = cdnRuleFile(t, `{"type":["http"],"proxy_origin_headers":"X-Other (set)"}`)
	if _, _, code, message := cdnRun(t, "cdn", "advanced-rules", "update", "--id", "71", "--file", file, "--account", "acct-uuid"); code != 2 || !strings.Contains(message, "X-Other") {
		t.Errorf("unknown header: exit %d, %q", code, message)
	}
	if _, _, code, message := cdnRun(t, "cdn", "advanced-rules", "create", "--file", file, "--account", "acct-uuid"); code != 2 || !strings.Contains(message, "proxy_origin_headers") {
		t.Errorf("a new rule: exit %d, %q", code, message)
	}
	if strings.Contains(fake.log(), "POST") {
		t.Errorf("calls: %s", fake.log())
	}
}

// ---- entitlement ----

func TestEntitlementRefusalIsNotAMissingPackage(t *testing.T) {
	exitCodeFake(t, 401, `{"message":"Unauthenticated."}`)
	if got := checkEntitlement(); got.LoggedIn || got.CheckError == "" {
		t.Errorf("401: %+v", got)
	}
	exitCodeFake(t, 500, `{"message":"Server Error"}`)
	if got := checkEntitlement(); !got.LoggedIn || got.CheckError != "Server Error" || got.PlatformEnabled {
		t.Errorf("500: %+v", got)
	}
	dir := t.TempDir()
	stdout, _, _ := captureOutput(t, func() error { return run([]string{"init", "--dir", dir, "--dry-run", "--json"}) })
	if strings.Contains(stdout, "buy-now") || !strings.Contains(stdout, "Your packages could not be read") {
		t.Errorf("init sends someone to buy after a server error:\n%s", stdout)
	}
}
