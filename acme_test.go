package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// `cdnctl acme hook auth|cleanup`, `acme certbot-command` and `acme-token` against a fake of
// /api/accounts/{uuid}/acme/* (and its /acme-token twin): what certbot runs on the customer's
// server to get a Let's Encrypt certificate through DNS-01.

const acmeTestAccount = "acc-712"
const acmeTestValue = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type acmeRecorded struct {
	Method, Path, Query, Auth, Lang string
	Body                            map[string]any
}

type acmeAPI struct {
	mu       sync.Mutex
	requests []acmeRecorded

	putCode, deleteCode int
	put, del            string
	statuses            []string // answered one per GET status; the last repeats
	statusCodes         []int
	tokens              string
}

func newAcmeAPI(t *testing.T, token string) *acmeAPI {
	t.Helper()
	api := &acmeAPI{
		putCode: http.StatusCreated, put: `{"status":"success","fqdn":"_acme-challenge.example.com","zone":"example.com","written":true,"expires_in":7200}`,
		deleteCode: http.StatusOK, del: `{"status":"success","removed":1}`,
		statuses: []string{acmeStatus(true, 2, 2)},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		api.mu.Lock()
		api.requests = append(api.requests, acmeRecorded{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"), Lang: r.Header.Get("Accept-Language"), Body: body})
		polls := 0
		for _, req := range api.requests {
			if strings.HasSuffix(req.Path, "/acme/txt/status") {
				polls++
			}
		}
		api.mu.Unlock()

		code, answer := http.StatusNotFound, `{"message":"no such route"}`
		switch {
		case strings.HasSuffix(r.URL.Path, "/acme/txt/status") && r.Method == http.MethodGet:
			i := polls - 1
			if i >= len(api.statuses) {
				i = len(api.statuses) - 1
			}
			code, answer = http.StatusOK, api.statuses[i]
			if i < len(api.statusCodes) && api.statusCodes[i] != 0 {
				code = api.statusCodes[i]
			}
		case strings.HasSuffix(r.URL.Path, "/acme/txt") && r.Method == http.MethodPost:
			code, answer = api.putCode, api.put
		case strings.HasSuffix(r.URL.Path, "/acme/txt") && r.Method == http.MethodDelete:
			code, answer = api.deleteCode, api.del
		case strings.HasSuffix(r.URL.Path, "/acme/tokens") && r.Method == http.MethodPost:
			code, answer = http.StatusCreated, `{"status":"success","token_id":5,"token":"cdnctl_acme_0123456789abcdefghij0123456789abcdefghij","note":"x"}`
		case strings.HasSuffix(r.URL.Path, "/acme/tokens") && r.Method == http.MethodGet:
			code, answer = http.StatusOK, `{"status":"success","tokens":[{"id":5,"name":"web1","prefix":"cdnctl_acme_0123"}]}`
		case strings.HasSuffix(r.URL.Path, "/acme/tokens/5/revoke") && r.Method == http.MethodPost:
			code, answer = http.StatusOK, `{"status":"success","token_id":5,"revoked":true}`
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		fmt.Fprint(w, answer)
	}))
	t.Cleanup(srv.Close)

	t.Setenv("HOME", t.TempDir())
	t.Setenv("CDN_ENDPOINT", "")
	t.Setenv("CDN_ACCESS_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "")
	t.Setenv("CDNCTL_ENDPOINT", srv.URL)
	t.Setenv("CDNCTL_TOKEN", token)
	t.Setenv("CDNCTL_LANG", "en")
	t.Setenv("CERTBOT_DOMAIN", "example.com")
	t.Setenv("CERTBOT_VALIDATION", acmeTestValue)
	previous := langOverride
	langOverride = ""
	t.Cleanup(func() { langOverride = previous })

	// A fake clock: each pause moves it on, so a 180-second wait takes no time.
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	oldNow, oldSleep, oldInterval, oldWait := acmeNow, acmeSleep, acmePollInterval, acmeWaitDefault
	acmeNow = func() time.Time { return now }
	acmeSleep = func(d time.Duration) { now = now.Add(d) }
	t.Cleanup(func() { acmeNow, acmeSleep, acmePollInterval, acmeWaitDefault = oldNow, oldSleep, oldInterval, oldWait })
	return api
}

func acmeStatus(ready bool, readyCount, total int, warnings ...map[string]any) string {
	if warnings == nil {
		warnings = []map[string]any{}
	}
	raw, _ := json.Marshal(map[string]any{"status": "success", "zone": "example.com", "ready": ready, "servers_ready": readyCount, "servers_total": total, "warnings": warnings})
	return string(raw)
}

func (api *acmeAPI) calls() []acmeRecorded {
	api.mu.Lock()
	defer api.mu.Unlock()
	return append([]acmeRecorded{}, api.requests...)
}

func acmeArgs(positionals []string, options map[string]string, bools ...string) parsedArgs {
	opts := map[string]string{}
	for key, value := range options {
		opts[key] = value
	}
	flags := map[string]bool{}
	for _, key := range bools {
		flags[key] = true
		opts[key] = "true"
	}
	return parsedArgs{Positionals: positionals, Options: opts, Bools: flags, Multi: map[string][]string{}}
}

func acmeHook(step string) parsedArgs {
	return acmeArgs([]string{"hook", step}, map[string]string{"account": acmeTestAccount})
}

// auth publishes the value certbot gave and returns only when every server answers it, with
// nothing on stdout (certbot hands stdout to cleanup) and, on success, nothing on stderr either:
// certbot shows any hook stderr under "ran with error output".
func TestAcmeHookAuthPublishesAndWaitsUntilEveryServerAnswers(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	api.statuses = []string{acmeStatus(false, 0, 2), acmeStatus(false, 1, 2), acmeStatus(true, 2, 2)}

	stdout, stderr, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if err != nil {
		t.Fatalf("hook auth: %v\n%s", err, stderr)
	}
	if stdout != "" || stderr != "" {
		t.Errorf("a successful hook says nothing: stdout %q, stderr %q", stdout, stderr)
	}
	calls := api.calls()
	if len(calls) != 4 {
		t.Fatalf("want 1 POST + 3 status polls, got %+v", calls)
	}
	post := calls[0]
	if post.Method != http.MethodPost || post.Path != "/api/accounts/"+acmeTestAccount+"/acme/txt" {
		t.Fatalf("first call = %s %s", post.Method, post.Path)
	}
	if post.Body["fqdn"] != "_acme-challenge.example.com" || post.Body["value"] != acmeTestValue || post.Auth != "Bearer user-token" || post.Lang != "en" {
		t.Errorf("POST = %+v", post)
	}
	if !strings.Contains(calls[1].Query, "fqdn=_acme-challenge.example.com") || !strings.Contains(calls[1].Query, "value="+acmeTestValue) {
		t.Errorf("status query = %q", calls[1].Query)
	}
}

// --verbose (or CDNCTL_ACME_VERBOSE=1) shows the progress as it happens, on stderr only.
func TestAcmeHookAuthVerboseShowsTheProgress(t *testing.T) {
	for _, how := range []string{"flag", "env"} {
		t.Run(how, func(t *testing.T) {
			api := newAcmeAPI(t, "user-token")
			api.statuses = []string{acmeStatus(false, 0, 2), acmeStatus(false, 1, 2), acmeStatus(true, 2, 2)}
			args := acmeHook("auth")
			if how == "flag" {
				args.Bools["verbose"] = true
				args.Options["verbose"] = "true"
			} else {
				t.Setenv("CDNCTL_ACME_VERBOSE", "1")
			}
			stdout, stderr, err := captureOutput(t, func() error { return cmdAcme(args) })
			if err != nil || stdout != "" {
				t.Fatalf("err %v, stdout %q", err, stdout)
			}
			for _, want := range []string{"Published _acme-challenge.example.com in example.com", "1 of 2 nameservers answer it (5 s)", "Ready: 2 of 2 nameservers answer it (10 s)."} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr lacks %q:\n%s", want, stderr)
				}
			}
		})
	}
}

// A failure after some progress tells the whole story: the kept progress lines, then the panel's
// message with its code (in the error the caller prints to stderr).
func TestAcmeHookAuthFailureShowsTheProgressAndThePanelMessage(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	api.statuses = []string{acmeStatus(false, 1, 2), `{"status":"error","code":"zone_not_live","message":"The nameservers of example.com do not point to CDN.com.tr yet."}`}
	api.statusCodes = []int{http.StatusOK, http.StatusForbidden}

	stdout, stderr, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if exitCode(err) != 1 || stdout != "" {
		t.Fatalf("exit %d (%v), stdout %q", exitCode(err), err, stdout)
	}
	for _, want := range []string{"Published _acme-challenge.example.com", "1 of 2 nameservers answer it"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	for _, want := range []string{"Could not check _acme-challenge.example.com", "do not point to CDN.com.tr yet", "(zone_not_live)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
}

// certbot gives example.com for *.example.com; a trailing dot or a "*." never reaches the name.
func TestAcmeHookAuthNamesTheChallengeOfTheBaseDomain(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	t.Setenv("CERTBOT_DOMAIN", "*.Example.com.")

	if _, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) }); err != nil {
		t.Fatal(err)
	}
	if got := api.calls()[0].Body["fqdn"]; got != "_acme-challenge.example.com" {
		t.Errorf("fqdn = %v", got)
	}
}

// An acme-only token goes to the /acme-token surface, the only place it is accepted.
func TestAcmeHookUsesTheAcmeTokenSurface(t *testing.T) {
	api := newAcmeAPI(t, "cdnctl_acme_secret")

	if _, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("cleanup")) }); err != nil {
		t.Fatal(err)
	}
	for _, call := range api.calls() {
		if !strings.HasPrefix(call.Path, "/api/acme-token/accounts/"+acmeTestAccount+"/acme/txt") || call.Auth != "Bearer cdnctl_acme_secret" {
			t.Errorf("%s %s (%s) is not on the acme-token surface", call.Method, call.Path, call.Auth)
		}
	}
}

func TestEndpointSendsEachTokenToItsSurface(t *testing.T) {
	cases := map[string]string{
		"cdnctl_acme_x": "https://cdn.com.tr/api/acme-token/accounts/u/acme/txt",
		"cdnctl_x":      "https://cdn.com.tr/api/deploy-token/accounts/u/acme/txt",
		"eyJ-user":      "https://cdn.com.tr/api/accounts/u/acme/txt",
	}
	for token, want := range cases {
		if got := endpoint(config{Endpoint: "https://cdn.com.tr", Token: token}, "accounts/u/acme/txt"); got != want {
			t.Errorf("%s: %s, want %s", token, got, want)
		}
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CDN_ACCESS_TOKEN", "cdnctl_acme_x")
	if deployTokenInUse() {
		t.Error("an acme token is not a deploy token")
	}
}

// A refusal stops at once with exit 1 and the panel's message and code; no polling.
func TestAcmeHookAuthRefusalExitsOne(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	api.putCode = http.StatusForbidden
	api.put = `{"status":"error","code":"zone_not_live","message":"The nameservers of example.com do not point to CDN.com.tr yet.","zone":"example.com"}`

	_, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if exitCode(err) != 1 {
		t.Fatalf("exit = %d (%v), want 1", exitCode(err), err)
	}
	for _, want := range []string{"Could not publish _acme-challenge.example.com", "do not point to CDN.com.tr yet", "(zone_not_live)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if len(api.calls()) != 1 {
		t.Errorf("no status poll after a refusal: %+v", api.calls())
	}
}

func TestAcmeHookAuthRefusedTokenSaysHowToMakeOne(t *testing.T) {
	api := newAcmeAPI(t, "cdnctl_acme_revoked")
	api.putCode = http.StatusUnauthorized
	api.put = `{"status":"error","code":"token_invalid","message":"Invalid or revoked ACME token."}`

	_, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "cdnctl acme-token create") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
}

// Never ready within --timeout: exit 1 after the deadline, saying what to do.
func TestAcmeHookAuthGivesUpAtItsTimeout(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	api.statuses = []string{acmeStatus(false, 1, 2)}

	args := acmeHook("auth")
	args.Options["timeout"] = "30"
	_, stderr, err := captureOutput(t, func() error { return cmdAcme(args) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "after 30 s") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if polls := len(api.calls()) - 1; polls < 5 || polls > 7 {
		t.Errorf("polled %d times in 30 s at a 5 s interval", polls)
	}
	if strings.Count(stderr, "1 of 2 nameservers") != 1 || !strings.Contains(stderr, "Published _acme-challenge.example.com") {
		t.Errorf("on a timeout the kept progress is shown, an unchanged line once:\n%s", stderr)
	}

	for _, bad := range []string{"0", "abc", "601"} {
		args.Options["timeout"] = bad
		if _, _, err := captureOutput(t, func() error { return cmdAcme(args) }); exitCode(err) != 2 {
			t.Errorf("--timeout %s: exit %d", bad, exitCode(err))
		}
	}
}

// A 429 on status waits the Retry-After and goes on; CAA warnings are shown once.
func TestAcmeHookAuthWaitsOutTheRateLimitAndShowsWarnings(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	caa := map[string]any{"code": "caa_blocks_letsencrypt", "name": "example.com", "message": "The CAA records of example.com do not allow Let's Encrypt."}
	api.statuses = []string{`{"status":"error","code":"rate_limited","retry_after":20}`, acmeStatus(false, 1, 2, caa), acmeStatus(true, 2, 2, caa)}
	api.statusCodes = []int{http.StatusTooManyRequests}

	_, quiet, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if err != nil {
		t.Fatalf("%v\n%s", err, quiet)
	}
	if strings.TrimSpace(quiet) != "Warning: The CAA records of example.com do not allow Let's Encrypt." {
		t.Errorf("without --verbose only the CAA warning, once (Let's Encrypt refuses after the hook):\n%s", quiet)
	}

	api = newAcmeAPI(t, "user-token")
	api.statuses = []string{`{"status":"error","code":"rate_limited","retry_after":20}`, acmeStatus(false, 1, 2, caa), acmeStatus(true, 2, 2, caa)}
	api.statusCodes = []int{http.StatusTooManyRequests}
	args := acmeHook("auth")
	args.Bools["verbose"] = true
	_, stderr, err := captureOutput(t, func() error { return cmdAcme(args) })
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if strings.Count(stderr, "Warning: The CAA records of example.com") != 1 {
		t.Errorf("the warning once:\n%s", stderr)
	}
	if !strings.Contains(stderr, "(25 s)") {
		t.Errorf("the 429 pause is the Retry-After (20 s), then 5 s:\n%s", stderr)
	}
}

// Without certbot's variables nothing is sent: exit 2 naming the command that prints the
// certbot command. Without an account, exit 2 as well.
func TestAcmeHookOutsideCertbotSendsNothing(t *testing.T) {
	api := newAcmeAPI(t, "user-token")
	t.Setenv("CERTBOT_VALIDATION", "")

	_, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("auth")) })
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "cdnctl acme certbot-command") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	t.Setenv("CERTBOT_VALIDATION", acmeTestValue)
	_, _, err = captureOutput(t, func() error { return cmdAcme(acmeArgs([]string{"hook", "cleanup"}, nil)) })
	if exitCode(err) != 2 {
		t.Fatalf("no account: exit %d: %v", exitCode(err), err)
	}
	if len(api.calls()) != 0 {
		t.Errorf("sent %+v", api.calls())
	}
	_, _, err = captureOutput(t, func() error { return cmdAcme(acmeArgs([]string{"hook", "renew"}, nil)) })
	if exitCode(err) != 2 {
		t.Errorf("unknown step: exit %d", exitCode(err))
	}
}

func TestAcmeHookCleanupRemovesTheValue(t *testing.T) {
	api := newAcmeAPI(t, "user-token")

	_, stderr, err := captureOutput(t, func() error { return cmdAcme(acmeHook("cleanup")) })
	if err != nil {
		t.Fatal(err)
	}
	calls := api.calls()
	if len(calls) != 1 || calls[0].Method != http.MethodDelete || calls[0].Path != "/api/accounts/"+acmeTestAccount+"/acme/txt" ||
		calls[0].Body["fqdn"] != "_acme-challenge.example.com" || calls[0].Body["value"] != acmeTestValue {
		t.Fatalf("calls = %+v", calls)
	}
	if stderr != "" {
		t.Errorf("a successful cleanup says nothing, stderr = %q", stderr)
	}
	t.Setenv("CDNCTL_ACME_VERBOSE", "1")
	if _, stderr, err := captureOutput(t, func() error { return cmdAcme(acmeHook("cleanup")) }); err != nil || !strings.Contains(stderr, "Removed _acme-challenge.example.com.") {
		t.Errorf("verbose cleanup: %v, stderr = %q", err, stderr)
	}
	t.Setenv("CDNCTL_ACME_VERBOSE", "")

	api.deleteCode = http.StatusInternalServerError
	api.del = `{"message":"Server Error"}`
	if _, _, err := captureOutput(t, func() error { return cmdAcme(acmeHook("cleanup")) }); exitCode(err) != 1 || !strings.Contains(err.Error(), "within two hours") {
		t.Errorf("failed cleanup: exit %d: %v", exitCode(err), err)
	}
}

func TestAcmeCertbotCommandPrintsTheCommandWithItsHooks(t *testing.T) {
	newAcmeAPI(t, "user-token")

	stdout, _, err := captureOutput(t, func() error {
		return cmdAcme(acmeArgs([]string{"certbot-command"}, map[string]string{"domain": "Example.com", "email": "ops@example.com", "account": acmeTestAccount}, "wildcard"))
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"certbot certonly --manual --preferred-challenges dns",
		" acme hook auth --account " + acmeTestAccount + "\" \\",
		" acme hook cleanup --account " + acmeTestAccount + "\" \\",
		"--email ops@example.com --agree-tos --no-eff-email",
		`-d example.com -d "*.example.com"`,
		"configure --endpoint ",
		"certbot renew --dry-run",
		"17 3 * * * certbot renew --quiet",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, stdout)
		}
	}

	stdout, _, _ = captureOutput(t, func() error {
		return cmdAcme(acmeArgs([]string{"certbot-command"}, map[string]string{"domain": "example.com", "email": "ops@example.com", "account": acmeTestAccount}))
	})
	if strings.Contains(stdout, "*.example.com") {
		t.Errorf("no wildcard without --wildcard:\n%s", stdout)
	}
	stdout, _, _ = captureOutput(t, func() error {
		return cmdAcme(acmeArgs([]string{"certbot-command"}, map[string]string{"domain": "*.example.com", "email": "ops@example.com", "account": acmeTestAccount}))
	})
	if !strings.Contains(stdout, `-d example.com -d "*.example.com"`) {
		t.Errorf("--domain *.example.com means the wildcard:\n%s", stdout)
	}

	for _, opts := range []map[string]string{
		{"domain": "example.com", "account": acmeTestAccount},
		{"email": "ops@example.com", "account": acmeTestAccount},
		{"domain": "bad domain", "email": "ops@example.com", "account": acmeTestAccount},
		{"domain": "example.com", "email": "ops@example.com"},
	} {
		if _, _, err := captureOutput(t, func() error { return cmdAcme(acmeArgs([]string{"certbot-command"}, opts)) }); exitCode(err) != 2 {
			t.Errorf("%v: exit %d", opts, exitCode(err))
		}
	}
}

func TestAcmeTokenCreateListRevoke(t *testing.T) {
	api := newAcmeAPI(t, "user-token")

	stdout, _, err := captureOutput(t, func() error {
		return cmdAcmeToken(acmeArgs([]string{"create"}, map[string]string{"account": acmeTestAccount, "name": "web1"}))
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "cdnctl_acme_0123456789abcdefghij0123456789abcdefghij") || !strings.Contains(stdout, "cdnctl configure --endpoint ") {
		t.Errorf("create output:\n%s", stdout)
	}
	if _, _, err := captureOutput(t, func() error {
		return cmdAcmeToken(acmeArgs([]string{"list"}, map[string]string{"account": acmeTestAccount}))
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := captureOutput(t, func() error {
		return cmdAcmeToken(acmeArgs([]string{"revoke"}, map[string]string{"account": acmeTestAccount, "id": "5"}))
	}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, call := range api.calls() {
		got = append(got, call.Method+" "+call.Path)
	}
	want := []string{
		"POST /api/accounts/" + acmeTestAccount + "/acme/tokens",
		"GET /api/accounts/" + acmeTestAccount + "/acme/tokens",
		"POST /api/accounts/" + acmeTestAccount + "/acme/tokens/5/revoke",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if api.calls()[0].Body["name"] != "web1" {
		t.Errorf("name not sent: %+v", api.calls()[0].Body)
	}
	if _, _, err := captureOutput(t, func() error {
		return cmdAcmeToken(acmeArgs([]string{"revoke"}, map[string]string{"account": acmeTestAccount}))
	}); exitCode(err) != 2 {
		t.Errorf("revoke without --id: exit %d", exitCode(err))
	}
}

func TestUsageDocumentsTheAcmeCommands(t *testing.T) {
	text := usageText(t)
	for _, want := range []string{
		"cdnctl acme certbot-command --domain example.com [--wildcard] --email you@example.com [--account <uuid>]",
		"cdnctl acme hook auth [--account <uuid>] [--timeout 180]",
		"cdnctl acme hook cleanup [--account <uuid>]",
		"cdnctl acme-token create [--account <uuid>] [--name \"web1\"]",
		"cdnctl acme-token list [--account <uuid>]",
		"cdnctl acme-token revoke --id <token_id> [--account <uuid>]",
		"CDNCTL_TOKEN",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}
