package main

// cdnctl acme — Let's Encrypt certificates (a wildcard included) for the customer's own server
// through DNS-01, for a domain whose DNS zone is hosted with CDN.com.tr.
//
// Let's Encrypt issues the certificate and certbot on the customer's server keeps the private
// key; we only publish the _acme-challenge TXT value on our authoritative nameservers:
//
//	certbot ──order──▶ Let's Encrypt ──token──▶ certbot ──▶ `cdnctl acme hook auth`
//	   ──▶ POST /api/accounts/{uuid}/acme/txt ──▶ the zone on our nameservers
//	   ◀── waits for GET .../acme/txt/status ready on every authoritative server
//	Let's Encrypt asks our nameservers, sees the value, issues ──▶ `cdnctl acme hook cleanup`
//
// The hooks run unattended (certbot's renewal timer), so they never prompt, print their
// progress to stderr (certbot shows it), keep stdout empty and exit 0 only when the value is
// served everywhere (auth) or removed (cleanup). A cdnctl_acme_ token can do nothing but this:
// endpoint() sends it to the /acme-token surface.

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Hook timing; tests shorten them.
var (
	acmePollInterval = 5 * time.Second
	acmeWaitDefault  = 180 * time.Second
	acmeWaitMax      = 600 * time.Second
	acmeSleep        = time.Sleep
	acmeNow          = time.Now
)

const acmeTokenPrefix = "cdnctl_acme_"

// acmeHookLog is what a hook says about its progress. certbot shows everything a hook writes to
// stderr under "Hook ... ran with error output", so a successful run says nothing: the lines are
// kept and written only when the hook fails (with the failure itself), or as they happen with
// --verbose or CDNCTL_ACME_VERBOSE=1. A CAA warning is the exception: it is always written, since
// Let's Encrypt refuses the certificate after the hook succeeded.
type acmeHookLog struct {
	verbose bool
	lines   []string
}

func newAcmeHookLog(args parsedArgs) *acmeHookLog {
	verbose := args.Bools["verbose"]
	switch strings.ToLower(strings.TrimSpace(option(args, "verbose", ""))) {
	case "1", "true", "yes":
		verbose = true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("CDNCTL_ACME_VERBOSE"))) {
	case "1", "true", "yes":
		verbose = true
	}
	return &acmeHookLog{verbose: verbose}
}

func (l *acmeHookLog) say(line string) {
	line = strings.TrimRight(line, "\n")
	if l.verbose {
		fmt.Fprintln(os.Stderr, line)
		return
	}
	l.lines = append(l.lines, line)
}

// fail writes the kept progress (not already shown) before the failure, so certbot's error output
// tells the whole story, and returns err unchanged.
func (l *acmeHookLog) fail(err error) error {
	if !l.verbose {
		for _, line := range l.lines {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	l.lines = nil
	return err
}

func cmdAcme(args parsedArgs) error {
	action := ""
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}
	switch action {
	case "hook":
		step := ""
		if len(args.Positionals) >= 2 {
			step = args.Positionals[1]
		}
		switch step {
		case "auth":
			return acmeHookAuth(args)
		case "cleanup":
			return acmeHookCleanup(args)
		}
	case "certbot-command":
		return acmeCertbotCommand(args)
	}
	fmt.Fprintln(os.Stderr, T("usage: cdnctl acme hook auth|cleanup, cdnctl acme certbot-command --domain <domain> --email <email>"))
	return errExit(2)
}

// acmeChallenge reads what certbot hands its manual hooks: the domain being validated
// (example.com also for *.example.com) and the validation value.
func acmeChallenge() (fqdn, value string, err error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(os.Getenv("CERTBOT_DOMAIN")), "."))
	domain = strings.TrimPrefix(domain, "*.")
	value = strings.TrimSpace(os.Getenv("CERTBOT_VALIDATION"))
	if domain == "" || value == "" {
		return "", "", errExitMessage(2, T("CERTBOT_DOMAIN and CERTBOT_VALIDATION are not set. certbot sets them when it runs this command as its manual hook; to print the certbot command, run `cdnctl acme certbot-command`."))
	}
	return "_acme-challenge." + domain, value, nil
}

func acmeAccount(args parsedArgs) (string, error) {
	account, err := resolveAccountE(args)
	if err != nil {
		return "", errExitMessage(2, T("--account is required (the account that holds the domain's DNS zone)."))
	}
	return account, nil
}

func acmeHeaders() map[string]string {
	return map[string]string{"Accept-Language": resolveLang()}
}

// acmeFailure reports an answer of the API that is not a success and returns exit 1.
func acmeFailure(what string, resp map[string]any) error {
	return panelFailure(what, resp, T("The token was refused. Create one with `cdnctl acme-token create` and save it with `cdnctl configure --token <token>` as the user certbot runs as."))
}

// panelFailure: "what: the panel's message (code)", exit 1; unauthorized replaces a 401's message.
func panelFailure(what string, resp map[string]any, unauthorized string) error {
	status, _ := resp["_http_status"].(int)
	message := firstString(resp, "message", "error", "")
	code, _ := resp["code"].(string)
	switch {
	case status == 0:
		message = fmt.Sprintf(T("The panel could not be reached: %s"), message)
	case status == http.StatusUnauthorized:
		message = unauthorized
	case message == "":
		message = fmt.Sprintf("HTTP %d", status)
	}
	if code != "" {
		message += " (" + code + ")"
	}
	return errExitMessage(1, what+": "+message)
}

func acmeSucceeded(resp map[string]any) bool {
	status, _ := resp["_http_status"].(int)
	return status >= 200 && status < 300 && resp["status"] == "success"
}

func acmeTxtPath(account string) string {
	return fmt.Sprintf("accounts/%s/acme/txt", url.PathEscape(account))
}

func acmeHookAuth(args parsedArgs) error {
	fqdn, value, err := acmeChallenge()
	if err != nil {
		return err
	}
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	log := newAcmeHookLog(args)
	wait := acmeWaitDefault
	if raw := option(args, "timeout", ""); raw != "" {
		seconds, convErr := strconv.Atoi(raw)
		if convErr != nil || seconds < 1 || time.Duration(seconds)*time.Second > acmeWaitMax {
			return errExitMessage(2, fmt.Sprintf(T("--timeout must be between 1 and %d seconds."), int(acmeWaitMax/time.Second)))
		}
		wait = time.Duration(seconds) * time.Second
	}

	resp, err := requestJSONWithHeaders(http.MethodPost, acmeTxtPath(account), map[string]any{"fqdn": fqdn, "value": value}, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return acmeFailure(fmt.Sprintf(T("Could not publish %s"), fqdn), resp)
	}
	log.say(fmt.Sprintf(T("Published %s in %s; waiting until every authoritative nameserver answers it (at most %d s).\n"), fqdn, firstString(resp, "zone", ""), int(wait/time.Second)))

	start := acmeNow()
	deadline := start.Add(wait)
	warned := false
	last := ""
	query := "?fqdn=" + url.QueryEscape(fqdn) + "&value=" + url.QueryEscape(value)
	for {
		status, err := requestJSONWithHeaders(http.MethodGet, acmeTxtPath(account)+"/status"+query, nil, acmeHeaders())
		if err != nil {
			return log.fail(err)
		}
		code, _ := status["_http_status"].(int)
		pause := acmePollInterval
		switch {
		case code == http.StatusTooManyRequests:
			if retry := intOf(status["retry_after"]); retry > 0 {
				pause = time.Duration(retry) * time.Second
			}
		case !acmeSucceeded(status):
			return log.fail(acmeFailure(fmt.Sprintf(T("Could not check %s"), fqdn), status))
		default:
			if !warned {
				warned = true
				if list, ok := status["warnings"].([]any); ok {
					for _, item := range list {
						if w, ok := item.(map[string]any); ok {
							// Always shown: a CAA record that keeps Let's Encrypt out fails the
							// certificate even when every nameserver answers the value.
							fmt.Fprintln(os.Stderr, T("Warning:")+" "+firstString(w, "message", "code", ""))
						}
					}
				}
			}
			ready, _ := status["ready"].(bool)
			counts := fmt.Sprintf("%d/%d", intOf(status["servers_ready"]), intOf(status["servers_total"]))
			progress := fmt.Sprintf(T("%d of %d nameservers answer it (%d s)"), intOf(status["servers_ready"]), intOf(status["servers_total"]), int(acmeNow().Sub(start)/time.Second))
			if ready {
				log.say(T("Ready:") + " " + progress + ".")
				return nil
			}
			if counts != last {
				log.say("  " + progress)
				last = counts
			}
		}
		if !acmeNow().Add(pause).Before(deadline) {
			return log.fail(errExitMessage(1, fmt.Sprintf(T("%s is not answered by every authoritative nameserver after %d s. The value stays published for two hours; run certbot again in a few minutes."), fqdn, int(wait/time.Second))))
		}
		acmeSleep(pause)
	}
}

func acmeHookCleanup(args parsedArgs) error {
	fqdn, value, err := acmeChallenge()
	if err != nil {
		return err
	}
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodDelete, acmeTxtPath(account), map[string]any{"fqdn": fqdn, "value": value}, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return acmeFailure(fmt.Sprintf(T("Could not remove %s (it is removed by itself within two hours)"), fqdn), resp)
	}
	newAcmeHookLog(args).say(fmt.Sprintf(T("Removed %s.\n"), fqdn))
	return nil
}

// acmeCertbotCommand prints the certbot command that gets the certificate with these hooks.
// The hooks carry the account and this binary's full path: certbot saves both in the
// renewal configuration, and its renewal timer runs with a short PATH.
func acmeCertbotCommand(args parsedArgs) error {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(option(args, "domain", "")), "."))
	wildcard := args.Bools["wildcard"]
	if strings.HasPrefix(domain, "*.") {
		domain = strings.TrimPrefix(domain, "*.")
		wildcard = true
	}
	if domain == "" || domain == "true" || !isDomainName(domain) {
		return errExitMessage(2, T("--domain is required: the domain the certificate is for, e.g. --domain example.com"))
	}
	email := strings.TrimSpace(option(args, "email", ""))
	if email == "" || email == "true" || !strings.Contains(email, "@") {
		return errExitMessage(2, T("--email is required: Let's Encrypt registers your ACME account with it."))
	}
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	bin := "cdnctl"
	if exe, err := os.Executable(); err == nil && exe != "" && !strings.ContainsAny(exe, " \"'$`\\") {
		bin = exe
	}

	names := "-d " + domain
	if wildcard {
		names += ` -d "*.` + domain + `"`
	}
	fmt.Println(T("# Run as the user certbot runs as (usually root). First, once, save the ACME token there:"))
	fmt.Println("#   " + bin + " configure --endpoint " + readConfig().Endpoint + " --token <cdnctl_acme_... token>")
	fmt.Println(T("# Get the certificate (add --dry-run to try it against the Let's Encrypt staging servers first):"))
	fmt.Println("certbot certonly --manual --preferred-challenges dns \\")
	fmt.Printf("  --manual-auth-hook \"%s acme hook auth --account %s\" \\\n", bin, account)
	fmt.Printf("  --manual-cleanup-hook \"%s acme hook cleanup --account %s\" \\\n", bin, account)
	fmt.Printf("  --email %s --agree-tos --no-eff-email \\\n", email)
	fmt.Println("  " + names)
	fmt.Println()
	fmt.Println(T("# Renewal: certbot renews it by itself with the same hooks (its systemd timer or cron job). Check with:"))
	fmt.Println("certbot renew --dry-run")
	fmt.Println(T("# Only if your system has no certbot timer, add this line to root's crontab (crontab -e):"))
	fmt.Println("17 3 * * * certbot renew --quiet")
	return nil
}

// isDomainName: letters, digits and hyphens in dot-separated labels, at least two labels.
func isDomainName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// cdnctl acme-token — the acme-only token for the server that runs certbot (deploy-token's
// pattern): it can only publish and remove _acme-challenge values of the account's zones.
func cmdAcmeToken(args parsedArgs) error {
	action := ""
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}
	if action != "create" && action != "list" && action != "revoke" {
		fmt.Fprintln(os.Stderr, T("usage: cdnctl acme-token create|list|revoke"))
		return errExit(2)
	}
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	base := fmt.Sprintf("accounts/%s/acme/tokens", url.PathEscape(account))

	switch action {
	case "create":
		payload := map[string]any{}
		if name := option(args, "name", ""); name != "" && name != "true" {
			payload["name"] = name
		}
		resp, err := requestJSONWithHeaders(http.MethodPost, base, payload, acmeHeaders())
		if err != nil {
			return err
		}
		token, _ := resp["token"].(string)
		if !acmeSucceeded(resp) || token == "" {
			_ = printJSON(resp)
			if sessionEnded(resp) {
				return answeredRefusal(resp)
			}
			return errExit(1)
		}
		fmt.Println(T("ACME token (shown ONCE — save it now):"))
		fmt.Println("  " + token)
		fmt.Println()
		fmt.Println(T("On the server that runs certbot, as the user certbot runs as (usually root):"))
		fmt.Println("  cdnctl configure --endpoint " + readConfig().Endpoint + " --token " + token)
		fmt.Println(T("Scope: only _acme-challenge records in this account's DNS zones, and this account's origin server certificates (`cdnctl cert list`, `cdnctl cert pull`)."))
		return nil
	case "list":
		return printRequest(http.MethodGet, base, nil)
	default:
		id := option(args, "id", "")
		if id == "" || id == "true" {
			fmt.Fprintln(os.Stderr, T("--id is required (see cdnctl acme-token list)"))
			return errExit(2)
		}
		return printRequest(http.MethodPost, base+"/"+url.PathEscape(id)+"/revoke", map[string]any{})
	}
}

func intOf(value any) int {
	switch v := value.(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, _ := strconv.Atoi(v)
		return n
	}
	return 0
}
