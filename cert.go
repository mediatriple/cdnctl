package main

// cdnctl cert — certificates for the customer's origin server that the panel issues and renews
// by itself (DNS-01 on the account's hosted zone), fetched onto the server with `cert pull`:
//
//	cdnctl cert create --domain example.com [--wildcard] ──▶ POST /api/accounts/{uuid}/origin-certs
//	cdnctl cert list                                     ──▶ GET  .../origin-certs
//	cdnctl cert pull --domain example.com --out-dir DIR  ──▶ GET  .../origin-certs/{id}/bundle
//	   ──▶ DIR/fullchain.pem cert.pem chain.pem (0644) privkey.pem (0600), then --reload
//
// pull is built to run from cron every day: when DIR/cert.pem already holds the certificate the
// panel serves, it writes nothing and reloads nothing. It checks the bundle before it writes
// (the key matches the certificate, the fingerprint matches the certificate), replaces each file
// by rename so a reader never sees half a file, and never prints key material. A cdnctl_acme_
// token reaches these endpoints through endpoint()'s /acme-token surface.

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// certSwitches never take the next word as their value (parseArgsWithSwitches).
var certSwitches = map[string]bool{"wildcard": true, "json": true, "print_cron": true, "yes": true}

const (
	certFullchainFile = "fullchain.pem"
	certCertFile      = "cert.pem"
	certChainFile     = "chain.pem"
	certKeyFile       = "privkey.pem"
	certCronLog       = "/var/log/cdnctl-cert-pull.log"
)

func cmdCert(args parsedArgs) error {
	bothJSONForms(args)
	action := ""
	if len(args.Positionals) >= 1 {
		action = args.Positionals[0]
	}
	switch action {
	case "list":
		return certList(args)
	case "create":
		return certCreate(args)
	case "pull":
		if args.Bools["print_cron"] {
			return certPrintCron(args)
		}
		return certPull(args)
	case "show":
		return certShow(args)
	case "renew":
		return certRenew(args)
	case "delete":
		return certDelete(args)
	}
	if len(args.Positionals) > 0 {
		return commandUsage("cert", args)
	}
	fmt.Fprintln(os.Stderr, T("usage: cdnctl cert list|create|pull (see cdnctl --help)"))
	fmt.Fprintln(os.Stderr, "       cdnctl cert show|renew|delete (--domain <name> | --id <id>)")
	return errExit(2)
}

func init() {
	addFlags("cert", "yes")
}

// certPick reads which certificate show, renew and delete are about: --id, or
// --domain resolved through the list (certFindByDomain).
func certPick(args parsedArgs) (string, int, error) {
	rawDomain := option(args, "domain", "")
	rawID := option(args, "id", "")
	if (rawDomain == "") == (rawID == "") {
		return "", 0, errExitMessage(2, T("Name the certificate with --domain <name> or --id <id> (one of them)."))
	}
	id := 0
	domain := ""
	if rawDomain != "" {
		if domain = certDomain(args); domain == "" {
			return "", 0, errExitMessage(2, T("--domain is required: the domain the certificate is for, e.g. --domain example.com"))
		}
	} else {
		var err error
		if id, err = strconv.Atoi(rawID); err != nil || id < 1 {
			return "", 0, errExitMessage(2, T("--id must be a certificate number (see cdnctl cert list)."))
		}
	}
	account, err := acmeAccount(args)
	if err != nil {
		return "", 0, err
	}
	if id == 0 {
		if id, err = certFindByDomain(account, domain); err != nil {
			return "", 0, err
		}
	}
	return account, id, nil
}

// certPrintOne prints one certificate as the lines a person reads.
func certPrintOne(c map[string]any) {
	days := "-"
	if c["days_left"] != nil {
		days = strconv.Itoa(intOf(c["days_left"]))
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, row := range [][2]string{
		{T("ID"), strconv.Itoa(intOf(c["id"]))},
		{T("NAMES"), terminalSafe(strings.Join(certNames(c), ", "))},
		{T("STATUS"), terminalSafe(firstString(c, "status", "-"))},
		{T("NOT AFTER"), certDate(c["not_after"], "2006-01-02 15:04")},
		{T("DAYS LEFT"), days},
		{T("RENEWS FROM"), certDate(c["renews_from"], "2006-01-02")},
		{T("NEXT ATTEMPT"), certDate(c["next_attempt_at"], "2006-01-02 15:04")},
		{T("LAST DOWNLOAD"), certDate(c["last_downloaded_at"], "2006-01-02 15:04")},
		{T("FINGERPRINT"), terminalSafe(firstString(c, "fingerprint_sha256", "-"))},
	} {
		fmt.Fprintln(w, row[0]+"\t"+row[1])
	}
	_ = w.Flush()
	if last, ok := c["last_error"].(map[string]any); ok {
		message := firstString(last, "message", "")
		if code := firstString(last, "code", ""); code != "" {
			message += " (" + code + ")"
		}
		fmt.Printf(T("Certificate %d: %s\n"), intOf(c["id"]), terminalSafe(strings.TrimSpace(message)))
	}
}

// certShow is `cdnctl cert show`: GET /api/accounts/{uuid}/origin-certs/{id}.
func certShow(args parsedArgs) error {
	account, id, err := certPick(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, fmt.Sprintf("%s/%d", certBase(account), id), nil, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return certFailure(fmt.Sprintf(T("Could not read certificate %d"), id), resp)
	}
	if args.Bools["json"] {
		delete(resp, "_http_status")
		return printJSON(resp)
	}
	cert, _ := resp["certificate"].(map[string]any)
	certPrintOne(cert)
	return nil
}

// certRenew is `cdnctl cert renew`: POST .../origin-certs/{id}/renew. The API
// issues again a certificate that failed or is inside its renewal window, and
// refuses one that is not due (409 renewal_not_due).
func certRenew(args parsedArgs) error {
	account, id, err := certPick(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, fmt.Sprintf("%s/%d/renew", certBase(account), id), map[string]any{}, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return certFailure(fmt.Sprintf(T("Certificate %d was not renewed"), id), resp)
	}
	if args.Bools["json"] {
		delete(resp, "_http_status")
		return printJSON(resp)
	}
	fmt.Printf(T("Certificate %d is being issued again.")+"\n", id)
	fmt.Println(T("Follow its status with `cdnctl cert list`; the daily `cdnctl cert pull` on your server fetches the new one."))
	return nil
}

// certDelete is `cdnctl cert delete`: DELETE .../origin-certs/{id}. The route
// is not on the certificate token's surface, so that token is told to sign in
// before anything is sent.
func certDelete(args parsedArgs) error {
	if err := requireYes(args, T("delete an origin server certificate")); err != nil {
		return err
	}
	if strings.HasPrefix(readConfig().Token, acmeTokenPrefix) {
		return errExitMessage(2, T("Deleting a certificate needs a login session: a certificate token (cdnctl_acme_...) can list, create, renew and download, not delete. Sign in with `cdnctl login` and run it again."))
	}
	account, id, err := certPick(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodDelete, fmt.Sprintf("%s/%d", certBase(account), id), nil, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return certFailure(fmt.Sprintf(T("Certificate %d was not deleted"), id), resp)
	}
	if args.Bools["json"] {
		delete(resp, "_http_status")
		return printJSON(resp)
	}
	fmt.Printf(T("Certificate %d deleted. It is no longer renewed; the files a server already has stay as they are until they expire.")+"\n", id)
	return nil
}

func certBase(account string) string {
	return fmt.Sprintf("accounts/%s/origin-certs", url.PathEscape(account))
}

// certFailure is acmeFailure with the hint a refused token needs here.
func certFailure(what string, resp map[string]any) error {
	return panelFailure(what, resp, T("The token was refused. Create one with `cdnctl acme-token create` and save it on this server with `cdnctl configure --token <token>`."))
}

// certDomain reads --domain: lower case, no trailing dot. "" when it is not a domain name.
func certDomain(args parsedArgs) string {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(option(args, "domain", "")), "."))
	if domain == "" || domain == "true" || !isDomainName(strings.TrimPrefix(domain, "*.")) {
		return ""
	}
	return domain
}

func certList(args parsedArgs) error {
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, certBase(account), nil, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return certFailure(T("Could not list the certificates"), resp)
	}
	if args.Bools["json"] {
		delete(resp, "_http_status")
		return printJSON(resp)
	}
	certs := arrayMap(resp["certificates"])
	if len(certs) == 0 {
		fmt.Println(T("This account has no origin server certificates. Create one with `cdnctl cert create --domain <domain>`."))
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, strings.Join([]string{T("ID"), T("NAMES"), T("STATUS"), T("NOT AFTER"), T("DAYS LEFT"), T("LAST DOWNLOAD")}, "\t"))
	for _, c := range certs {
		days := "-"
		if c["days_left"] != nil {
			days = strconv.Itoa(intOf(c["days_left"]))
		}
		fmt.Fprintln(w, strings.Join([]string{
			strconv.Itoa(intOf(c["id"])),
			strings.Join(certNames(c), ","),
			firstString(c, "status", "-"),
			certDate(c["not_after"], "2006-01-02"),
			days,
			certDate(c["last_downloaded_at"], "2006-01-02 15:04"),
		}, "\t"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, c := range certs {
		if last, ok := c["last_error"].(map[string]any); ok {
			message := firstString(last, "message", "")
			if code := firstString(last, "code", ""); code != "" {
				message += " (" + code + ")"
			}
			fmt.Printf(T("Certificate %d: %s\n"), intOf(c["id"]), strings.TrimSpace(message))
		}
	}
	return nil
}

func certNames(c map[string]any) []string {
	var names []string
	if list, ok := c["names"].([]any); ok {
		for _, n := range list {
			if s, ok := n.(string); ok {
				names = append(names, s)
			}
		}
	}
	return names
}

// certDate formats an ISO-8601 time from the API in UTC; "-" when there is none.
func certDate(value any, layout string) string {
	raw, _ := value.(string)
	if raw == "" {
		return "-"
	}
	parsed, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return parsed.UTC().Format(layout)
}

func certCreate(args parsedArgs) error {
	domain := certDomain(args)
	wildcard := args.Bools["wildcard"]
	if strings.HasPrefix(domain, "*.") {
		domain = strings.TrimPrefix(domain, "*.")
		wildcard = true
	}
	if domain == "" {
		return errExitMessage(2, T("--domain is required: the domain the certificate is for, e.g. --domain example.com"))
	}
	account, err := acmeAccount(args)
	if err != nil {
		return err
	}
	names := []any{domain}
	if wildcard {
		names = append(names, "*."+domain)
	}
	resp, err := requestJSONWithHeaders(http.MethodPost, certBase(account), map[string]any{"names": names}, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		failure := certFailure(fmt.Sprintf(T("Could not create the certificate for %s"), domain), resp)
		if existing := intOf(resp["id"]); existing > 0 && resp["code"] == "certificate_exists" {
			exit, _ := isExitError(failure)
			return errExitMessage(1, exit.message+"\n"+fmt.Sprintf(T("Fetch the existing one with: cdnctl cert pull --id %d --out-dir <dir>"), existing))
		}
		return failure
	}
	cert, _ := resp["certificate"].(map[string]any)
	id := intOf(cert["id"])
	shown := strings.Join(certNames(cert), ", ")
	if shown == "" {
		shown = domain
	}
	fmt.Printf(T("Certificate %d for %s is being issued.\n"), id, shown)
	fmt.Println(T("Follow its status with `cdnctl cert list`. When it is active, fetch it onto your server with:"))
	fmt.Printf("  cdnctl cert pull --id %d --out-dir /etc/ssl/%s --account %s\n", id, domain, account)
	return nil
}

// certTarget is what pull and --print-cron read: which certificate, where it goes, what reloads.
type certTarget struct {
	account, domain, outDir, reload string
	id                              int
}

func certPullTarget(args parsedArgs) (certTarget, error) {
	var target certTarget
	rawDomain := option(args, "domain", "")
	rawID := option(args, "id", "")
	if (rawDomain == "") == (rawID == "") {
		return target, errExitMessage(2, T("Name the certificate with --domain <name> or --id <id> (one of them)."))
	}
	if rawDomain != "" {
		target.domain = certDomain(args)
		if target.domain == "" {
			return target, errExitMessage(2, T("--domain is required: the domain the certificate is for, e.g. --domain example.com"))
		}
	} else {
		id, err := strconv.Atoi(rawID)
		if err != nil || id < 1 {
			return target, errExitMessage(2, T("--id must be a certificate number (see cdnctl cert list)."))
		}
		target.id = id
	}
	target.outDir = option(args, "out_dir", "")
	if target.outDir == "" || target.outDir == "true" {
		return target, errExitMessage(2, T("--out-dir is required: the directory the certificate files are written to, e.g. --out-dir /etc/ssl/example.com"))
	}
	if reload, ok := args.Options["reload"]; ok {
		if strings.TrimSpace(reload) == "" || reload == "true" {
			return target, errExitMessage(2, T("--reload needs the command that reloads your web server, e.g. --reload \"systemctl reload nginx\""))
		}
		target.reload = reload
	}
	account, err := acmeAccount(args)
	if err != nil {
		return target, err
	}
	target.account = account
	return target, nil
}

// certBundle is the downloaded, checked certificate. Its key never leaves this struct except
// into privkey.pem.
type certBundle struct {
	id                                 int
	names                              []string
	notAfter, fingerprint              string
	certificate, chain, fullchain, key []byte
}

func certPull(args parsedArgs) error {
	target, err := certPullTarget(args)
	if err != nil {
		return err
	}
	if target.id == 0 {
		id, err := certFindByDomain(target.account, target.domain)
		if err != nil {
			return err
		}
		target.id = id
	}

	resp, err := requestJSONWithHeaders(http.MethodGet, fmt.Sprintf("%s/%d/bundle", certBase(target.account), target.id), nil, acmeHeaders())
	if err != nil {
		return err
	}
	if !acmeSucceeded(resp) {
		return certFailure(fmt.Sprintf(T("Could not download certificate %d"), target.id), resp)
	}
	bundle, err := certCheckBundle(target.id, resp)
	if err != nil {
		return err
	}
	label := strings.Join(bundle.names, ", ")

	if certAlreadyInPlace(target.outDir, bundle.fingerprint) {
		fmt.Printf(T("Certificate %d (%s) is unchanged in %s: nothing written, nothing reloaded.\n"), bundle.id, label, target.outDir)
		return nil
	}
	if err := certWriteFiles(target.outDir, bundle); err != nil {
		return errExitMessage(1, fmt.Sprintf(T("Could not write the certificate files to %s: %v"), target.outDir, err))
	}
	fmt.Printf(T("Certificate %d (%s) written to %s, valid until %s.\n"), bundle.id, label, target.outDir, certDate(bundle.notAfter, "2006-01-02"))
	if target.reload == "" {
		return nil
	}
	cmd := exec.Command("sh", "-c", target.reload)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return errExitMessage(1, fmt.Sprintf(T("The certificate files are written, but the reload command failed (%v): %s"), err, target.reload))
	}
	fmt.Printf(T("Reloaded with: %s\n"), target.reload)
	return nil
}

// certFindByDomain picks the certificate that holds exactly this name. Several: the usable ones
// (active, renewing, renewal_failed) first, the latest expiry among them; a tie asks for --id.
func certFindByDomain(account, domain string) (int, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, certBase(account), nil, acmeHeaders())
	if err != nil {
		return 0, err
	}
	if !acmeSucceeded(resp) {
		return 0, certFailure(T("Could not list the certificates"), resp)
	}
	var matches []map[string]any
	for _, c := range arrayMap(resp["certificates"]) {
		for _, name := range certNames(c) {
			if strings.EqualFold(name, domain) {
				matches = append(matches, c)
				break
			}
		}
	}
	if len(matches) == 0 {
		return 0, errExitMessage(1, fmt.Sprintf(T("This account has no certificate for %s. Create one with: cdnctl cert create --domain %s"), domain, strings.TrimPrefix(domain, "*.")))
	}
	if len(matches) == 1 {
		return intOf(matches[0]["id"]), nil
	}
	var usable []map[string]any
	for _, c := range matches {
		switch c["status"] {
		case "active", "renewing", "renewal_failed":
			usable = append(usable, c)
		}
	}
	if len(usable) == 1 {
		return intOf(usable[0]["id"]), nil
	}
	if len(usable) > 1 {
		sort.SliceStable(usable, func(i, j int) bool { return certTime(usable[i]["not_after"]).After(certTime(usable[j]["not_after"])) })
		if !certTime(usable[0]["not_after"]).Equal(certTime(usable[1]["not_after"])) {
			return intOf(usable[0]["id"]), nil
		}
		matches = usable
	}
	var ids []string
	for _, c := range matches {
		ids = append(ids, strconv.Itoa(intOf(c["id"])))
	}
	return 0, errExitMessage(1, fmt.Sprintf(T("Several certificates hold %s (%s). Name one with --id <id>; cdnctl cert list shows them."), domain, strings.Join(ids, ", ")))
}

func certTime(value any) time.Time {
	raw, _ := value.(string)
	parsed, _ := time.Parse(time.RFC3339, raw)
	return parsed
}

// certCheckBundle refuses a bundle whose key does not belong to its certificate or whose
// certificate is not the one the fingerprint names. Its errors never quote the PEM.
func certCheckBundle(id int, resp map[string]any) (certBundle, error) {
	refuse := func(reason string) (certBundle, error) {
		return certBundle{}, errExitMessage(1, fmt.Sprintf(T("Certificate %d was downloaded but not written: %s"), id, reason))
	}
	bundle := certBundle{
		id:          id,
		names:       certNames(resp),
		notAfter:    firstString(resp, "not_after", ""),
		fingerprint: strings.ToLower(strings.ReplaceAll(firstString(resp, "fingerprint_sha256", ""), ":", "")),
		certificate: certPEMText(resp["certificate"]),
		chain:       certPEMText(resp["chain"]),
		fullchain:   certPEMText(resp["fullchain"]),
		key:         certPEMText(resp["private_key"]),
	}
	if got := intOf(resp["id"]); got > 0 {
		bundle.id = got
	}
	leaf, err := certFirstCertificate(bundle.certificate)
	if err != nil {
		return refuse(T("the certificate cannot be read"))
	}
	sum := sha256.Sum256(leaf.Raw)
	if bundle.fingerprint == "" || hex.EncodeToString(sum[:]) != bundle.fingerprint {
		return refuse(T("the certificate does not match its fingerprint"))
	}
	key, err := certPrivateKey(bundle.key)
	if err != nil {
		return refuse(T("the private key cannot be read"))
	}
	public, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !public.Equal(leaf.PublicKey) {
		return refuse(T("the private key does not belong to the certificate"))
	}
	if len(bundle.fullchain) == 0 {
		bundle.fullchain = append(append([]byte{}, bundle.certificate...), bundle.chain...)
	}
	first, err := certFirstCertificate(bundle.fullchain)
	if err != nil || !bytes.Equal(first.Raw, leaf.Raw) {
		return refuse(T("the full chain does not start with the certificate"))
	}
	if len(bundle.names) == 0 {
		bundle.names = leaf.DNSNames
	}
	if bundle.notAfter == "" {
		bundle.notAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return bundle, nil
}

// certPEMText: the API's PEM string, ending in a newline ("" stays empty).
func certPEMText(value any) []byte {
	text, _ := value.(string)
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	if text == "" {
		return nil
	}
	return []byte(text + "\n")
}

func certFirstCertificate(data []byte) (*x509.Certificate, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no certificate")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// certPrivateKey accepts PKCS#8 ("PRIVATE KEY"), PKCS#1 ("RSA PRIVATE KEY") and SEC 1
// ("EC PRIVATE KEY") keys.
func certPrivateKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no private key")
		}
		switch block.Type {
		case "PRIVATE KEY":
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			signer, ok := key.(crypto.Signer)
			if !ok {
				return nil, errors.New("unsupported key")
			}
			return signer, nil
		case "RSA PRIVATE KEY":
			key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			return key, nil
		case "EC PRIVATE KEY":
			key, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			return key, nil
		}
	}
}

// certAlreadyInPlace: DIR/cert.pem holds the certificate with this fingerprint and the other
// three files are there.
func certAlreadyInPlace(dir, fingerprint string) bool {
	for _, name := range []string{certFullchainFile, certChainFile, certKeyFile} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	current, err := os.ReadFile(filepath.Join(dir, certCertFile))
	if err != nil {
		return false
	}
	leaf, err := certFirstCertificate(current)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(leaf.Raw)
	return hex.EncodeToString(sum[:]) == fingerprint
}

// certWriteFiles writes the four files next to their targets first and renames them over the
// targets only when all four are on disk; the key's temporary file is 0600 from its creation.
func certWriteFiles(dir string, bundle certBundle) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{certKeyFile, bundle.key, 0o600},
		{certCertFile, bundle.certificate, 0o644},
		{certChainFile, bundle.chain, 0o644},
		{certFullchainFile, bundle.fullchain, 0o644},
	}
	temps := make([]string, 0, len(files))
	renamed := 0
	defer func() {
		for _, temp := range temps[renamed:] {
			_ = os.Remove(temp)
		}
	}()
	for _, file := range files {
		temp, err := os.CreateTemp(dir, ".cdnctl-cert-*") // created 0600
		if err != nil {
			return err
		}
		temps = append(temps, temp.Name())
		_, err = temp.Write(file.data)
		if err == nil {
			err = temp.Chmod(file.mode)
		}
		if err == nil {
			err = temp.Sync()
		}
		if closeErr := temp.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	for i, file := range files {
		if err := os.Rename(temps[i], filepath.Join(dir, file.name)); err != nil {
			return err
		}
		renamed = i + 1
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// certPrintCron prints the daily crontab line for this pull: this binary's full path (cron runs
// with a short PATH), the account, a minute and hour of its own per certificate so servers do
// not all ask at once, output appended to a log.
func certPrintCron(args parsedArgs) error {
	target, err := certPullTarget(args)
	if err != nil {
		return err
	}
	if abs, err := filepath.Abs(target.outDir); err == nil {
		target.outDir = abs
	}
	bin := "cdnctl"
	if exe, err := os.Executable(); err == nil && exe != "" && !strings.ContainsAny(exe, " \"'$`\\%") {
		bin = exe
	}

	pull := bin + " cert pull"
	seed := target.domain
	if target.domain != "" {
		pull += " --domain " + target.domain
	} else {
		pull += " --id " + strconv.Itoa(target.id)
		seed = "id:" + strconv.Itoa(target.id)
	}
	pull += " --out-dir " + certShellQuote(target.outDir)
	if target.reload != "" {
		pull += " --reload " + certShellQuote(target.reload)
	}
	pull += " --account " + certShellQuote(target.account)

	h := fnv.New32a()
	_, _ = h.Write([]byte(seed + "|" + target.account))
	sum := h.Sum32()
	minute, hour := sum%60, (sum/60)%24

	fmt.Println(T("# Run as root (or the user that may write the directory and reload your web server). First, once, save an ACME token there; create it with `cdnctl acme-token create`:"))
	fmt.Println("#   " + bin + " configure --endpoint " + readConfig().Endpoint + " --token <cdnctl_acme_... token>")
	fmt.Println(T("# Fetch the certificate once now:"))
	fmt.Println(pull)
	fmt.Println(T("# Then add this line to that user's crontab (crontab -e). It runs once a day and writes and reloads only when the certificate has been renewed:"))
	fmt.Printf("%d %d * * * %s >> %s 2>&1\n", minute, hour, certCronEscape(pull), certCronLog)
	return nil
}

// certShellQuote quotes a word for sh: as is when it is plain, in double quotes when it has
// spaces only, otherwise in single quotes.
func certShellQuote(word string) string {
	plain := true
	for _, r := range word {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=@,+", r)) {
			plain = false
			break
		}
	}
	if plain && word != "" {
		return word
	}
	if !strings.ContainsAny(word, "\"$`\\!") {
		return `"` + word + `"`
	}
	return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'"
}

// certCronEscape: cron reads an unescaped % as a newline.
func certCronEscape(command string) string {
	return strings.ReplaceAll(command, "%", `\%`)
}
