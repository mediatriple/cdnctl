package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// `cdnctl cert list|create|pull` against a fake of /api/accounts/{uuid}/origin-certs (and its
// /acme-token twin), with certificates and keys made in the test.

const certTestAccount = "acc-901"

type certRecorded struct {
	Method, Path, Auth, Lang string
	Body                     map[string]any
}

type certAPI struct {
	mu       sync.Mutex
	requests []certRecorded

	list                   string
	createCode, bundleCode int
	create, bundle         string
}

func newCertAPI(t *testing.T, token string) *certAPI {
	t.Helper()
	api := &certAPI{
		list:       `{"status":"success","certificates":[],"limits":{"max_certificates":10,"max_names":2}}`,
		createCode: http.StatusCreated,
		create:     `{"status":"success","certificate":{"id":7,"names":["example.com","*.example.com"],"status":"pending","not_after":null,"days_left":null}}`,
		bundleCode: http.StatusOK,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		api.mu.Lock()
		api.requests = append(api.requests, certRecorded{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Lang: r.Header.Get("Accept-Language"), Body: body})
		list, create, bundle, createCode, bundleCode := api.list, api.create, api.bundle, api.createCode, api.bundleCode
		api.mu.Unlock()

		code, answer := http.StatusNotFound, `{"status":"error","code":"certificate_not_found","message":"No such certificate."}`
		switch {
		case strings.HasSuffix(r.URL.Path, "/origin-certs") && r.Method == http.MethodGet:
			code, answer = http.StatusOK, list
		case strings.HasSuffix(r.URL.Path, "/origin-certs") && r.Method == http.MethodPost:
			code, answer = createCode, create
		case strings.HasSuffix(r.URL.Path, "/bundle") && r.Method == http.MethodGet:
			code, answer = bundleCode, bundle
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
	previous := langOverride
	langOverride = ""
	t.Cleanup(func() { langOverride = previous })
	return api
}

func (api *certAPI) calls() []certRecorded {
	api.mu.Lock()
	defer api.mu.Unlock()
	return append([]certRecorded{}, api.requests...)
}

func (api *certAPI) set(fn func(*certAPI)) {
	api.mu.Lock()
	defer api.mu.Unlock()
	fn(api)
}

// testCert is a leaf with its key and a separate "intermediate".
type testCert struct {
	leafPEM, chainPEM, keyPEM string
	fingerprint               string
}

func makeTestCert(t *testing.T, names []string, notAfter time.Time, rsaKey bool, keyFormat string) testCert {
	t.Helper()
	var key crypto.Signer
	var err error
	if rsaKey {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, leafTemplate, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	var keyBlock *pem.Block
	switch keyFormat {
	case "pkcs1":
		keyBlock = &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key.(*rsa.PrivateKey))}
	case "sec1":
		der, _ := x509.MarshalECPrivateKey(key.(*ecdsa.PrivateKey))
		keyBlock = &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
	default:
		der, _ := x509.MarshalPKCS8PrivateKey(key)
		keyBlock = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	sum := sha256.Sum256(leafDER)
	return testCert{
		leafPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})),
		chainPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		keyPEM:      string(pem.EncodeToMemory(keyBlock)),
		fingerprint: hex.EncodeToString(sum[:]),
	}
}

func (c testCert) bundle(id int) string {
	raw, _ := json.Marshal(map[string]any{
		"status": "success", "id": id, "names": []string{"example.com", "*.example.com"},
		"not_before": "2026-12-09T10:00:00Z", "not_after": "2027-03-09T10:00:00Z",
		"fingerprint_sha256": c.fingerprint,
		"certificate":        c.leafPEM, "chain": c.chainPEM, "fullchain": c.leafPEM + c.chainPEM,
		"private_key": c.keyPEM,
	})
	return string(raw)
}

func certArgs(positionals []string, options map[string]string, bools ...string) parsedArgs {
	return acmeArgs(positionals, options, bools...)
}

func pullArgs(dir string, extra map[string]string) parsedArgs {
	opts := map[string]string{"id": "7", "out_dir": dir, "account": certTestAccount}
	for k, v := range extra {
		opts[k] = v
	}
	return certArgs([]string{"pull"}, opts)
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCertListPrintsATable(t *testing.T) {
	api := newCertAPI(t, "user-token")
	api.list = `{"status":"success","limits":{"max_certificates":10,"max_names":2},"certificates":[
		{"id":7,"names":["example.com","*.example.com"],"status":"active","not_after":"2027-03-09T10:00:00Z","days_left":89,"fingerprint_sha256":"ab","last_error":null,"last_downloaded_at":"2026-12-09T04:23:00Z","download_count":3},
		{"id":8,"names":["shop.example.org"],"status":"failed","not_after":null,"days_left":null,"fingerprint_sha256":null,"last_error":{"code":"zone_not_live","message":"The nameservers do not point to CDN.com.tr."},"last_downloaded_at":null,"download_count":0}]}`

	stdout, _, err := captureOutput(t, func() error {
		return cmdCert(certArgs([]string{"list"}, map[string]string{"account": certTestAccount}))
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ID", "NAMES", "STATUS", "NOT AFTER", "DAYS LEFT", "LAST DOWNLOAD", "example.com,*.example.com", "active", "2027-03-09", "89", "2026-12-09 04:23", "shop.example.org", "failed", "Certificate 8: The nameservers do not point to CDN.com.tr. (zone_not_live)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list lacks %q:\n%s", want, stdout)
		}
	}
	calls := api.calls()
	if len(calls) != 1 || calls[0].Method != http.MethodGet || calls[0].Path != "/api/accounts/"+certTestAccount+"/origin-certs" || calls[0].Lang != "en" {
		t.Errorf("calls: %+v", calls)
	}

	stdout, _, err = captureOutput(t, func() error {
		return cmdCert(certArgs([]string{"list"}, map[string]string{"account": certTestAccount}, "json"))
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if json.Unmarshal([]byte(stdout), &decoded) != nil || len(arrayMap(decoded["certificates"])) != 2 {
		t.Errorf("--json output:\n%s", stdout)
	}
}

func TestCertCreateSendsTheNames(t *testing.T) {
	api := newCertAPI(t, "user-token")

	stdout, _, err := captureOutput(t, func() error {
		return cmdCert(certArgs([]string{"create"}, map[string]string{"domain": "Example.com.", "account": certTestAccount}, "wildcard"))
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Certificate 7", "being issued", "cdnctl cert list", "cdnctl cert pull --id 7 --out-dir"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("create output lacks %q:\n%s", want, stdout)
		}
	}
	if _, _, err := captureOutput(t, func() error {
		return cmdCert(certArgs([]string{"create"}, map[string]string{"domain": "example.com", "account": certTestAccount}))
	}); err != nil {
		t.Fatal(err)
	}
	calls := api.calls()
	if len(calls) != 2 || calls[0].Method != http.MethodPost || calls[0].Path != "/api/accounts/"+certTestAccount+"/origin-certs" {
		t.Fatalf("calls: %+v", calls)
	}
	if got := fmt.Sprint(calls[0].Body["names"]); got != "[example.com *.example.com]" {
		t.Errorf("--wildcard sends %s", got)
	}
	if got := fmt.Sprint(calls[1].Body["names"]); got != "[example.com]" {
		t.Errorf("without --wildcard sends %s", got)
	}

	api.set(func(a *certAPI) {
		a.createCode = http.StatusConflict
		a.create = `{"status":"error","code":"certificate_exists","message":"A certificate with these names exists.","id":7}`
	})
	_, _, err = captureOutput(t, func() error {
		return cmdCert(certArgs([]string{"create"}, map[string]string{"domain": "example.com", "account": certTestAccount}))
	})
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "(certificate_exists)") || !strings.Contains(err.Error(), "cert pull --id 7") {
		t.Errorf("exists: exit %d: %v", exitCode(err), err)
	}

	for _, opts := range []map[string]string{{"account": certTestAccount}, {"domain": "not a domain", "account": certTestAccount}} {
		if _, _, err := captureOutput(t, func() error { return cmdCert(certArgs([]string{"create"}, opts)) }); exitCode(err) != 2 {
			t.Errorf("%v: exit %d", opts, exitCode(err))
		}
	}
}

func TestCertPullWritesTheFilesAndReloads(t *testing.T) {
	api := newCertAPI(t, "user-token")
	c := makeTestCert(t, []string{"example.com", "*.example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), false, "pkcs8")
	api.bundle = c.bundle(7)
	dir := filepath.Join(t.TempDir(), "ssl", "example.com") // does not exist yet
	marker := filepath.Join(t.TempDir(), "reloads")
	reload := "echo reloaded >> " + marker

	stdout, _, err := captureOutput(t, func() error { return cmdCert(pullArgs(dir, map[string]string{"reload": reload})) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "written to "+dir) || !strings.Contains(stdout, "2027-03-09") {
		t.Errorf("pull output:\n%s", stdout)
	}
	want := map[string]struct {
		body string
		mode os.FileMode
	}{
		"cert.pem":      {c.leafPEM, 0o644},
		"chain.pem":     {c.chainPEM, 0o644},
		"fullchain.pem": {c.leafPEM + c.chainPEM, 0o644},
		"privkey.pem":   {c.keyPEM, 0o600},
	}
	for name, w := range want {
		path := filepath.Join(dir, name)
		if got := readFile(t, path); got != w.body {
			t.Errorf("%s holds:\n%s", name, got)
		}
		if got := fileMode(t, path); got != w.mode {
			t.Errorf("%s mode %o, want %o", name, got, w.mode)
		}
	}
	if fileMode(t, dir) != 0o755 {
		t.Errorf("dir mode %o", fileMode(t, dir))
	}
	if readFile(t, marker) != "reloaded\n" {
		t.Errorf("reload ran %q", readFile(t, marker))
	}
	if left := leftovers(t, dir); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Error("key material printed")
	}
	if got := api.calls(); got[len(got)-1].Path != "/api/accounts/"+certTestAccount+"/origin-certs/7/bundle" {
		t.Errorf("calls: %+v", got)
	}

	// The same certificate again: nothing written, nothing reloaded.
	before, _ := os.Stat(filepath.Join(dir, "privkey.pem"))
	stdout, _, err = captureOutput(t, func() error { return cmdCert(pullArgs(dir, map[string]string{"reload": reload})) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "unchanged") {
		t.Errorf("second pull:\n%s", stdout)
	}
	after, _ := os.Stat(filepath.Join(dir, "privkey.pem"))
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Error("an unchanged certificate was rewritten")
	}
	if readFile(t, marker) != "reloaded\n" {
		t.Error("an unchanged certificate ran the reload")
	}

	// Renewed: a new certificate and key replace the files, and the reload runs.
	renewed := makeTestCert(t, []string{"example.com", "*.example.com"}, time.Date(2027, 6, 7, 10, 0, 0, 0, time.UTC), true, "pkcs1")
	api.set(func(a *certAPI) { a.bundle = renewed.bundle(7) })
	if _, _, err := captureOutput(t, func() error { return cmdCert(pullArgs(dir, map[string]string{"reload": reload})) }); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(dir, "cert.pem")) != renewed.leafPEM || readFile(t, filepath.Join(dir, "privkey.pem")) != renewed.keyPEM {
		t.Error("renewed certificate not written")
	}
	if fileMode(t, filepath.Join(dir, "privkey.pem")) != 0o600 {
		t.Error("renewed key is not 0600")
	}
	if readFile(t, marker) != "reloaded\nreloaded\n" {
		t.Errorf("reload after renewal: %q", readFile(t, marker))
	}
}

func TestCertPullReloadFailureExitsOneWithTheFilesWritten(t *testing.T) {
	api := newCertAPI(t, "user-token")
	c := makeTestCert(t, []string{"example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), false, "sec1")
	api.bundle = c.bundle(7)
	dir := t.TempDir()

	_, _, err := captureOutput(t, func() error { return cmdCert(pullArgs(dir, map[string]string{"reload": "exit 3"})) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "reload command failed") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if readFile(t, filepath.Join(dir, "cert.pem")) != c.leafPEM {
		t.Error("files are not written")
	}
}

func TestCertPullRefusesABundleThatDoesNotHoldTogether(t *testing.T) {
	c := makeTestCert(t, []string{"example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), false, "pkcs8")
	other := makeTestCert(t, []string{"example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), true, "pkcs8")

	wrongKey := c
	wrongKey.keyPEM = other.keyPEM
	wrongFingerprint := c
	wrongFingerprint.fingerprint = other.fingerprint

	for name, bundle := range map[string]string{"key": wrongKey.bundle(7), "fingerprint": wrongFingerprint.bundle(7)} {
		t.Run(name, func(t *testing.T) {
			api := newCertAPI(t, "user-token")
			api.bundle = bundle
			dir := filepath.Join(t.TempDir(), "out")
			marker := filepath.Join(t.TempDir(), "reloads")

			_, stderr, err := captureOutput(t, func() error {
				return cmdCert(pullArgs(dir, map[string]string{"reload": "touch " + marker}))
			})
			if exitCode(err) != 1 || !strings.Contains(err.Error(), "not written") {
				t.Fatalf("exit %d: %v", exitCode(err), err)
			}
			if strings.Contains(err.Error()+stderr, "PRIVATE KEY") {
				t.Error("key material in the error")
			}
			if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
				t.Error("something was written")
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Error("the reload ran")
			}
		})
	}
}

func TestCertPullNotReadyExitsOneWithThePanelMessage(t *testing.T) {
	api := newCertAPI(t, "user-token")
	api.bundleCode = http.StatusConflict
	api.bundle = `{"status":"error","code":"certificate_not_ready","message":"The certificate is still being issued."}`
	dir := filepath.Join(t.TempDir(), "out")

	_, _, err := captureOutput(t, func() error { return cmdCert(pullArgs(dir, nil)) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "still being issued") || !strings.Contains(err.Error(), "(certificate_not_ready)") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Error("something was written")
	}
}

func TestCertPullRefusedTokenSaysHowToMakeOne(t *testing.T) {
	api := newCertAPI(t, "cdnctl_acme_revoked")
	api.bundleCode = http.StatusUnauthorized
	api.bundle = `{"status":"error","code":"token_invalid"}`

	_, _, err := captureOutput(t, func() error { return cmdCert(pullArgs(t.TempDir(), nil)) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "cdnctl acme-token create") || !strings.Contains(err.Error(), "cdnctl configure --token") {
		t.Fatalf("exit %d: %v", exitCode(err), err)
	}
}

func TestCertPullFindsTheCertificateByDomain(t *testing.T) {
	api := newCertAPI(t, "user-token")
	c := makeTestCert(t, []string{"example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), false, "pkcs8")
	api.bundle = c.bundle(12)
	api.list = `{"status":"success","certificates":[
		{"id":11,"names":["example.com"],"status":"expired","not_after":"2026-11-01T00:00:00Z"},
		{"id":12,"names":["example.com","*.example.com"],"status":"active","not_after":"2027-03-09T10:00:00Z"},
		{"id":13,"names":["example.com"],"status":"renewing","not_after":"2027-01-09T10:00:00Z"},
		{"id":14,"names":["www.example.com"],"status":"active","not_after":"2027-05-09T10:00:00Z"}]}`

	args := certArgs([]string{"pull"}, map[string]string{"domain": "example.com", "out_dir": t.TempDir(), "account": certTestAccount})
	if _, _, err := captureOutput(t, func() error { return cmdCert(args) }); err != nil {
		t.Fatal(err)
	}
	calls := api.calls()
	if last := calls[len(calls)-1].Path; last != "/api/accounts/"+certTestAccount+"/origin-certs/12/bundle" {
		t.Errorf("picked %s, want certificate 12 (usable, latest expiry)", last)
	}

	// Two usable ones with the same expiry: ask for --id.
	api.set(func(a *certAPI) {
		a.list = `{"status":"success","certificates":[
			{"id":12,"names":["example.com"],"status":"active","not_after":"2027-03-09T10:00:00Z"},
			{"id":13,"names":["example.com","*.example.com"],"status":"active","not_after":"2027-03-09T10:00:00Z"}]}`
	})
	_, _, err := captureOutput(t, func() error { return cmdCert(args) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "--id") || !strings.Contains(err.Error(), "12, 13") {
		t.Errorf("ambiguous: exit %d: %v", exitCode(err), err)
	}

	// No certificate holds the name.
	args.Options["domain"] = "other.example.net"
	_, _, err = captureOutput(t, func() error { return cmdCert(args) })
	if exitCode(err) != 1 || !strings.Contains(err.Error(), "cdnctl cert create --domain other.example.net") {
		t.Errorf("none: exit %d: %v", exitCode(err), err)
	}
}

func TestCertPullUsageErrors(t *testing.T) {
	newCertAPI(t, "user-token")
	dir := t.TempDir()
	for _, opts := range []map[string]string{
		{"out_dir": dir, "account": certTestAccount},                                     // neither --domain nor --id
		{"domain": "example.com", "id": "7", "out_dir": dir, "account": certTestAccount}, // both
		{"id": "7", "account": certTestAccount},                                          // no --out-dir
		{"id": "x", "out_dir": dir, "account": certTestAccount},
		{"id": "7", "out_dir": dir, "reload": "true", "account": certTestAccount},
		{"id": "7", "out_dir": dir},
	} {
		if _, _, err := captureOutput(t, func() error { return cmdCert(certArgs([]string{"pull"}, opts)) }); exitCode(err) != 2 {
			t.Errorf("%v: exit %d (%v)", opts, exitCode(err), err)
		}
	}
	if _, _, err := captureOutput(t, func() error { return cmdCert(certArgs([]string{"renew"}, nil)) }); exitCode(err) != 2 {
		t.Errorf("unknown action: exit %d", exitCode(err))
	}
}

func TestCertPullPrintCron(t *testing.T) {
	api := newCertAPI(t, "user-token")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	args := certArgs([]string{"pull"}, map[string]string{"domain": "example.com", "out_dir": "/etc/ssl/example.com", "reload": "systemctl reload nginx", "account": certTestAccount}, "print_cron")
	stdout, _, err := captureOutput(t, func() error { return cmdCert(args) })
	if err != nil {
		t.Fatal(err)
	}
	line := ""
	for _, l := range strings.Split(stdout, "\n") {
		if strings.Contains(l, "* * *") {
			line = l
		}
	}
	want := exe + ` cert pull --domain example.com --out-dir /etc/ssl/example.com --reload "systemctl reload nginx" --account ` + certTestAccount + " >> /var/log/cdnctl-cert-pull.log 2>&1"
	if !strings.HasSuffix(line, " * * * "+want) || !filepath.IsAbs(exe) {
		t.Errorf("cron line:\n%s\nwant it to end in:\n%s", line, want)
	}
	var minute, hour int
	if n, _ := fmt.Sscanf(line, "%d %d * * *", &minute, &hour); n != 2 || minute < 0 || minute > 59 || hour < 0 || hour > 23 {
		t.Errorf("minute/hour in %q", line)
	}
	for _, w := range []string{"configure --endpoint ", "--token <cdnctl_acme_", "cdnctl acme-token create"} {
		if !strings.Contains(stdout, w) {
			t.Errorf("output lacks %q:\n%s", w, stdout)
		}
	}
	again, _, _ := captureOutput(t, func() error { return cmdCert(args) })
	if again != stdout {
		t.Error("the schedule is not stable for the same domain")
	}
	if len(api.calls()) != 0 {
		t.Errorf("--print-cron sent requests: %+v", api.calls())
	}

	// A relative --out-dir becomes absolute; % is escaped for cron; --id works too.
	args = certArgs([]string{"pull"}, map[string]string{"id": "7", "out_dir": "certs", "reload": "date +%s > /tmp/x", "account": certTestAccount}, "print_cron")
	stdout, _, err = captureOutput(t, func() error { return cmdCert(args) })
	if err != nil {
		t.Fatal(err)
	}
	cwd, _ := os.Getwd()
	for _, w := range []string{"--id 7", "--out-dir " + filepath.Join(cwd, "certs"), `--reload "date +\%s > /tmp/x"`} {
		if !strings.Contains(stdout, w) {
			t.Errorf("output lacks %q:\n%s", w, stdout)
		}
	}
}

func TestCertUsesTheAcmeTokenSurface(t *testing.T) {
	api := newCertAPI(t, "cdnctl_acme_secret")
	c := makeTestCert(t, []string{"example.com"}, time.Date(2027, 3, 9, 10, 0, 0, 0, time.UTC), false, "pkcs8")
	api.bundle = c.bundle(7)

	for _, args := range []parsedArgs{
		certArgs([]string{"list"}, map[string]string{"account": certTestAccount}),
		certArgs([]string{"create"}, map[string]string{"domain": "example.com", "account": certTestAccount}),
		pullArgs(t.TempDir(), nil),
	} {
		if _, _, err := captureOutput(t, func() error { return cmdCert(args) }); err != nil {
			t.Fatal(err)
		}
	}
	for _, call := range api.calls() {
		if !strings.HasPrefix(call.Path, "/api/acme-token/accounts/"+certTestAccount+"/origin-certs") || call.Auth != "Bearer cdnctl_acme_secret" {
			t.Errorf("%s %s (%s) is not on the acme-token surface", call.Method, call.Path, call.Auth)
		}
	}
	if len(api.calls()) != 3 {
		t.Errorf("calls: %+v", api.calls())
	}
}

// The switches never swallow the next word, and unknown flags stop before anything runs.
func TestCertFlagsThroughRun(t *testing.T) {
	api := newCertAPI(t, "user-token")
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"cert", "create", "--wildcard", "--domain", "example.com", "--account", certTestAccount})
	}); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(api.calls()[0].Body["names"]); got != "[example.com *.example.com]" {
		t.Errorf("names %s", got)
	}
	if _, _, err := captureOutput(t, func() error {
		return run([]string{"cert", "pull", "--id", "7", "--out-dir", t.TempDir(), "--force"})
	}); exitCode(err) != 2 {
		t.Errorf("unknown flag: exit %d", exitCode(err))
	}
	if len(api.calls()) != 1 {
		t.Errorf("an unknown flag sent a request: %+v", api.calls())
	}
}

func TestUsageDocumentsTheCertCommands(t *testing.T) {
	text := usageText(t)
	for _, want := range []string{
		"cdnctl cert list [--account <uuid>] [--json]",
		"cdnctl cert create --domain example.com [--wildcard] [--account <uuid>]",
		`cdnctl cert pull (--domain example.com | --id <id>) --out-dir /etc/ssl/example.com [--reload "systemctl reload nginx"] [--account <uuid>]`,
		`cdnctl cert pull --print-cron (--domain example.com | --id <id>) --out-dir /etc/ssl/example.com [--reload "systemctl reload nginx"] [--account <uuid>]`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("usage lacks %q", want)
		}
	}
}
