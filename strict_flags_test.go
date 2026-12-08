package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every command refuses a flag it does not have, before any request. The repro is
// `cdnctl deploy --account <uuid> --dry-run`, which used to archive and upload.
func TestUnknownFlagIsRejectedForEveryCommand(t *testing.T) {
	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("HOME", t.TempDir())
	forceEnglish(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := [][]string{
		{"configure"}, {"login"}, {"logout"}, {"whoami"}, {"status"}, {"mcp"}, {"update"},
		{"accounts", "list"}, {"cp", "a", "b"}, {"files", "ls"}, {"push", "files", "list"},
		{"purge", "--path", "/x"}, {"packages", "list"}, {"cdn", "advanced-rules", "list"},
		{"logs", "status"}, {"init"}, {"check"}, {"deploy", "--dir", project},
		{"deploy-token", "list"}, {"container", "apps", "list"}, {"object-storage", "buckets", "list"},
		{"sync", "a", "b"}, {"waf", "logs"},
	}
	for _, base := range cases {
		args := append(append([]string{}, base...), "--account", "acct-uuid", "--no-such-flag", "x")
		t.Run(strings.Join(base, " "), func(t *testing.T) {
			before := hits
			err := run(args)
			exit, ok := isExitError(err)
			if err == nil || (ok && exit.code == 0) {
				t.Fatalf("expected an error for an unknown flag, got %v", err)
			}
			if hits != before {
				t.Fatalf("the API was called %d time(s) before the unknown flag was refused", hits-before)
			}
		})
	}
}

// forceEnglish pins the message language: other tests leave langOverride behind.
func forceEnglish(t *testing.T) {
	t.Helper()
	saved := langOverride
	langOverride = "en"
	t.Setenv("CDNCTL_LANG", "en")
	t.Cleanup(func() { langOverride = saved })
}

func TestDeployDryRunIsRefusedNamingTheFlag(t *testing.T) {
	forceEnglish(t)
	err := run([]string{"deploy", "--account", "acct-uuid", "--dry-run"})
	exit, ok := isExitError(err)
	if !ok || exit.code != 2 {
		t.Fatalf("want exit 2, got %v", err)
	}
	for _, want := range []string{"cdnctl deploy", "--dry-run", "Flags for cdnctl deploy", "cdnctl deploy --help"} {
		if !strings.Contains(exit.message, want) {
			t.Errorf("message lacks %q:\n%s", want, exit.message)
		}
	}
}

func TestUnknownFlagSuggestsTheClosest(t *testing.T) {
	forceEnglish(t)
	err := run([]string{"deploy", "--skip-check"})
	exit, _ := isExitError(err)
	if !strings.Contains(exit.message, "Did you mean: --skip-checks") {
		t.Fatalf("no suggestion:\n%s", exit.message)
	}
	err = run([]string{"whoami", "--bogus"})
	exit, _ = isExitError(err)
	if !strings.Contains(exit.message, "takes no flags") {
		t.Fatalf("flagless command not said so:\n%s", exit.message)
	}
}

func TestUnknownFlagMessageIsTranslated(t *testing.T) {
	forceEnglish(t)
	err := run([]string{"deploy", "--dry-run", "--lang", "tr"})
	exit, _ := isExitError(err)
	if !strings.Contains(exit.message, "bilinmeyen bayrak --dry-run") {
		t.Fatalf("message not translated:\n%s", exit.message)
	}
}

// Every flag the table lists, in both spellings, passes the check; so do the
// separator and the short switches the commands read from their positionals.
func TestKnownFlagsAreAccepted(t *testing.T) {
	for command, flags := range commandFlags {
		for _, flag := range append(append([]string{}, flags...), commonFlags...) {
			dashed := "--" + strings.ReplaceAll(flag, "_", "-")
			for _, argv := range [][]string{{dashed}, {dashed, "value"}, {dashed + "=value"}} {
				if err := checkFlags(command, parseArgs(argv)); err != nil {
					t.Errorf("%s %v refused: %v", command, argv, err)
				}
			}
		}
	}
	for _, argv := range [][]string{{"cp", "-r", "a", "b"}, {"cp", "-R", "a", "b"}, {"cp", "--", "a", "b"}, {"container", "apps", "update", "--env", "A=--x", "--"}} {
		if err := checkFlags(argv[0], parseArgs(argv[1:])); err != nil {
			t.Errorf("%v refused: %v", argv, err)
		}
	}
	if err := checkFlags("cp", parseArgs([]string{"-x", "a", "b"})); err == nil {
		t.Error("cp -x accepted")
	}
	if err := checkFlags("deploy", parseArgs([]string{"-dry-run"})); err == nil {
		t.Error("-dry-run (one dash) accepted")
	}
}

// Every --flag the usage text shows for a command must be in the table, or the
// documented command would be refused. Guards against the table drifting.
func TestUsageFlagsAreAllInTheTable(t *testing.T) {
	flag := regexp.MustCompile(`--[a-z][a-z0-9-]*`)
	paren := regexp.MustCompile(`\([^)]*\)`)
	for _, line := range strings.Split(usageText(t), "\n") {
		// Command lines sit at two spaces; deeper lines are prose about them.
		if !strings.HasPrefix(line, "  cdnctl ") {
			continue
		}
		command := strings.Fields(line)[1]
		allowed, ok := commandFlags[command]
		if !ok {
			continue
		}
		line = paren.ReplaceAllString(line, "")
		for _, f := range flag.FindAllString(line, -1) {
			key := strings.ReplaceAll(strings.TrimPrefix(f, "--"), "-", "_")
			if !containsString(allowed, key) && !containsString(commonFlags, key) {
				t.Errorf("usage shows %s for %q but the flag table lacks it:\n%s", f, command, line)
			}
		}
	}
}
