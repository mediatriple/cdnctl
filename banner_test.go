package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// bannerCommandLines returns the command lines of the usage banner: the lines
// that start a command, at two spaces.
func bannerCommandLines(t *testing.T) []string {
	t.Helper()
	var lines []string
	for _, line := range strings.Split(usageText(t), "\n") {
		if strings.HasPrefix(line, "  cdnctl ") {
			lines = append(lines, line)
		}
	}
	if len(lines) < 200 {
		t.Fatalf("only %d command lines found in the banner: the reader is broken", len(lines))
	}
	return lines
}

var bannerWords = regexp.MustCompile(`^  cdnctl ((?:[a-z0-9][a-z0-9-]*)(?:\s+[a-z0-9][a-z0-9-]*)*)`)

// bannerCommand is one command of the banner: its words ("waf", "bot-check",
// "off") and the first line that shows it.
type bannerCommand struct {
	words []string
	line  string
}

// bannerCommands returns the distinct commands the banner names.
func bannerCommands(t *testing.T) []bannerCommand {
	t.Helper()
	seen := map[string]bool{}
	var commands []bannerCommand
	for _, line := range bannerCommandLines(t) {
		m := bannerWords.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("a banner line names no command: %q", line)
			continue
		}
		words := strings.Fields(m[1])
		if key := strings.Join(words, " "); !seen[key] {
			seen[key] = true
			commands = append(commands, bannerCommand{words: words, line: line})
		}
	}
	return commands
}

var (
	bannerOptional    = regexp.MustCompile(`\[[^\[\]]*\]`)
	bannerParens      = regexp.MustCompile(`\(([^()]*)\)`)
	bannerPlaceholder = regexp.MustCompile(`<([^<>]*)>`)
)

// bannerPlaceholderValue is a value of the kind a placeholder asks for.
func bannerPlaceholderValue(name string) string {
	switch name {
	case "pull|push|hosting":
		return "pull"
	case "basic|cname":
		return "basic"
	case "webp|webp-avif":
		return "webp"
	case "METHOD":
		return "GET"
	case "code":
		return "TR"
	}
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "email"):
		return "someone@example.com"
	case strings.Contains(lower, "ip"):
		return "203.0.113.7"
	case strings.Contains(lower, "domain"), strings.Contains(lower, "host"), strings.Contains(lower, "zone"):
		return "example.com"
	case strings.Contains(lower, "url"):
		return "https://example.com/repo.git"
	case strings.Contains(lower, "uuid"):
		return "11111111-1111-4111-8111-111111111111"
	case strings.Contains(lower, "id"), strings.Contains(lower, "number"), strings.Contains(lower, "second"), lower == "n":
		return "7"
	case strings.Contains(lower, "ref"):
		return "0123456789abcdef0123456789abcdef"
	}
	return "value1"
}

// bannerRequiredArgs reads what a banner line asks for after the command's
// words, leaving out everything in square brackets: "--app <app_uuid> --yes"
// becomes ["--app", "1111...", "--yes"], "(on|off)" becomes "on".
func bannerRequiredArgs(command bannerCommand) []string {
	rest := strings.TrimPrefix(command.line, bannerWords.FindString(command.line))
	for bannerOptional.MatchString(rest) {
		rest = bannerOptional.ReplaceAllString(rest, " ")
	}
	rest = bannerParens.ReplaceAllStringFunc(rest, func(group string) string {
		inner := strings.TrimSpace(group[1 : len(group)-1])
		if !strings.Contains(inner, "|") {
			return " " // a note
		}
		return " " + strings.TrimSpace(strings.SplitN(inner, "|", 2)[0]) + " "
	})
	rest = bannerPlaceholder.ReplaceAllStringFunc(rest, func(placeholder string) string {
		return bannerPlaceholderValue(placeholder[1 : len(placeholder)-1])
	})

	var args []string
	fields := bannerSplit(rest)
	for i := 0; i < len(fields); i++ {
		field := fields[i]
		if field == "..." || field == "…" || strings.HasPrefix(field, "(") {
			continue
		}
		if i > 0 && fields[i-1] == "--timeout" {
			field = "1" // nothing to wait for here
		}
		if !strings.HasPrefix(field, "{") {
			field = strings.SplitN(field, "|", 2)[0]
		}
		if field != "" {
			args = append(args, field)
		}
	}
	return args
}

// bannerSplit cuts a line into words, keeping a quoted part as one word.
func bannerSplit(line string) []string {
	var fields []string
	var current strings.Builder
	quote := rune(0)
	started := false
	for _, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t':
			if started {
				fields = append(fields, current.String())
				current.Reset()
				started = false
			}
		default:
			current.WriteRune(r)
			started = true
		}
	}
	if started {
		fields = append(fields, current.String())
	}
	return fields
}

// bannerOutcome is everything a run leaves behind that a test can see.
type bannerOutcome struct {
	exit     int
	stdout   string
	stderr   string
	requests []string
}

func (o bannerOutcome) String() string {
	return fmt.Sprintf("exit %d, requests %v, stderr %q", o.exit, o.requests, firstLine(o.stderr))
}

func firstLine(text string) string {
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		return text[:i]
	}
	return text
}

// bannerRun runs one command line in an empty folder, with an empty home and
// against an API that refuses everything, and reports what happened.
func bannerRun(t *testing.T, argv []string) bannerOutcome {
	t.Helper()
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"status":"error","message":"the fake refuses everything"}`)
	}))
	defer server.Close()

	englishMessages(t)
	t.Setenv("CDN_ENDPOINT", server.URL)
	t.Setenv("CDNCTL_ENDPOINT", "")
	t.Setenv("CDN_ACCESS_TOKEN", "test-token")
	t.Setenv("CDNCTL_TOKEN", "")
	t.Setenv("CDN_ACCOUNT", "acct-uuid")
	t.Setenv("CDNCTL_GIT_TOKEN", "")
	t.Setenv("CERTBOT_DOMAIN", "")
	t.Setenv("CERTBOT_VALIDATION", "")
	previousDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(previousDir) }()
	// The files a line names exist, so that a command gets as far as its verb.
	for i := 1; i < len(argv); i++ {
		switch argv[i-1] {
		case "--file", "--cert", "--key", "--ca-file", "--cors-file":
			if !strings.ContainsAny(argv[i], "/\\") {
				_ = os.WriteFile(argv[i], []byte("{}\n"), 0o600)
			}
		}
	}

	// required() and its kin end the process in the middle of a command; here
	// such an ending is caught and counted as the command's exit.
	previousExit := exitProcess
	exitProcess = func(code int) { panic(bannerProcessExit{code}) }
	defer func() { exitProcess = previousExit }()

	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	os.Stdout, os.Stderr = outW, errW
	outC, errC := make(chan string, 1), make(chan string, 1)
	go func() { b, _ := io.ReadAll(outR); outC <- string(b) }()
	go func() { b, _ := io.ReadAll(errR); errC <- string(b) }()

	done := make(chan bannerOutcome, 1)
	go func() {
		outcome := bannerOutcome{}
		func() {
			defer func() {
				if caught := recover(); caught != nil {
					exit, isExit := caught.(bannerProcessExit)
					if !isExit {
						panic(caught)
					}
					outcome.exit = exit.code
				}
			}()
			err := run(argv)
			outcome.exit = exitCodeOf(err)
			outcome.stderr = exitMessageOf(err)
		}()
		done <- outcome
	}()
	var outcome bannerOutcome
	select {
	case outcome = <-done:
	case <-time.After(20 * time.Second):
		os.Stdout, os.Stderr = oldOut, oldErr
		t.Fatalf("cdnctl %s did not end within 20 seconds against an API that refuses everything", strings.Join(argv, " "))
	}
	os.Stdout, os.Stderr = oldOut, oldErr
	outW.Close()
	errW.Close()
	outcome.stdout = <-outC
	outcome.stderr = <-errC + outcome.stderr
	outcome.requests = requests
	return outcome
}

// bannerProcessExit is what the replaced exitProcess panics with.
type bannerProcessExit struct{ code int }

func exitMessageOf(err error) string {
	if err == nil {
		return ""
	}
	if exit, ok := isExitError(err); ok {
		return exit.message
	}
	return err.Error()
}

// bannerArgs are the arguments of the few lines whose own text cannot be read
// as a command line.
var bannerArgs = map[string][]string{
	"push files upload": {},
}

// The banner is the tool's own statement of what it can do, and the help
// centre's contract test trusts it. So every line in it has to be a command
// that runs: a one-word command must be dispatched by run() or registered, and
// a line of several words must end differently from the same line with a word
// that is no verb in its place.
func TestEveryBannerLineDispatches(t *testing.T) {
	source := readFileForTest(t, "main.go")
	runBody := regexp.MustCompile(`(?s)\nfunc run\(args \[\]string\) error \{.*?\n\}\n.*?\nfunc dispatch\(.*?\n\}\n`).FindString(source)
	if runBody == "" {
		t.Fatal("could not read func run")
	}
	builtIn := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z0-9-]+)"`).FindAllStringSubmatch(strings.Join(regexp.MustCompile(`\tcase [^\n]+:`).FindAllString(runBody, -1), "\n"), -1) {
		builtIn[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`args\[0\] == "([a-z0-9-]+)"`).FindAllStringSubmatch(runBody, -1) {
		builtIn[m[1]] = true
	}

	const noVerb = "zz-no-such-verb"
	checked := 0
	for _, command := range bannerCommands(t) {
		words := command.words
		name := strings.Join(words, " ")
		if !builtIn[words[0]] && topCommands[words[0]] == nil {
			t.Errorf("the banner names `cdnctl %s`, but run() has no command %q and none is registered", name, words[0])
			continue
		}
		if len(words) == 1 {
			continue
		}
		extra, given := bannerArgs[name]
		if !given {
			extra = bannerRequiredArgs(command)
		}
		real := bannerRun(t, append(append([]string{}, words...), extra...))
		bogus := append(append([]string{}, words[:len(words)-1]...), noVerb)
		wrong := bannerRun(t, append(append([]string{}, bogus...), extra...))
		checked++
		if strings.Contains(real.stderr, "unknown command") || strings.Contains(real.stderr, "Unknown flag") || strings.Contains(real.stderr, "unknown flag") {
			t.Errorf("`cdnctl %s %s` is the banner's own line and is refused: %s", name, strings.Join(extra, " "), real)
		}
		same := real.exit == wrong.exit && real.stdout == wrong.stdout &&
			strings.ReplaceAll(wrong.stderr, noVerb, words[len(words)-1]) == real.stderr &&
			strings.Join(real.requests, ",") == strings.Join(wrong.requests, ",")
		if same {
			t.Errorf("`cdnctl %s %s` is the banner's own line, but it ends exactly as `cdnctl %s` does (%s): the verb is not dispatched", name, strings.Join(extra, " "), strings.Join(bogus, " "), real)
		}
	}
	if checked < 150 {
		t.Errorf("only %d commands of several words were run: the banner reader is broken", checked)
	}
}

// One command, one place: a line that appears twice in the banner is a merge
// accident, and `cdnctl help <command>` would print it twice.
func TestBannerHasNoDuplicateLines(t *testing.T) {
	seen := map[string]bool{}
	for _, line := range bannerCommandLines(t) {
		if seen[line] {
			t.Errorf("the banner has this line twice: %s", strings.TrimSpace(line))
		}
		seen[line] = true
	}
}

// The banner is grouped: the lines of one command family stand together, so a
// reader who found `cdnctl waf` has found all of it.
func TestBannerKeepsACommandFamilyTogether(t *testing.T) {
	last := ""
	closed := map[string]bool{}
	var order []string
	for _, line := range bannerCommandLines(t) {
		family := strings.Fields(line)[1]
		if family == last {
			continue
		}
		if closed[family] {
			t.Errorf("the lines of `cdnctl %s` are in more than one place in the banner (again after `cdnctl %s`)", family, last)
		}
		if last != "" {
			closed[last] = true
		}
		last = family
		order = append(order, family)
	}
	// Every registered top-level command is in the banner.
	inBanner := map[string]bool{}
	for _, family := range order {
		inBanner[family] = true
	}
	var missing []string
	for name := range topCommands {
		if !inBanner[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("registered commands the banner does not show: %s", strings.Join(missing, ", "))
	}
}

// Every heading of the banner is followed by commands, and every command line
// stands under a heading.
func TestBannerHeadingsHoldCommands(t *testing.T) {
	text := usageText(t)
	start := strings.Index(text, "\nSign in and setup:\n")
	end := strings.Index(text, "\nDestructive commands")
	if start < 0 || end < start {
		t.Fatalf("the grouped part of the banner was not found")
	}
	if strings.Contains(text[:start], "\n  cdnctl ") {
		t.Errorf("a command line stands before the first heading")
	}
	heading := ""
	count := 0
	for _, line := range strings.Split(text[start+1:end], "\n") {
		switch {
		case line != "" && !strings.HasPrefix(line, " "):
			if heading != "" && count == 0 {
				t.Errorf("the heading %q has no command under it", heading)
			}
			if !strings.HasSuffix(line, ":") {
				t.Errorf("a line at the margin that is no heading: %q", line)
			}
			heading, count = line, 0
		case strings.HasPrefix(line, "  cdnctl "):
			count++
		}
	}
	if count == 0 {
		t.Errorf("the heading %q has no command under it", heading)
	}
}
