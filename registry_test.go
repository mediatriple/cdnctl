package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// registryScratch lets a test register things and puts the registries back
// afterwards, so a probe command never leaks into another test.
func registryScratch(t *testing.T) {
	t.Helper()
	top := map[string]func(parsedArgs) error{}
	for name, handler := range topCommands {
		top[name] = handler
	}
	cdn := map[string]func(parsedArgs) error{}
	for name, handler := range cdnSubcommands {
		cdn[name] = handler
	}
	switches := map[string]map[string]bool{}
	for command, set := range commandSwitches {
		copied := map[string]bool{}
		for key, on := range set {
			copied[key] = on
		}
		switches[command] = copied
	}
	flags := map[string][]string{}
	for command, list := range commandFlags {
		flags[command] = list // addFlags replaces a list, it never writes into one
	}
	tools := map[string]registeredMcpTool{}
	for name, tool := range registeredMcpTools {
		tools[name] = tool
	}
	conflicts := append([]string{}, messageConflicts...)
	t.Cleanup(func() {
		topCommands, cdnSubcommands, commandSwitches, commandFlags = top, cdn, switches, flags
		registeredMcpTools, messageConflicts = tools, conflicts
	})
}

// addProbeMessages adds one message in every language and removes it again.
func addProbeMessages(t *testing.T, key string, translations map[string]string) {
	t.Helper()
	for lang, text := range translations {
		addMessages(lang, map[string]string{key: text})
	}
	t.Cleanup(func() {
		for lang := range translations {
			delete(catalogs[lang], key)
		}
	})
}

func mustPanic(t *testing.T, what string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s did not panic", what)
		}
	}()
	fn()
}

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	if exit, ok := isExitError(err); ok {
		return exit.code
	}
	return 1
}

// A top-level command registered from another file is dispatched by run(), its
// flags pass the strict check, its switches never take the next word, and a
// flag it does not have is refused before the handler runs.
func TestRegisteredCommandIsDispatchedWithItsFlagsAndSwitches(t *testing.T) {
	registryScratch(t)
	englishMessages(t)

	var got parsedArgs
	calls := 0
	registerCommand("probe", func(args parsedArgs) error {
		calls++
		got = args
		return nil
	})
	addFlags("probe", "zone", "--record-type")
	addSwitches("probe", "yes", "dry-run")

	if err := run([]string{"probe", "records", "rm", "--yes", "12", "--zone", "example.com", "--dry-run", "www", "--record-type=A"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if calls != 1 {
		t.Fatalf("handler ran %d times, want 1", calls)
	}
	if strings.Join(got.Positionals, " ") != "records rm 12 www" {
		t.Errorf("positionals = %q: a switch took the next word", got.Positionals)
	}
	if !got.Bools["yes"] || !got.Bools["dry_run"] {
		t.Errorf("switches not set: %#v", got.Bools)
	}
	if got.Options["zone"] != "example.com" || got.Options["record_type"] != "A" {
		t.Errorf("options = %#v", got.Options)
	}

	err := run([]string{"probe", "records", "--zone", "example.com", "--no-such-flag", "x"})
	exit, _ := isExitError(err)
	if exit.code != 2 || calls != 1 {
		t.Fatalf("unknown flag: exit %d, handler calls %d (want exit 2 and no new call)", exit.code, calls)
	}
	for _, want := range []string{"cdnctl probe", "--no-such-flag", "--zone", "--record-type", "--dry-run", "--yes"} {
		if !strings.Contains(exit.message, want) {
			t.Errorf("refusal lacks %q:\n%s", want, exit.message)
		}
	}

	// Asking for help never runs the command, also behind a switch.
	if _, err := captureStdout(func() error { return run([]string{"probe", "rm", "--yes", "-h"}) }); err != nil || calls != 1 {
		t.Fatalf("-h after a switch: err %v, handler calls %d (want none)", err, calls)
	}
	if _, err := captureStdout(func() error { return run([]string{"probe", "rm", "--help"}) }); err != nil || calls != 1 {
		t.Fatalf("--help: err %v, handler calls %d (want none)", err, calls)
	}

	// What the handler returns is what run() returns.
	registerCommand("probe-fails", func(parsedArgs) error { return errExitMessage(1, "refused") })
	if code := exitCodeOf(run([]string{"probe-fails"})); code != 1 {
		t.Errorf("exit code %d, want the handler's 1", code)
	}
	// A registered command with no flags of its own takes none.
	err = run([]string{"probe-fails", "--anything"})
	if exit, _ := isExitError(err); exit.code != 2 || !strings.Contains(exit.message, "takes no flags") {
		t.Errorf("a flag on a flagless registered command: %v", err)
	}
}

// Switches registered for a built-in command reach that command too.
func TestRegisteredSwitchesApplyToABuiltInCommand(t *testing.T) {
	registryScratch(t)
	englishMessages(t)

	var got parsedArgs
	registerCdnSubcommand("probe-sub", func(args parsedArgs) error {
		got = args
		return nil
	})
	addFlags("cdn", "hostname")
	addSwitches("cdn", "yes")

	if err := run([]string{"cdn", "probe-sub", "delete", "--yes", "www.example.com", "--account", "acct-uuid", "--hostname", "a.example.com"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if strings.Join(got.Positionals, " ") != "delete www.example.com" {
		t.Errorf("positionals = %q, want the words after the subcommand name", got.Positionals)
	}
	if !got.Bools["yes"] || got.Options["account"] != "acct-uuid" || got.Options["hostname"] != "a.example.com" {
		t.Errorf("flags lost: options %#v bools %#v", got.Options, got.Bools)
	}

	// The flags the table already had for cdn are still there.
	if err := checkFlags("cdn", parseArgs([]string{"advanced-rules", "create", "--account", "a", "--file", "rule.json"})); err != nil {
		t.Errorf("cdn lost a flag it had: %v", err)
	}
	if err := checkFlags("cdn", parseArgs([]string{"probe-sub", "--bogus"})); err == nil {
		t.Error("cdn accepted an unknown flag")
	}
}

// container and object-storage share one flag list: a flag added to one must
// not appear on the other.
func TestAddFlagsCopiesASharedList(t *testing.T) {
	registryScratch(t)
	addFlags("container", "registry_probe_flag")
	if !containsString(commandFlags["container"], "registry_probe_flag") {
		t.Fatal("flag not added to container")
	}
	if containsString(commandFlags["object-storage"], "registry_probe_flag") || containsString(containerFlags, "registry_probe_flag") {
		t.Fatal("a flag added to container leaked into the shared list")
	}
	before := len(commandFlags["container"])
	addFlags("container", "--registry-probe-flag", "account")
	if len(commandFlags["container"]) != before {
		t.Fatal("a flag already listed was added twice")
	}
}

// A built-in command wins over a registered one of the same name, at the top
// level and under cdn. Registering a name twice panics at start.
func TestBuiltInCommandsWinAndDuplicatesPanic(t *testing.T) {
	registryScratch(t)
	englishMessages(t)

	shadowCalls := 0
	shadow := func(parsedArgs) error {
		shadowCalls++
		return nil
	}
	registerCommand("accounts", shadow)
	out, err := captureStdout(func() error { return run([]string{"accounts", "current"}) })
	if err != nil || !strings.Contains(out, "No default account") {
		t.Fatalf("the built-in accounts did not run: err %v, out %q", err, out)
	}

	registerCdnSubcommand("advanced-rules", shadow)
	err = run([]string{"cdn", "advanced-rules", "validate", "--account", "acct-uuid"})
	if exit, _ := isExitError(err); exit.code != 2 || !strings.Contains(exit.message, "cdnctl cdn advanced-rules validate") {
		t.Fatalf("the built-in advanced-rules did not run: %v", err)
	}
	if shadowCalls != 0 {
		t.Fatalf("a registered command replaced a built-in one (%d calls)", shadowCalls)
	}

	// Unknown names still end in the banner and exit 2.
	_, stderr, err := captureOutput(t, func() error { return run([]string{"no-such-command"}) })
	if exitCodeOf(err) != 2 || !strings.Contains(stderr, `unknown command "no-such-command"`) {
		t.Errorf("unknown command: exit %d, stderr %q", exitCodeOf(err), stderr)
	}
	if _, _, err := captureOutput(t, func() error { return run([]string{"cdn", "no-such-subcommand"}) }); exitCodeOf(err) != 2 {
		t.Errorf("unknown cdn subcommand: exit %d, want 2", exitCodeOf(err))
	}

	noop := func(parsedArgs) error { return nil }
	registerCommand("probe", noop)
	registerCdnSubcommand("probe-sub", noop)
	tool := mcpTool{Name: "probe_tool", Description: "probe", InputSchema: objSchema(map[string]any{})}
	handler := func(map[string]any) (any, *rpcError) { return nil, nil }
	registerMcpTool(tool, handler)

	mustPanic(t, "a second registerCommand of one name", func() { registerCommand("probe", noop) })
	mustPanic(t, "a second registerCdnSubcommand of one name", func() { registerCdnSubcommand("probe-sub", noop) })
	mustPanic(t, "a second registerMcpTool of one name", func() { registerMcpTool(tool, handler) })
	mustPanic(t, "registerMcpTool with a built-in tool's name", func() {
		registerMcpTool(mcpTool{Name: "deploy", Description: "x", InputSchema: objSchema(map[string]any{})}, handler)
	})
	mustPanic(t, "registerMcpTool without a schema", func() { registerMcpTool(mcpTool{Name: "bare"}, handler) })
	mustPanic(t, "registerCommand without a handler", func() { registerCommand("nil-handler", nil) })
	mustPanic(t, "addSwitches for waf", func() { addSwitches("waf", "yes") })
	mustPanic(t, "addSwitches for cert", func() { addSwitches("cert", "yes") })
	mustPanic(t, "addFlags for sync", func() { addFlags("sync", "delete") })
	mustPanic(t, "addMessages for an unknown language", func() { addMessages("xx", map[string]string{"a": "b"}) })
}

// `cdnctl help` prints the banner; `cdnctl help <command>` reaches a registered
// help command once there is one.
func TestHelpGoesToARegisteredHelpCommandOnlyWithATopic(t *testing.T) {
	registryScratch(t)
	englishMessages(t)
	delete(topCommands, "help") // the hook is tested here, not a real help command

	out, err := captureStdout(func() error { return run([]string{"help", "deploy"}) })
	if err != nil || !strings.Contains(out, "Usage:") {
		t.Fatalf("help <command> with no registered help: err %v", err)
	}

	var topic []string
	registerCommand("help", func(args parsedArgs) error {
		topic = args.Positionals
		return nil
	})
	if _, err := captureStdout(func() error { return run([]string{"help", "cdn", "domains"}) }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(topic, " ") != "cdn domains" {
		t.Errorf("registered help got %q", topic)
	}
	topic = nil
	for _, argv := range [][]string{{"help"}, {"--help"}, {"-h"}} {
		out, err := captureStdout(func() error { return run(argv) })
		if err != nil || !strings.Contains(out, "Usage:") || topic != nil {
			t.Errorf("%v: err %v, banner %v, registered help called %v", argv, err, strings.Contains(out, "Usage:"), topic != nil)
		}
	}
}

// Messages added from another file are what T() returns, in every language.
func TestAddedMessagesAreTranslatedInEveryLanguage(t *testing.T) {
	registryScratch(t)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CDNCTL_LANG", "")
	previous := langOverride
	t.Cleanup(func() { langOverride = previous })

	const key = "Registry probe: %s is ready."
	translations := map[string]string{
		langTR: "Kayıt denemesi: %s hazır.",
		langES: "Prueba del registro: %s está listo.",
		langFR: "Essai du registre : %s est prêt.",
		langRU: "Проба реестра: %s готов.",
		langAR: "تجربة السجل: %s جاهز.",
		langFA: "آزمایش رجیستری: %s آماده است.",
	}
	if len(translations) != len(catalogs) {
		t.Fatalf("the probe has %d languages, the catalogs %d", len(translations), len(catalogs))
	}
	addProbeMessages(t, key, translations)

	for lang, want := range translations {
		langOverride = lang
		if got := T(key); got != want {
			t.Errorf("%s: T() = %q, want %q", lang, got, want)
		}
	}
	langOverride = langEN
	if got := T(key); got != key {
		t.Errorf("en: T() = %q, want the key", got)
	}

	// The same text again is fine; another text for the same key is kept out
	// and recorded.
	addMessages(langTR, map[string]string{key: translations[langTR]})
	if len(messageConflicts) != 0 {
		t.Fatalf("an identical translation was recorded as a conflict: %v", messageConflicts)
	}
	addMessages(langTR, map[string]string{key: "Başka bir çeviri: %s."})
	if len(messageConflicts) != 1 || !strings.Contains(messageConflicts[0], key) {
		t.Fatalf("conflicts = %v, want the one key", messageConflicts)
	}
	langOverride = langTR
	if got := T(key); got != translations[langTR] {
		t.Errorf("the first translation must stay in use, got %q", got)
	}
}

// Two files gave one English text two different translations in one language:
// the first one is in use. Remove one of them.
func TestRegistryMessagesDoNotConflict(t *testing.T) {
	for _, conflict := range messageConflicts {
		t.Errorf("translated twice, differently: %s", conflict)
	}
}

// What init() registered must be usable: a registered name that a built-in
// command already has would never run, a command written into the map directly
// has no flag check, and a switch that is not a flag would be refused.
func TestRegistryIsConsistent(t *testing.T) {
	quoted := regexp.MustCompile(`"([a-z0-9-]+)"`)
	casesIn := func(file, from string) map[string]bool {
		body := readFileForTest(t, file)
		start := strings.Index(body, from)
		if start < 0 {
			t.Fatalf("%s: cannot find %q", file, from)
		}
		body = body[start:]
		if end := strings.Index(body, "\n}\n"); end > 0 {
			body = body[:end]
		}
		names := map[string]bool{}
		for _, line := range strings.Split(body, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "case ") {
				continue
			}
			for _, m := range quoted.FindAllStringSubmatch(line, -1) {
				names[m[1]] = true
			}
		}
		return names
	}

	builtinTop := casesIn("main.go", "func dispatch(")
	builtinCdn := casesIn("cdn_rules.go", "func cmdCdn(")
	for _, name := range []string{"whoami", "status", "cdn", "waf", "cert", "sync"} {
		if !builtinTop[name] {
			t.Fatalf("the built-in command list was not read: %q is missing", name)
		}
	}
	if !builtinCdn["advanced-rules"] {
		t.Fatal("the built-in cdn subcommand list was not read")
	}
	builtinTop["version"] = true // answered before the dispatch

	for name := range topCommands {
		if builtinTop[name] {
			t.Errorf("registered command %q can never run: a built-in command has that name", name)
		}
		if _, ok := commandFlags[name]; !ok {
			t.Errorf("command %q has no flag table: register it with registerCommand, not by writing to topCommands", name)
		}
	}
	for name := range cdnSubcommands {
		if builtinCdn[name] {
			t.Errorf("registered cdn subcommand %q can never run: a built-in subcommand has that name", name)
		}
	}
	for command, set := range commandSwitches {
		if command == "waf" || command == "cert" || command == "sync" {
			t.Errorf("commandSwitches[%q] is never read: that command parses with its own table", command)
		}
		for key := range set {
			if !containsString(commandFlags[command], key) {
				t.Errorf("switch --%s of %q is not in the flag table: use addSwitches", key, command)
			}
		}
	}
	for name, registered := range registeredMcpTools {
		if registered.tool.Name != name || registered.tool.Description == "" || registered.tool.InputSchema["type"] != "object" {
			t.Errorf("MCP tool %q needs its name, a description and an object schema", name)
		}
	}
}

// mcpSession feeds JSON-RPC lines to `cdnctl mcp` and returns its answers. It
// fails the test when stdout carries anything that is not a JSON-RPC message.
func mcpSession(t *testing.T, requests ...string) []map[string]any {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for _, line := range requests {
			_, _ = io.WriteString(writer, line+"\n")
		}
		writer.Close()
	}()
	oldStdin := os.Stdin
	os.Stdin = reader
	defer func() {
		os.Stdin = oldStdin
		reader.Close()
	}()

	stdout, _, err := captureOutput(t, func() error { return cmdMcp(parsedArgs{}) })
	if err != nil {
		t.Fatalf("cmdMcp: %v", err)
	}
	var answers []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		var answer map[string]any
		if err := json.Unmarshal([]byte(line), &answer); err != nil || answer["jsonrpc"] != "2.0" {
			t.Fatalf("stdout carries a line that is not JSON-RPC: %q", line)
		}
		answers = append(answers, answer)
	}
	if len(answers) != len(requests) {
		t.Fatalf("%d answers for %d requests:\n%s", len(answers), len(requests), stdout)
	}
	return answers
}

func mcpCallLine(id int, tool, arguments string) string {
	if arguments == "" {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q}}`, id, tool)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, arguments)
}

// mcpText returns the text of a tools/call answer and whether it is an error.
func mcpText(t *testing.T, answer map[string]any) (string, bool) {
	t.Helper()
	result, ok := answer["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result in %v", answer)
	}
	content, _ := result["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("want one content item, got %v", result["content"])
	}
	item, _ := content[0].(map[string]any)
	isError, _ := result["isError"].(bool)
	return strval(item["text"]), isError
}

// A tool registered from another file is listed after the built-in ones, gets
// its JSON arguments, cannot write into the protocol stream, and is refused
// without confirm when it asks for one. The built-in tools answer as before.
func TestRegisteredMcpToolIsListedAndCalled(t *testing.T) {
	registryScratch(t)
	englishMessages(t)
	t.Setenv("CDN_ACCOUNT", "")

	var seen map[string]any
	registerMcpTool(mcpTool{
		Name:        "zz_probe_read",
		Description: "Probe: echoes its arguments.",
		InputSchema: objSchema(map[string]any{
			"zone":  map[string]any{"type": "string"},
			"limit": map[string]any{"type": "integer"},
		}, "zone"),
	}, func(args map[string]any) (any, *rpcError) {
		seen = args
		fmt.Println("a handler must not be able to print into the protocol")
		if mcpString(args, "zone") == "" {
			return nil, &rpcError{Code: -32602, Message: "zone is required"}
		}
		return map[string]any{"zone": mcpString(args, "zone"), "limit": mcpInt(args, "limit", 50), "all": mcpBool(args, "all", false)}, nil
	})

	deleted := 0
	registerMcpTool(mcpTool{
		Name:        "aa_probe_delete",
		Description: "Probe: deletes something.",
		InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "string"}, "confirm": mcpConfirmProperty()}, "id"),
	}, func(args map[string]any) (any, *rpcError) {
		if rerr := mcpConfirm(args, "delete record "+mcpString(args, "id")); rerr != nil {
			return nil, rerr
		}
		deleted++
		return mcpRun(func() error {
			fmt.Println(`{"status":"error","message":"Record not found"}`)
			fmt.Fprintln(os.Stderr, "The record was not deleted.")
			return errExit(1)
		})
	})

	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "zz_probe_read", `{"zone":"example.com","limit":5,"all":true}`),
		mcpCallLine(3, "zz_probe_read", ``),
		mcpCallLine(4, "zz_probe_read", `"not an object"`),
		mcpCallLine(5, "aa_probe_delete", `{"id":"12"}`),
		mcpCallLine(6, "aa_probe_delete", `{"id":"12","confirm":true}`),
		mcpCallLine(7, "no_such_tool", `{}`),
		mcpCallLine(8, "project_info", fmt.Sprintf(`{"dir":%q}`, t.TempDir())),
		mcpCallLine(9, "project_info", `{"dir":["."]}`),
		mcpCallLine(10, "app_show", `{"account":"acct-uuid"}`),
		mcpCallLine(11, "zz_probe_read", `null`),
	)

	// 1: the built-in tools first, in their order, then the registered ones by name.
	listed, _ := answers[0]["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, item := range listed {
		tool, _ := item.(map[string]any)
		names = append(names, strval(tool["name"]))
		if tool["description"] == "" || tool["inputSchema"] == nil {
			t.Errorf("tool %v is listed without a description or a schema", tool["name"])
		}
	}
	if len(names) < len(mcpTools)+2 {
		t.Fatalf("tools/list = %q", names)
	}
	for i, builtin := range mcpTools {
		if names[i] != builtin.Name {
			t.Errorf("tools/list[%d] = %q, want the built-in tool %q", i, names[i], builtin.Name)
		}
	}
	registered := names[len(mcpTools):]
	if !sort.StringsAreSorted(registered) || !containsString(registered, "aa_probe_delete") || !containsString(registered, "zz_probe_read") {
		t.Errorf("the registered tools must follow by name and hold both probes: %q", registered)
	}

	// 2: the handler got its arguments and its result came back as JSON.
	text, isError := mcpText(t, answers[1])
	var echoed map[string]any
	if err := json.Unmarshal([]byte(text), &echoed); err != nil || isError {
		t.Fatalf("call 2: isError %v, text %q", isError, text)
	}
	if echoed["zone"] != "example.com" || echoed["limit"] != float64(5) || echoed["all"] != true {
		t.Errorf("call 2 echoed %v", echoed)
	}

	// 3 and 11: no arguments, or null, is an empty object; the handler's own refusal is an error answer.
	for _, index := range []int{2, 10} {
		if text, isError := mcpText(t, answers[index]); !isError || text != "zone is required" {
			t.Errorf("answer %d: isError %v, text %q", index+1, isError, text)
		}
	}
	if seen == nil || len(seen) != 0 {
		t.Errorf("a call without arguments must give the handler an empty map, got %#v", seen)
	}

	// 4: arguments that are not an object are a protocol error.
	rpcErr, _ := answers[3]["error"].(map[string]any)
	if rpcErr == nil || rpcErr["message"] != "invalid params" {
		t.Errorf("answer 4: want the invalid params error, got %v", answers[3])
	}
	// 9: a value of the wrong type is refused by name; dir takes a string (a
	// whole number is read as one, so the probe sends a list).
	if text, isError := mcpText(t, answers[8]); !isError || text != "dir must be a string. Nothing was sent." {
		t.Errorf("answer 9: isError %v, %q", isError, text)
	}

	// 5: refused without confirm, nothing ran. 6: with confirm it ran, failed, and the answer
	// is an error that still carries the command's JSON.
	if text, isError := mcpText(t, answers[4]); !isError || !strings.Contains(text, `"confirm": true`) || !strings.Contains(text, "delete record 12") {
		t.Errorf("call 5: isError %v, text %q", isError, text)
	}
	text, isError = mcpText(t, answers[5])
	var failed map[string]any
	if err := json.Unmarshal([]byte(text), &failed); err != nil || !isError {
		t.Fatalf("call 6: isError %v, text %q", isError, text)
	}
	output, _ := failed["output"].(map[string]any)
	if deleted != 1 || failed["succeeded"] != false || failed["exit_code"] != float64(1) ||
		output["message"] != "Record not found" || failed["messages"] != "The record was not deleted." || failed["error"] != "The record was not deleted." {
		t.Errorf("call 6 (handler ran %d times): %v", deleted, failed)
	}

	// 7: an unknown tool. 8 and 10: built-in tools as before.
	if text, isError := mcpText(t, answers[6]); !isError || text != "unknown tool: no_such_tool" {
		t.Errorf("call 7: isError %v, text %q", isError, text)
	}
	if text, isError := mcpText(t, answers[7]); isError || !strings.Contains(text, `"project"`) || !strings.Contains(text, `"agents"`) {
		t.Errorf("call 8 (project_info): isError %v, text %q", isError, text)
	}
	if text, isError := mcpText(t, answers[9]); !isError || text != "app (uuid) is required" {
		t.Errorf("call 10 (app_show without app): isError %v, text %q", isError, text)
	}
}

func TestMcpRunReportsWhatACommandDid(t *testing.T) {
	result, rerr := mcpRun(func() error {
		fmt.Println(`{"status":"success","rows":[1,2]}`)
		fmt.Fprintln(os.Stderr, "(using saved account acct-uuid)")
		return nil
	})
	got, _ := result.(map[string]any)
	output, _ := got["output"].(map[string]any)
	if rerr != nil || got["succeeded"] != true || output["status"] != "success" || got["messages"] != "(using saved account acct-uuid)" {
		t.Errorf("success: rerr %v, result %v", rerr, got)
	}
	if _, has := got["error"]; has {
		t.Errorf("a success carries no error: %v", got)
	}

	result, rerr = mcpRun(func() error {
		fmt.Println("ID  NAME")
		return errExitMessage(2, "usage: cdnctl probe --zone <zone>")
	})
	got, _ = result.(map[string]any)
	if rerr == nil || rerr.Message != "usage: cdnctl probe --zone <zone>" || got["output"] != "ID  NAME" || got["exit_code"] != 2 || got["succeeded"] != false {
		t.Errorf("failure: rerr %v, result %v", rerr, got)
	}

	result, rerr = mcpRun(func() error { return errExit(1) })
	got, _ = result.(map[string]any)
	if rerr == nil || got["error"] != "the command failed" {
		t.Errorf("silent failure: rerr %v, result %v", rerr, got)
	}

	if account, rerr := mcpAccountArg(map[string]any{"account": " acct-uuid "}); rerr != nil || account != "acct-uuid" {
		t.Errorf("mcpAccountArg = %q, %v", account, rerr)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("CDN_ACCOUNT", "")
	if _, rerr := mcpAccountArg(map[string]any{}); rerr == nil {
		t.Error("mcpAccountArg must refuse when there is no account at all")
	}
	if mcpInt(map[string]any{"n": 2.5}, "n", 7) != 7 || mcpInt(map[string]any{"n": "3"}, "n", 7) != 7 || mcpInt(map[string]any{"n": float64(3)}, "n", 7) != 3 {
		t.Error("mcpInt must take whole numbers only")
	}
	if !mcpBool(map[string]any{}, "dry_run", true) || mcpBool(map[string]any{"dry_run": false}, "dry_run", true) {
		t.Error("mcpBool must use the fallback only for an absent argument")
	}
}

// The failure set of a call: what exits 1 and what is an answer.
func TestApiRefused(t *testing.T) {
	englishMessages(t)
	cases := []struct {
		name    string
		resp    map[string]any
		refused bool
		reason  string
	}{
		{"success", map[string]any{"_http_status": 200, "status": "success"}, false, ""},
		{"status info is success", map[string]any{"_http_status": 200, "status": "info", "message": "Purge queued"}, false, ""},
		{"status ok is success", map[string]any{"_http_status": 200, "status": "ok"}, false, ""},
		{"status true", map[string]any{"_http_status": 200, "status": true}, false, ""},
		{"no status at all", map[string]any{"_http_status": 200, "accounts": []any{}}, false, ""},
		{"a decoded status code", map[string]any{"_http_status": float64(201), "status": "success"}, false, ""},
		{"200 status error", map[string]any{"_http_status": 200, "status": "error", "message": "Hostname is in use"}, true, "Hostname is in use"},
		{"200 status false", map[string]any{"_http_status": 200, "status": false, "message": "No"}, true, "No"},
		{"200 status warning", map[string]any{"_http_status": 200, "status": "warning", "message": "Account is paused"}, true, "Account is paused"},
		{"200 status confirm", map[string]any{"_http_status": 200, "status": "confirm", "message": "Used by 2 apps"}, true, "Used by 2 apps"},
		{"200 status fail", map[string]any{"_http_status": 200, "status": "fail"}, true, "unexpected response from the API"},
		{"200 status failed", map[string]any{"_http_status": 200, "status": "Failed"}, true, "unexpected response from the API"},
		{"403 read only", map[string]any{"_http_status": 403, "status": "error", "code": "read_only_role", "message": "Your role is read-only."}, true, "Your role is read-only."},
		{"404 bare", map[string]any{"_http_status": 404}, true, "HTTP 404"},
		{"500 html", map[string]any{"_http_status": 500, "raw_body": "<html>"}, true, "HTTP 500"},
		{"422 with fields", map[string]any{"_http_status": 422, "message": "The given data was invalid.", "errors": map[string]any{
			"target": []any{"The target field is required."},
			"name":   []any{"The name is too long.", "The name has spaces."},
		}}, true, "The given data was invalid.\n  name: The name is too long.\n  name: The name has spaces.\n  target: The target field is required."},
		{"200 errors as a list", map[string]any{"_http_status": 200, "status": "error", "errors": []any{"first", "second"}}, true, "  first\n  second"},
		{"never arrived", map[string]any{"status": false, "http_status": 0, "error": "dial tcp: connection refused"}, true, "dial tcp: connection refused"},
		{"control characters are made visible", map[string]any{"_http_status": 400, "message": "bad\x1b[31m"}, true, `bad\u001b[31m`},
	}
	for _, tc := range cases {
		refused, reason := apiRefused(tc.resp)
		if refused != tc.refused || reason != tc.reason {
			t.Errorf("%s: apiRefused = %v, %q; want %v, %q", tc.name, refused, reason, tc.refused, tc.reason)
		}
	}
}

func TestFeatureOffIsABare404(t *testing.T) {
	englishMessages(t)
	for name, resp := range map[string]map[string]any{
		"the panel's not found page": {"_http_status": 404, "raw_body": "<!DOCTYPE html><html>...</html>"},
		"an empty JSON 404":          {"_http_status": 404, "message": ""},
		"a plain JSON 404":           {"_http_status": 404, "message": "Not Found"},
	} {
		if !featureOff(resp) {
			t.Errorf("%s was not read as a switched-off feature", name)
		}
	}
	for name, resp := range map[string]map[string]any{
		"a controller's not found": {"_http_status": 404, "status": "error", "message": "Account not found"},
		"a coded not found":        {"_http_status": 404, "code": "geo_dns_unavailable"},
		"a missing record":         {"_http_status": 404, "message": "No query results for model [App\\Models\\Zone] 12"},
		"an answer":                {"_http_status": 200},
		"a refusal":                {"_http_status": 403, "message": "Forbidden"},
	} {
		if featureOff(resp) {
			t.Errorf("%s was read as a switched-off feature", name)
		}
	}
	exit, ok := isExitError(errFeatureOff())
	if !ok || exit.code != 1 || exit.message != "This feature is not available on this installation." {
		t.Errorf("errFeatureOff = %#v", exit)
	}
}

// A deploy token or a certificate token is told to sign in, in the reader's
// language, before any request; a session token passes.
func TestNeedSessionRefusesALimitedToken(t *testing.T) {
	englishMessages(t)
	t.Setenv("CDNCTL_TOKEN", "")
	for _, token := range []string{"cdnctl_0123456789abcdef", acmeTokenPrefix + "0123456789abcdef"} {
		t.Setenv("CDN_ACCESS_TOKEN", token)
		exit, ok := isExitError(needSession())
		if !ok || exit.code != 2 || !strings.Contains(exit.message, "needs a login session") || !strings.Contains(exit.message, "cdnctl login") {
			t.Errorf("token %s...: %#v", token[:12], exit)
		}
		if strings.Contains(exit.message, token) {
			t.Error("the refusal prints the token")
		}
	}
	t.Setenv("CDNCTL_LANG", "tr")
	if exit, _ := isExitError(needSession()); !strings.Contains(exit.message, "oturum") || !strings.Contains(exit.message, "cdnctl login") {
		t.Errorf("not translated: %q", exit.message)
	}
	for _, token := range []string{"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.session", ""} {
		t.Setenv("CDN_ACCESS_TOKEN", token)
		if err := needSession(); err != nil {
			t.Errorf("token %q: needSession() = %v, want nil", token, err)
		}
	}
}
