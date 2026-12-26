package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
)

// The registry is how a command family lives in its own file. A new file fills
// these tables from init() and no shared file needs another `case` line:
//
//	registerCommand("dns", cmdDns)             a top-level command (run() default branch)
//	registerCdnSubcommand("domains", cmdX)     a `cdnctl cdn <name>` subcommand (cmdCdn default branch)
//	addFlags("dns", "zone", "type")            flags the strict-flag check accepts for a command
//	addSwitches("dns", "yes", "dry_run")       flags that never take the next word as their value
//	addMessages(langTR, map[string]string{})   translations, keyed by the English text given to T()
//	registerMcpTool(tool, handler)             a tool of `cdnctl mcp` (tools/list and tools/call)
//
// A built-in command always wins: the registry is only asked where run() and
// cmdCdn would otherwise print the usage banner. Registering one name twice is
// a programming error and panics at start, before any command runs.

// topCommands holds the registered top-level commands. Write through registerCommand.
var topCommands = map[string]func(parsedArgs) error{}

// cdnSubcommands holds the registered `cdnctl cdn <name>` subcommands. Write
// through registerCdnSubcommand.
var cdnSubcommands = map[string]func(parsedArgs) error{}

// commandSwitches holds, per top-level command, the flags that never take a
// value. run() parses a command that has an entry with parseArgsWithSwitches.
// waf and cert keep their own tables (wafSwitches, certSwitches). Write through
// addSwitches.
var commandSwitches = map[string]map[string]bool{}

// registerCommand adds a top-level command. The handler gets the arguments
// after the command name, like every cmdX in main.go. The command gets a flag
// table at once (empty until addFlags fills it), so a flag it does not have is
// refused before the handler runs.
func registerCommand(name string, handler func(parsedArgs) error) {
	if name == "" || handler == nil {
		panic("registry: registerCommand needs a name and a handler")
	}
	if _, dup := topCommands[name]; dup {
		panic("registry: command registered twice: " + name)
	}
	topCommands[name] = handler
	addFlags(name)
}

// registerCdnSubcommand adds `cdnctl cdn <name>`. The handler gets the
// positionals after <name>, the way cmdAdvancedRules does; flags and switches
// belong to the top-level command: addFlags("cdn", ...), addSwitches("cdn", ...).
func registerCdnSubcommand(name string, handler func(parsedArgs) error) {
	if name == "" || handler == nil {
		panic("registry: registerCdnSubcommand needs a name and a handler")
	}
	if _, dup := cdnSubcommands[name]; dup {
		panic("registry: cdn subcommand registered twice: " + name)
	}
	cdnSubcommands[name] = handler
}

// flagKey is a flag the way parseArgs stores it: no leading dashes, dashes as
// underscores ("--dry-run", "dry-run" and "dry_run" are one key).
func flagKey(flag string) string {
	return strings.ReplaceAll(strings.TrimLeft(strings.TrimSpace(flag), "-"), "-", "_")
}

// addFlags adds flags to the strict-flag table of a top-level command (the
// table holds the union over its subcommands). A flag already listed is left
// alone. The list is copied first: container and object-storage share one.
func addFlags(command string, flags ...string) {
	if command == "" || command == "sync" {
		// sync is absent from commandFlags on purpose: it parses its own flags.
		panic("registry: addFlags cannot be used for command " + fmt.Sprintf("%q", command))
	}
	merged := append([]string{}, commandFlags[command]...)
	for _, flag := range flags {
		key := flagKey(flag)
		if key == "" {
			panic("registry: empty flag for command " + command)
		}
		if !containsString(merged, key) {
			merged = append(merged, key)
		}
	}
	commandFlags[command] = merged
}

// addSwitches marks flags of a top-level command as switches: `--yes 12` then
// keeps 12 as a positional instead of reading it as the value of --yes. The
// switches are added to the flag table too. A switch counts for every
// subcommand of that command, the existing ones included: never name a flag
// here that any of them reads with a value.
func addSwitches(command string, switches ...string) {
	switch command {
	case "", "sync":
		panic("registry: addSwitches cannot be used for command " + fmt.Sprintf("%q", command))
	case "waf":
		panic("registry: waf has its own switch table (wafSwitches in waf.go)")
	case "cert":
		panic("registry: cert has its own switch table (certSwitches in cert.go)")
	}
	set := commandSwitches[command]
	if set == nil {
		set = map[string]bool{}
		commandSwitches[command] = set
	}
	for _, name := range switches {
		key := flagKey(name)
		if key == "" {
			panic("registry: empty switch for command " + command)
		}
		set[key] = true
	}
	addFlags(command, switches...)
}

// messageConflicts lists the keys addMessages was given twice with different
// translations. The first one stays in use; TestRegistryMessagesDoNotConflict
// fails until one of the two is removed.
var messageConflicts []string

// addMessages merges translations into the catalog of one language. The key is
// the English text exactly as it is given to T(). Put the calls in a file named
// lang_<something>.go: the test that collects the T() calls of the code skips
// that prefix, so a key written there is not taken for a message of the code.
func addMessages(lang string, messages map[string]string) {
	catalog, ok := catalogs[lang]
	if !ok {
		panic("registry: addMessages: no catalog for language " + fmt.Sprintf("%q", lang))
	}
	for key, translated := range messages {
		if existing, dup := catalog[key]; dup {
			if existing != translated {
				messageConflicts = append(messageConflicts, lang+": "+key)
			}
			continue
		}
		catalog[key] = translated
	}
}

// apiRefused reports whether the API refused a call, and why in the API's own
// words. requestJSON returns no error for a refusal: it hands back the body.
// A refusal is an HTTP status of 400 or more, a request that never arrived
// (http_status 0), or a body whose status is error, false, fail, failed,
// warning or confirm. Everything else is an answer, including status info and
// ok. Where status is the state of a thing (an operation, a deploy) and not the
// API's verdict on the call, look at httpStatusOf instead.
func apiRefused(resp map[string]any) (bool, string) {
	status := httpStatusOf(resp)
	refused := status >= 400
	if code, ok := intFrom(resp["http_status"]); ok && code == 0 {
		refused = true
	}
	switch strings.ToLower(strings.TrimSpace(strval(resp["status"]))) {
	case "error", "false", "fail", "failed", "warning", "confirm":
		refused = true
	}
	if !refused {
		return false, ""
	}

	if sessionEnded(resp) {
		return true, T("the session is no longer valid. Sign in again with `cdnctl login`.")
	}
	var lines []string
	if message := firstString(resp, "message", "error", ""); message != "" {
		lines = append(lines, terminalSafe(message))
	}
	switch errs := resp["errors"].(type) {
	case map[string]any:
		fields := make([]string, 0, len(errs))
		for field := range errs {
			fields = append(fields, field)
		}
		sort.Strings(fields)
		for _, field := range fields {
			for _, text := range toStringSlice(errs[field]) {
				lines = append(lines, "  "+terminalSafe(field)+": "+terminalSafe(text))
			}
		}
	case []any:
		for _, text := range toStringSlice(errs) {
			lines = append(lines, "  "+terminalSafe(text))
		}
	}
	if len(lines) == 0 {
		if status >= 400 {
			lines = append(lines, fmt.Sprintf("HTTP %d", status))
		} else {
			lines = append(lines, T("unexpected response from the API"))
		}
	}
	return true, strings.Join(lines, "\n")
}

// sessionEnded reports the 401 of a login session that has ended. The API's
// words for it ("Unauthenticated.") name no way out. A limited token's 401 is
// not this: it speaks about that token, and the API's text says what is wrong.
func sessionEnded(resp map[string]any) bool {
	return httpStatusOf(resp) == http.StatusUnauthorized && !strings.HasPrefix(readConfig().Token, "cdnctl_")
}

// needSession refuses a command that a limited token cannot run. A deploy
// token or a certificate token (both start with cdnctl_) reaches only its own
// routes; everything else would answer 401 with a text about the token. nil
// when the saved token is a login session's, or when there is none (the request
// then says "Missing token").
func needSession() error {
	if strings.HasPrefix(readConfig().Token, "cdnctl_") {
		return errExitMessage(2, T("This command needs a login session. The saved token is a limited one (deploy or certificate only) and cannot run it. Sign in first: cdnctl login"))
	}
	return nil
}

// featureOff reports the answer of a route whose feature is switched off on
// this installation. Such a route answers as if it did not exist: HTTP 404 with
// the panel's "not found" page, which is not JSON (doRequest keeps it under
// raw_body). A 404 that a controller wrote (status, code, a sentence about what
// was not found) is not this. Ask it only about a route that is behind a
// feature switch.
func featureOff(resp map[string]any) bool {
	if httpStatusOf(resp) != 404 {
		return false
	}
	if resp["raw_body"] != nil {
		return true
	}
	for _, key := range []string{"status", "code", "error", "errors"} {
		if resp[key] != nil {
			return false
		}
	}
	message := strings.TrimSpace(strval(resp["message"]))
	return message == "" || strings.EqualFold(message, "Not Found")
}

// errFeatureOff is the exit (1) of a command whose feature is switched off.
func errFeatureOff() error {
	return errExitMessage(1, T("This feature is not available on this installation."))
}

// ---- MCP tools ----

type registeredMcpTool struct {
	tool    mcpTool
	handler func(map[string]any) (any, *rpcError)
}

var registeredMcpTools = map[string]registeredMcpTool{}

// registerMcpTool adds a tool to `cdnctl mcp`. The handler gets the call's
// arguments as decoded JSON (a number is a float64; no arguments is an empty
// map) and returns the result. A result with a nil error is sent as JSON text.
// An error marks the answer isError: with a result the result is still sent,
// without one the error's message is. The name must be new: the six built-in
// tools and every registered one are taken.
//
// A handler must never reach os.Exit: required() and resolveAccount() do, and
// would end the server. Check the arguments first and call code that returns
// errors (resolveAccountE, mcpAccountArg).
func registerMcpTool(tool mcpTool, handler func(map[string]any) (any, *rpcError)) {
	if tool.Name == "" || handler == nil || tool.InputSchema == nil {
		panic("registry: registerMcpTool needs a name, an input schema and a handler")
	}
	for _, builtin := range mcpTools {
		if builtin.Name == tool.Name {
			panic("registry: MCP tool name is taken by a built-in tool: " + tool.Name)
		}
	}
	if _, dup := registeredMcpTools[tool.Name]; dup {
		panic("registry: MCP tool registered twice: " + tool.Name)
	}
	registeredMcpTools[tool.Name] = registeredMcpTool{tool: tool, handler: handler}
}

// allMcpTools is the tools/list answer: the built-in tools in their order, then
// the registered ones by name.
func allMcpTools() []mcpTool {
	names := make([]string, 0, len(registeredMcpTools))
	for name := range registeredMcpTools {
		names = append(names, name)
	}
	sort.Strings(names)
	tools := append([]mcpTool{}, mcpTools...)
	for _, name := range names {
		tools = append(tools, registeredMcpTools[name].tool)
	}
	return tools
}

// callRegisteredMcpTool runs a registered tool and returns the tools/call
// result. found is false for a name the registry does not hold; a non-nil
// rpcError means the arguments were not a JSON object.
func callRegisteredMcpTool(name string, rawArgs json.RawMessage) (reply map[string]any, found bool, invalid *rpcError) {
	registered, ok := registeredMcpTools[name]
	if !ok {
		return nil, false, nil
	}
	args, invalid := mcpDecode(rawArgs)
	if invalid != nil {
		return nil, true, invalid
	}
	if rerr := mcpCheckArguments(registered.tool.InputSchema, args); rerr != nil {
		return mcpReply(nil, rerr), true, nil
	}

	var result any
	var rerr *rpcError
	// stdout is the protocol stream: whatever a handler prints there is kept out
	// of it. A handler that wants the printed text in its result uses mcpRun.
	printed, _ := captureStdout(func() error {
		result, rerr = registered.handler(args)
		return nil
	})
	if strings.TrimSpace(printed) != "" {
		fmt.Fprintf(os.Stderr, "mcp: tool %s printed %d bytes to stdout; they were kept out of the protocol stream\n", name, len(printed))
	}

	return mcpReply(result, rerr), true, nil
}

// mcpDecode reads the arguments of a call: a JSON object, or nothing.
func mcpDecode(raw json.RawMessage) (map[string]any, *rpcError) {
	args := map[string]any{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, &rpcError{Code: -32602, Message: "invalid params"}
		}
	}
	if args == nil { // "arguments": null
		args = map[string]any{}
	}
	return args, nil
}

// mcpReply is the tools/call result: the tool's result as JSON text, or the
// error's message when there is none; isError when it failed.
func mcpReply(result any, rerr *rpcError) map[string]any {
	text := ""
	if result != nil {
		data, err := marshalIndentNoHTMLEscape(result)
		if err != nil {
			rerr = &rpcError{Code: -32603, Message: "the result cannot be encoded: " + err.Error()}
		} else {
			text = string(data)
		}
	}
	if rerr != nil && text == "" {
		text = rerr.Message
	}
	reply := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}}
	if rerr != nil {
		reply["isError"] = true
	}
	return reply
}

// mcpCheckArguments compares a call's arguments with the tool's schema. A tool
// reads an argument of another type as absent and goes on with its default:
// "tail": "20" answered 100 lines, "paths": "/a, /b" purged one odd path. So a
// wrong type, a value outside the listed ones and a number out of range are
// refused by name, before anything is sent. A record's id may be a string or a
// whole number, whichever the assistant copied.
func mcpCheckArguments(schema, args map[string]any) *rpcError {
	properties, _ := schema["properties"].(map[string]any)
	keys := make([]string, 0, len(args))
	for key := range args {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		property, known := properties[key].(map[string]any)
		if !known || args[key] == nil {
			continue
		}
		if want := mcpArgumentProblem(property, args[key]); want != "" {
			return &rpcError{Code: -32602, Message: fmt.Sprintf("%s must be %s. Nothing was sent.", key, want)}
		}
	}
	return nil
}

// mcpArgumentProblem says what a value should have been ("" when it is that).
func mcpArgumentProblem(property map[string]any, value any) string {
	number, isNumber := value.(float64)
	whole := isNumber && number == float64(int64(number))
	switch property["type"] {
	case "string":
		text, isText := value.(string)
		if !isText && !whole {
			return "a string"
		}
		if allowed, listed := property["enum"].([]string); listed && text != "" && !containsString(allowed, text) {
			return "one of " + strings.Join(allowed, ", ")
		}
	case "integer":
		if !whole {
			return "a whole number"
		}
		low, hasLow := property["minimum"].(int)
		high, hasHigh := property["maximum"].(int)
		if (hasLow && number < float64(low)) || (hasHigh && number > float64(high)) {
			return fmt.Sprintf("between %d and %d", low, high)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return "true or false"
		}
	case "object":
		if _, ok := value.(map[string]any); !ok {
			return "an object"
		}
	case "array":
		list, ok := value.([]any)
		if !ok {
			return "a list"
		}
		items, _ := property["items"].(map[string]any)
		for _, item := range list {
			if want := mcpArgumentProblem(items, item); want != "" {
				return "a list whose values are each " + want
			}
		}
	}
	return ""
}

// mcpString reads a string argument, or a whole number in its place ("" when
// absent or anything else).
func mcpString(args map[string]any, key string) string {
	if number, ok := args[key].(float64); ok && number == float64(int64(number)) {
		return strconv.FormatInt(int64(number), 10)
	}
	value, _ := args[key].(string)
	return strings.TrimSpace(value)
}

// mcpBool reads a boolean argument, with a fallback for an absent one (a write
// tool that previews by default reads dry_run with fallback true).
func mcpBool(args map[string]any, key string, fallback bool) bool {
	if value, ok := args[key].(bool); ok {
		return value
	}
	return fallback
}

// mcpInt reads a whole-number argument, with a fallback for an absent one.
func mcpInt(args map[string]any, key string, fallback int) int {
	if value, ok := args[key].(float64); ok && value == float64(int(value)) {
		return int(value)
	}
	return fallback
}

// mcpAccountArg is the account of a call: the "account" argument, else the
// saved one, else an error that says how to give it.
func mcpAccountArg(args map[string]any) (string, *rpcError) {
	return mcpAccount(mcpArgs{Account: mcpString(args, "account")})
}

// mcpConfirm refuses a tool that changes or deletes something unless the call
// carries "confirm": true. Call it before any request is sent.
func mcpConfirm(args map[string]any, what string) *rpcError {
	if mcpBool(args, "confirm", false) {
		return nil
	}
	return &rpcError{Code: -32602, Message: "Refused: this would " + what + ". Nothing was sent. Ask the user, then call the tool again with \"confirm\": true."}
}

// mcpConfirmProperty is the schema entry of the "confirm" argument.
func mcpConfirmProperty() map[string]any {
	return map[string]any{"type": "boolean", "description": "Must be true to run. Ask the user first; without it the tool refuses and sends nothing."}
}

// mcpRun runs a command function inside the MCP server and turns what it did
// into a tool result: succeeded, output (what it printed on stdout, decoded
// when that is JSON), messages (what it printed for the person, on stderr) and,
// when it failed, error and exit_code. A failure also returns an error, so the
// answer is marked isError and still carries the result.
func mcpRun(command func() error) (any, *rpcError) {
	stdout, stderr, err := captureStreams(command)
	result := map[string]any{"succeeded": err == nil}
	if text := strings.TrimSpace(stdout); text != "" {
		var decoded any
		if json.Unmarshal([]byte(text), &decoded) == nil {
			result["output"] = decoded
		} else {
			result["output"] = text
		}
	}
	messages := strings.TrimSpace(stderr)
	if messages != "" {
		result["messages"] = messages
	}
	if err == nil {
		return result, nil
	}
	reason := err.Error()
	if exit, ok := isExitError(err); ok {
		result["exit_code"] = exit.code
	}
	if reason == "" {
		reason = messages // a bare exit said everything on stderr already
	}
	if output, ok := result["output"].(map[string]any); ok && reason == "" {
		if _, said := apiRefused(output); said != "" {
			reason = said // the command printed the API's answer: its own words
		} else {
			reason = firstString(output, "message", "error", "")
		}
	}
	if reason == "" {
		reason = "the command failed"
	}
	result["error"] = reason
	return result, &rpcError{Code: -32000, Message: reason}
}

// captureStreams runs a function with stdout and stderr redirected and returns
// what it wrote to each.
func captureStreams(run func() error) (stdout, stderr string, err error) {
	stdout, err = captureStdout(func() error {
		old := os.Stderr
		r, w, pipeErr := os.Pipe()
		if pipeErr != nil {
			return run()
		}
		os.Stderr = w
		done := make(chan string, 1)
		go func() {
			var buf bytes.Buffer
			io.Copy(&buf, r)
			done <- buf.String()
		}()
		runErr := run()
		w.Close()
		os.Stderr = old
		stderr = <-done
		r.Close()
		return runErr
	})
	return stdout, stderr, err
}
