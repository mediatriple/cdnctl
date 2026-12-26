package main

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// Helpers shared by the command files of package "platform" (container extras,
// backups, git, object storage, accounts, team, site tokens). Nothing in here
// ends the process: every function returns an error, so the same code runs
// inside `cdnctl mcp`.

// platformTerminal reports whether stdout is a terminal. A variable so a test
// can say "a person is reading" without a real terminal.
var platformTerminal = func() bool {
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// platformJSON says which form a container or object-storage command prints,
// by the rule `container apps list` and `apps show` follow: a terminal gets
// text, a pipe gets JSON. --json and --format json force JSON, --format table
// forces text.
func platformJSON(args parsedArgs) bool {
	if args.Bools["json"] {
		return true
	}
	switch strings.ToLower(option(args, "format", "")) {
	case "json":
		return true
	case "table", "text":
		return false
	}
	return !platformTerminal()
}

// platformFormatJSON is the rule of the commands outside the container family
// (accounts, team, site-token), the one waf, cert and packages follow: a table
// unless --format json (or --json) is given.
func platformFormatJSON(args parsedArgs) bool {
	return args.Bools["json"] || strings.EqualFold(option(args, "format", ""), "json")
}

// platformUsage is the exit 2 of a command line that cannot be run. The lines
// are command lines: they are never translated.
func platformUsage(lines ...string) error {
	return errExitMessage(2, fmt.Sprintf(T("usage: %s"), strings.Join(lines, "\n       ")))
}

// platformFlag is the value of a flag, "" when it is absent or was given bare.
func platformFlag(args parsedArgs, key string) string {
	value := strings.TrimSpace(option(args, key, ""))
	if value == "true" && args.Bools[key] {
		return ""
	}
	return value
}

// platformNeed returns a flag that must be given, or the exit 2 that names it
// and shows the command line.
func platformNeed(args parsedArgs, key string, usage ...string) (string, error) {
	if value := platformFlag(args, key); value != "" {
		return value, nil
	}
	text := fmt.Sprintf(T("Missing required --%s."), strings.ReplaceAll(key, "_", "-"))
	if len(usage) > 0 {
		text += "\n" + fmt.Sprintf(T("usage: %s"), strings.Join(usage, "\n       "))
	}
	return "", errExitMessage(2, text)
}

// platformCount reads a flag that must be a whole number of at least min.
// given is false when the flag is absent.
func platformCount(args parsedArgs, key string, min int) (value int, given bool, err error) {
	raw, ok := args.Options[key]
	if !ok {
		return 0, false, nil
	}
	number, convErr := strconv.Atoi(strings.TrimSpace(raw))
	if convErr != nil || number < min {
		return 0, true, errExitMessage(2, fmt.Sprintf(T("--%s must be a whole number of at least %d."), strings.ReplaceAll(key, "_", "-"), min))
	}
	return number, true, nil
}

// platformNumber prints a number the API sent without the exponent a large
// float64 gets from %v (1.048576e+06).
func platformNumber(value any) string {
	switch number := value.(type) {
	case nil:
		return ""
	case float64:
		if number == math.Trunc(number) && math.Abs(number) < 1e15 {
			return strconv.FormatInt(int64(number), 10)
		}
		return strconv.FormatFloat(number, 'f', 2, 64)
	case int:
		return strconv.Itoa(number)
	}
	return strval(value)
}

// platformMoney is an amount with two decimals, "" when the API sent none.
func platformMoney(value any) string {
	number, ok := value.(float64)
	if !ok {
		return ""
	}
	return strconv.FormatFloat(number, 'f', 2, 64)
}

// platformCell is a value from the API on its way into a table: safe for a
// terminal, "-" when empty.
func platformCell(value any) string {
	text := terminalSafe(strings.TrimSpace(platformNumber(value)))
	if text == "" {
		return "-"
	}
	return text
}

// platformDay shortens an ISO timestamp to "2026-12-25 14:30".
func platformDay(value any) string {
	text := strings.TrimSpace(strval(value))
	if len(text) >= 16 && (text[10] == 'T' || text[10] == ' ') {
		return text[:10] + " " + text[11:16]
	}
	return platformCell(text)
}

// platformTable prints rows under headers, each column as wide as its widest
// cell. Headers are identifiers (ID, NAME): they are the same in every language.
func platformTable(headers []string, rows [][]string) {
	widths := make([]int, len(headers))
	for i, header := range headers {
		widths[i] = len([]rune(header))
	}
	for _, row := range rows {
		for i := range headers {
			if i < len(row) && len([]rune(row[i])) > widths[i] {
				widths[i] = len([]rune(row[i]))
			}
		}
	}
	line := func(cells []string) {
		var b strings.Builder
		for i := range headers {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			if i == len(headers)-1 {
				b.WriteString(cell)
				break
			}
			b.WriteString(cell + strings.Repeat(" ", widths[i]-len([]rune(cell))+2))
		}
		fmt.Println(strings.TrimRight(b.String(), " "))
	}
	line(headers)
	for _, row := range rows {
		line(row)
	}
}

// platformGet reads one route and turns a refusal into exit 1 with `what`
// in front of the API's own words (what is a translated sentence with one %s).
func platformGet(path, what string) (map[string]any, error) {
	return platformSend(http.MethodGet, path, nil, what)
}

// platformSend sends one request. A refusal (apiRefused) is exit 1: what, a
// translated sentence with one %s, carries the API's reason.
func platformSend(method, path string, payload map[string]any, what string) (map[string]any, error) {
	resp, err := requestJSON(method, path, payload)
	if err != nil {
		return nil, err
	}
	if refused, reason := apiRefused(resp); refused {
		return resp, errExitAnswer(1, fmt.Sprintf(what, reason), resp)
	}
	return resp, nil
}

// platformFail is the exit 1 of a refused write: a program still gets the
// API's answer on stdout, and everyone gets the explanation on stderr.
func platformFail(args parsedArgs, resp map[string]any, text string) error {
	if platformJSON(args) && resp != nil {
		_ = printJSON(resp)
	}
	return errExitMessage(1, text)
}

// platformDone prints the outcome of a write: the API's answer as JSON for a
// program, the sentences for a person.
func platformDone(args parsedArgs, resp map[string]any, sentences ...string) error {
	if platformJSON(args) {
		return printJSON(resp)
	}
	for _, sentence := range sentences {
		if sentence != "" {
			fmt.Println(sentence)
		}
	}
	return nil
}

// platformAbsoluteURL turns a path the API answered with (/tr/management/...)
// into a link that opens: the endpoint in front of it.
func platformAbsoluteURL(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		return path
	}
	return strings.TrimRight(readConfig().Endpoint, "/") + "/" + strings.TrimLeft(path, "/")
}

// platformContainerBase is the API path of an account's container platform.
func platformContainerBase(account string) string {
	return "accounts/" + account + "/platform/container"
}

// platformStrings reads a list from the API as strings. Unlike toStringSlice
// it is empty for a missing or null value, and numbers lose their exponent.
func platformStrings(value any) []string {
	var out []string
	switch list := value.(type) {
	case []any:
		for _, item := range list {
			if text := strings.TrimSpace(platformNumber(item)); text != "" {
				out = append(out, text)
			}
		}
	case string:
		if strings.TrimSpace(list) != "" {
			out = append(out, strings.TrimSpace(list))
		}
	}
	return out
}
