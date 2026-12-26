package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// A rule's origin headers (proxy_origin_headers, one "Name value" per line) are
// where a customer keeps the secret their origin checks: a line such as
// "X-Origin-Key s3cret". The API answers them in clear, as the panel's editor
// needs, and so does the command its owner types. A tool of `cdnctl mcp`
// answers into an assistant's conversation: there each value reads "(set)".
//
// Sent back with an update, a "(set)" line becomes the stored line again; where
// there is no stored line to take it from, the save is refused, so the two
// words never reach the origin as a header's value. The rule's custom_headers
// are response headers, which every visitor receives: they are shown.

// cdnPlainHeaders are origin headers whose value is an address or a name.
var cdnPlainHeaders = []string{"host", "x-real-ip", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port"}

// cdnEdgeVariable is a value the edge fills in, such as $remote_addr.
var cdnEdgeVariable = regexp.MustCompile(`^"?\$[A-Za-z0-9_]+"?$`)

// cdnHeaderLine splits a line into its name and value.
func cdnHeaderLine(line string) (name, value string) {
	line = strings.TrimSpace(line)
	if cut := strings.IndexAny(line, " \t"); cut > 0 {
		return line[:cut], strings.TrimSpace(line[cut:])
	}
	return line, ""
}

// cdnHeaderHeld reports a line whose value is the mark.
func cdnHeaderHeld(line string) bool {
	_, value := cdnHeaderLine(line)
	return strings.Trim(value, `"'`) == cdnRuleSecretMark
}

func cdnMaskHeaderLine(line string) (string, bool) {
	name, value := cdnHeaderLine(line)
	if value == "" || containsString(cdnPlainHeaders, strings.ToLower(name)) || cdnEdgeVariable.MatchString(value) {
		return line, false
	}
	return name + " " + cdnRuleSecretMark, true
}

// cdnMaskRuleHeaders masks the origin headers of one rule, in the rule file
// form or as it is stored (the same lines are in its configuration then), and
// returns the names of the headers it masked.
func cdnMaskRuleHeaders(rule map[string]any) []string {
	var names []string
	mask := func(lines []string) []string {
		out := make([]string, 0, len(lines))
		for _, line := range lines {
			masked, hidden := cdnMaskHeaderLine(line)
			if name, _ := cdnHeaderLine(line); hidden && !containsString(names, name) {
				names = append(names, name)
			}
			out = append(out, masked)
		}
		return out
	}
	if text, ok := rule["proxy_origin_headers"].(string); ok && text != "" {
		rule["proxy_origin_headers"] = strings.Join(mask(strings.Split(text, "\n")), "\n")
	}
	configuration, decoded := rule["configuration"].(map[string]any)
	asText := false
	if text, ok := rule["configuration"].(string); ok {
		asText = true
		decoded = json.Unmarshal([]byte(text), &configuration) == nil && configuration != nil
	}
	if !decoded || configuration["proxy_origin_headers"] == nil {
		return names
	}
	if text, ok := configuration["proxy_origin_headers"].(string); ok {
		configuration["proxy_origin_headers"] = strings.Join(mask(strings.Split(text, "\n")), "\n")
	} else {
		configuration["proxy_origin_headers"] = mask(toStringSlice(configuration["proxy_origin_headers"]))
	}
	if asText {
		if data, err := json.Marshal(configuration); err == nil {
			rule["configuration"] = string(data)
		}
	}
	return names
}

// mcpMaskRules masks the origin headers in the answer of a tool that shows
// rules: the list, or one rule.
func mcpMaskRules(answer any) any {
	result, _ := answer.(map[string]any)
	output := childMap(result, "output")
	if output == nil {
		return answer
	}
	var masked []string
	note := func(rule map[string]any) {
		for _, name := range cdnMaskRuleHeaders(rule) {
			if !containsString(masked, name) {
				masked = append(masked, name)
			}
		}
	}
	note(output)
	for _, list := range []string{"advanced_managements", "system_rules"} {
		for _, rule := range arrayMap(output[list]) {
			note(rule)
		}
	}
	if len(masked) > 0 {
		result["masked_headers"] = masked
	}
	return answer
}

// cdnRestoreRuleHeaders puts the stored line where a rule about to update rule
// id holds "(set)" as an origin header's value.
func cdnRestoreRuleHeaders(account, id string, rule map[string]any) error {
	text, _ := rule["proxy_origin_headers"].(string)
	lines := strings.Split(text, "\n")
	held := false
	for _, line := range lines {
		held = held || cdnHeaderHeld(line)
	}
	if !held {
		return nil
	}
	stored, err := cdnCall(http.MethodGet, "advanced_managements/"+account+"/"+id+"/edit", nil, T("The delivery rules could not be read"))
	if err != nil {
		return err
	}
	kept := map[string][]string{}
	for _, line := range strings.Split(strval(childMap(stored, "rule")["proxy_origin_headers"]), "\n") {
		name, value := cdnHeaderLine(line)
		if value != "" {
			kept[strings.ToLower(name)] = append(kept[strings.ToLower(name)], strings.TrimSpace(line))
		}
	}
	for i, line := range lines {
		if !cdnHeaderHeld(line) {
			continue
		}
		name, _ := cdnHeaderLine(line)
		key := strings.ToLower(name)
		if len(kept[key]) == 0 {
			return errExitMessage(2, fmt.Sprintf(T("The origin header %s reads \"(set)\", which stands for the value rule %s has stored, and the rule has no such header. Write the value itself there, or remove the line. Nothing was saved."), terminalSafe(name), id))
		}
		lines[i], kept[key] = kept[key][0], kept[key][1:] // the same name twice: in their order
	}
	rule["proxy_origin_headers"] = strings.Join(lines, "\n")
	return nil
}
