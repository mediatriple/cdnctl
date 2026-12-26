package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

// One command's part of the banner: the full banner is several screens long,
// and the lines of one command with their explanation are what is looked for.

func init() {
	registerCommand("help", cmdHelp)
}

// helpGroup is one or more command lines of the banner and the explanation
// that follows them.
type helpGroup struct {
	commands []string
	notes    []string
}

// helpGroups cuts the banner into its groups.
func helpGroups() []helpGroup {
	var banner bytes.Buffer
	usage(&banner)
	var groups []helpGroup
	for _, line := range strings.Split(banner.String(), "\n") {
		switch {
		case strings.HasPrefix(line, "  cdnctl "):
			if len(groups) == 0 || len(groups[len(groups)-1].notes) > 0 {
				groups = append(groups, helpGroup{})
			}
			last := &groups[len(groups)-1]
			last.commands = append(last.commands, line)
		case strings.HasPrefix(line, "    ") && strings.TrimSpace(line) != "" && len(groups) > 0:
			last := &groups[len(groups)-1]
			last.notes = append(last.notes, line)
		case strings.TrimSpace(line) == "":
			// An empty line ends the commands part of the banner's current group.
			if len(groups) > 0 && len(groups[len(groups)-1].notes) == 0 {
				groups[len(groups)-1].notes = append(groups[len(groups)-1].notes, "")
			}
		}
	}
	return groups
}

// helpMatches cuts the banner's groups down to the command lines that start
// with words, each with its group's explanation.
func helpMatches(words []string) []helpGroup {
	prefix := "  cdnctl " + strings.Join(words, " ")
	var matches []helpGroup
	for _, group := range helpGroups() {
		var lines []string
		for _, line := range group.commands {
			if line == prefix || strings.HasPrefix(line, prefix+" ") {
				lines = append(lines, line)
			}
		}
		if len(lines) > 0 {
			matches = append(matches, helpGroup{commands: lines, notes: group.notes})
		}
	}
	return matches
}

// helpWords is the longest beginning of a command line that the banner knows:
// "waf mode detect /api" is known as far as "waf mode detect".
func helpWords(words []string) []string {
	for n := len(words); n > 0; n-- {
		if len(helpMatches(words[:n])) > 0 {
			return words[:n]
		}
	}
	return nil
}

func printHelp(groups []helpGroup) {
	for _, group := range groups {
		for _, line := range group.commands {
			fmt.Println(line)
		}
		for _, note := range group.notes {
			if note != "" {
				fmt.Println(note)
			}
		}
	}
}

// printCommandHelp answers --help after a command: that command's lines, or
// the whole banner for a word the banner does not have.
func printCommandHelp(command string, args parsedArgs) {
	if known := helpWords(append([]string{command}, args.Positionals...)); len(known) > 0 {
		printHelp(helpMatches(known))
		return
	}
	usage(os.Stdout)
}

// cmdHelp is `cdnctl help <command> [<subcommand>...]`.
func cmdHelp(args parsedArgs) error {
	groups := helpMatches(args.Positionals)
	if len(groups) == 0 {
		return errExitMessage(2, fmt.Sprintf(T("No command starts with: cdnctl %s. Run cdnctl help to see every command."), terminalSafe(strings.Join(args.Positionals, " "))))
	}
	printHelp(groups)
	return nil
}
