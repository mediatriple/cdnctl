package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// The team of the signed-in user: the people who may sign in to the panel
// under the owner's account, and the roles they hold. Only the owner changes
// the team. A member's password is typed at the terminal or piped in; it is
// never a flag and never printed.

func init() {
	registerCommand("team", cmdTeam)
	addFlags("team", "format", "email", "name", "surname", "phone", "role", "password")
	addSwitches("team", "yes", "json", "password_stdin", "set_password")
}

const (
	usageTeamList   = "cdnctl team list [--format table|json]"
	usageTeamRoles  = "cdnctl team roles [--format table|json]"
	usageTeamAdd    = "cdnctl team add --email <email> --name <name> --surname <surname> --phone <phone> [--role <role>]... [--password-stdin] [--format table|json]"
	usageTeamUpdate = "cdnctl team update <email|member_uuid> [--name <name>] [--surname <surname>] [--phone <phone>] [--email <new_email>] [--role <role>]... [--set-password | --password-stdin] [--format table|json]"
	usageTeamRm     = "cdnctl team rm <email|member_uuid> --yes [--format table|json]"
)

// teamAsk asks one question at the terminal and teamStdin is where
// --password-stdin reads; tests replace both.
var (
	teamAsk             = promptValue
	teamStdin io.Reader = os.Stdin
)

func cmdTeam(args parsedArgs) error {
	action := ""
	if len(args.Positionals) > 0 {
		action = args.Positionals[0]
	}
	if _, given := args.Options["password"]; given {
		return errExitMessage(2, T("A password is never a flag: a flag stays in the shell history. It is asked for at the terminal, or pipe it in and add --password-stdin."))
	}
	switch action {
	case "list":
		return teamList(args)
	case "roles":
		return teamRoles(args)
	case "add":
		return teamAdd(args)
	case "update":
		return teamUpdate(args)
	case "rm":
		return teamRemove(args)
	}
	return platformUsage(usageTeamList, usageTeamRoles, usageTeamAdd, usageTeamUpdate, usageTeamRm)
}

// teamOut and teamFail: text unless JSON was asked for, like accounts.
func teamOut(args parsedArgs, resp map[string]any, sentences ...string) error {
	return accountsDone(args, resp, sentences...)
}

func teamFail(args parsedArgs, resp map[string]any, text string) error {
	return accountsFail(args, resp, text)
}

func teamMembers() (map[string]any, []map[string]any, error) {
	resp, err := platformGet("subusers", T("The team could not be read: %s"))
	if err != nil {
		return nil, nil, err
	}
	return resp, arrayMap(resp["users"]), nil
}

func teamRoleNames(member map[string]any) []string {
	names := []string{}
	for _, role := range arrayMap(member["roles"]) {
		names = append(names, strval(role["name"]))
	}
	return names
}

func teamList(args parsedArgs) error {
	if err := needSession(); err != nil {
		return err
	}
	resp, members, err := teamMembers()
	if err != nil {
		return err
	}
	if platformFormatJSON(args) {
		return printJSON(resp)
	}
	if len(members) == 0 {
		fmt.Println(T("No team member yet. `cdnctl team add` adds one."))
		return nil
	}
	rows := [][]string{}
	for _, member := range members {
		rows = append(rows, []string{
			terminalSafe(strings.TrimSpace(strval(member["name"]) + " " + strval(member["surname"]))),
			platformCell(member["email"]), terminalSafe(strings.Join(teamRoleNames(member), ", ")), platformCell(member["uuid"]),
		})
	}
	platformTable([]string{"NAME", "E-MAIL", "ROLES", "MEMBER"}, rows)
	return nil
}

func teamRoleList() (map[string]any, []map[string]any, error) {
	resp, err := platformGet("roles", T("The roles could not be read: %s"))
	if err != nil {
		return nil, nil, err
	}
	return resp, arrayMap(resp["roles"]), nil
}

func teamRoles(args parsedArgs) error {
	if err := needSession(); err != nil {
		return err
	}
	resp, roles, err := teamRoleList()
	if err != nil {
		return err
	}
	if platformFormatJSON(args) {
		return printJSON(resp)
	}
	rows := [][]string{}
	for _, role := range roles {
		rows = append(rows, []string{platformCell(role["name"]), terminalSafe(firstNonEmpty(strval(role["display_name"]), strval(role["description"])))})
	}
	platformTable([]string{"ROLE", "WHAT IT IS"}, rows)
	fmt.Fprintln(os.Stderr, T("Give a role with --role <role> in `cdnctl team add` and `cdnctl team update`. A member without one can only look."))
	return nil
}

// teamRoleIDs turns the --role values (names, several or comma separated)
// into the ids the API takes. given is false when no --role was named.
func teamRoleIDs(args parsedArgs) (ids []any, given bool, err error) {
	wanted := []string{}
	for _, value := range args.Multi["role"] {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" && name != "true" {
				wanted = append(wanted, name)
			}
		}
	}
	if _, named := args.Options["role"]; !named {
		return nil, false, nil
	}
	if len(wanted) == 0 {
		return nil, true, errExitMessage(2, T("--role needs a role name. `cdnctl team roles` lists them."))
	}
	_, roles, err := teamRoleList()
	if err != nil {
		return nil, true, err
	}
	known := []string{}
	for _, role := range roles {
		known = append(known, strval(role["name"]))
	}
	for _, name := range wanted {
		found := false
		for _, role := range roles {
			if strings.EqualFold(strval(role["name"]), name) {
				ids = append(ids, role["id"])
				found = true
			}
		}
		if !found {
			return nil, true, errExitMessage(2, fmt.Sprintf(T("No role named %s. The roles are: %s"), terminalSafe(name), terminalSafe(strings.Join(known, ", "))))
		}
	}
	return ids, true, nil
}

// teamPassword reads a new password: one line of stdin with --password-stdin,
// else typed twice at the terminal; exit 2 when there is nobody to ask.
func teamPassword(args parsedArgs) (password string, err error) {
	if args.Bools["password_stdin"] {
		line, _ := bufio.NewReader(teamStdin).ReadString('\n')
		password = strings.TrimRight(line, "\r\n")
		if password == "" {
			return "", errExitMessage(2, T("--password-stdin: stdin was empty. Pipe the password in, one line."))
		}
		return password, nil
	}
	first, asked := teamAsk(T("Password for the member"), true)
	if !asked {
		return "", errExitMessage(2, T("There is no terminal to ask for the password. Pipe it in and add --password-stdin."))
	}
	again, _ := teamAsk(T("The same password again"), true)
	if first == "" || first != again {
		return "", errExitMessage(2, T("The two passwords are not the same. Nothing was sent."))
	}
	return first, nil
}

func teamAdd(args parsedArgs) error {
	if err := needSession(); err != nil {
		return err
	}
	payload := map[string]any{}
	for flag, field := range map[string]string{"email": "email", "name": "name", "surname": "surname", "phone": "phone_number"} {
		value := platformFlag(args, flag)
		if value == "" {
			return platformUsage(usageTeamAdd)
		}
		payload[field] = value
	}
	roles, given, err := teamRoleIDs(args)
	if err != nil {
		return err
	}
	if given {
		payload["roles"] = roles
	}
	password, err := teamPassword(args)
	if err != nil {
		return err
	}
	payload["password"] = password
	payload["password_confirmation"] = password
	resp, err := requestJSON(http.MethodPost, "subusers/store", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return teamFail(args, resp, fmt.Sprintf(T("The member was not added: %s"), reason))
	}
	member := childMap(resp, "user")
	return teamOut(args, resp, fmt.Sprintf(T("%s is added to the team with the role %s and can sign in to the panel now. Give them the password yourself: it is not sent to them."),
		platformCell(member["email"]), platformCell(strings.Join(teamRoleNames(member), ", "))))
}

// teamFind resolves what the customer typed (an e-mail or a member UUID) to
// one member of the team.
func teamFind(word string) (map[string]any, error) {
	_, members, err := teamMembers()
	if err != nil {
		return nil, err
	}
	var found []map[string]any
	for _, member := range members {
		if strings.EqualFold(strval(member["email"]), word) || strval(member["uuid"]) == word {
			found = append(found, member)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return nil, errExitMessage(1, fmt.Sprintf(T("No team member with the e-mail or UUID %s. `cdnctl team list` shows the team."), terminalSafe(word)))
	}
	return nil, errExitMessage(1, fmt.Sprintf(T("%s matches several team members. Use the member's UUID from `cdnctl team list`."), terminalSafe(word)))
}

func teamUpdate(args parsedArgs) error {
	if err := needSession(); err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return platformUsage(usageTeamUpdate)
	}
	changes := 0
	for _, flag := range []string{"email", "name", "surname", "phone", "role"} {
		if _, given := args.Options[flag]; given {
			changes++
		}
	}
	newPassword := args.Bools["set_password"] || args.Bools["password_stdin"]
	if changes == 0 && !newPassword {
		return platformUsage(usageTeamUpdate)
	}
	roles, rolesGiven, err := teamRoleIDs(args)
	if err != nil {
		return err
	}
	member, err := teamFind(args.Positionals[1])
	if err != nil {
		return err
	}
	// The route replaces every field and the roles, so what is not named is
	// sent back as it is.
	payload := map[string]any{
		"id": member["id"], "name": member["name"], "surname": member["surname"],
		"email": member["email"], "phone_number": member["phone_number"],
	}
	for flag, field := range map[string]string{"email": "email", "name": "name", "surname": "surname", "phone": "phone_number"} {
		if _, given := args.Options[flag]; given {
			payload[field] = platformFlag(args, flag)
		}
	}
	if !rolesGiven {
		for _, role := range arrayMap(member["roles"]) {
			roles = append(roles, role["id"])
		}
	}
	payload["roles"] = roles
	if newPassword {
		password, err := teamPassword(args)
		if err != nil {
			return err
		}
		payload["password"] = password
		payload["password_confirmation"] = password
	}
	resp, err := requestJSON(http.MethodPost, "subusers/"+strval(member["uuid"])+"/update", payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return teamFail(args, resp, fmt.Sprintf(T("The member was not changed: %s"), reason))
	}
	updated := childMap(resp, "user")
	sentences := []string{fmt.Sprintf(T("%s is updated; roles: %s. The change applies at once."), platformCell(updated["email"]), platformCell(strings.Join(teamRoleNames(updated), ", ")))}
	if newPassword {
		sentences = append(sentences, T("The member signs in with the new password from now on."))
	}
	return teamOut(args, resp, sentences...)
}

func teamRemove(args parsedArgs) error {
	if err := needSession(); err != nil {
		return err
	}
	if len(args.Positionals) < 2 {
		return platformUsage(usageTeamRm)
	}
	if err := requireYes(args, T("remove the team member")); err != nil {
		return err
	}
	member, err := teamFind(args.Positionals[1])
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodGet, "subusers/"+strval(member["uuid"])+"/destroy", nil)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return teamFail(args, resp, fmt.Sprintf(T("The member was not removed: %s"), reason))
	}
	return teamOut(args, resp, fmt.Sprintf(T("%s is removed from the team and can no longer sign in."), platformCell(member["email"])))
}
