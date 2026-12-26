package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Signing out, and the list of terminal sign-ins.
//
//	DELETE tokens/current  ends the session of the token the request carries
//	GET tokens             the caller's own sessions that still work
//
// `cdnctl logout` used to delete the token from this computer and leave it
// valid on the server for the rest of its life: a copy of the config file went
// on working. It now ends the session on the server first. What it does here
// never depends on that: the token is removed from this computer in every case.
func init() {
	addSwitches("logout", "local")
	registerCommand("sessions", cmdSessions)
	addFlags("sessions", "format")
}

// logoutTimeout is how long logout waits for the server before it goes on.
const logoutTimeout = 15 * time.Second

// savedLogin is one config file that holds, or held, a session.
type savedLogin struct {
	path   string
	stored config
}

// savedLogins reads every file readConfig() reads, not just the one
// writeConfig() writes. Credentials left in the legacy ~/.cdnctl/config.json
// survived logout, so cdnctl said "Logged out" and the very next command was
// still authenticated: the worst possible failure for a command whose entire
// job is to end a session.
func savedLogins() []savedLogin {
	var logins []savedLogin
	for _, path := range []string{configPath(), legacyConfigPath()} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var stored config
		if json.Unmarshal(data, &stored) != nil {
			continue
		}
		logins = append(logins, savedLogin{path, stored})
	}
	return logins
}

// cmdLogout ends the saved session on the server and forgets it here (token,
// default account, stored email) while keeping the endpoint, so the next
// command must sign in again. It edits the config files directly rather than
// via readConfig so a token coming from CDN_ACCESS_TOKEN/CDNCTL_TOKEN in the
// environment is never written into the file; that token was not saved by a
// login here, so it is not ended either, only pointed out.
func cmdLogout(args parsedArgs) error {
	if len(args.Positionals) > 0 {
		return protectUsage("cdnctl logout [--local]")
	}
	logins := savedLogins()
	hadToken := false
	var notes, failures []string
	asked := map[string]bool{}
	for _, login := range logins {
		token := login.stored.Token
		if token == "" {
			continue
		}
		hadToken = true
		if asked[token] || args.Bools["local"] {
			continue
		}
		asked[token] = true
		note, err := endSession(login.stored)
		if note != "" {
			notes = append(notes, note)
		}
		if err != nil {
			failures = append(failures, err.Error())
		}
	}

	if err := forgetLogins(logins); err != nil {
		return err
	}
	// Say it only if it is true: read the state back the way every other command
	// will read it.
	if remaining := readConfig(); remaining.Token != "" {
		fmt.Fprintf(os.Stderr, T("Warning: a token is still active after logout. Check CDN_ACCESS_TOKEN/CDNCTL_TOKEN and %s")+"\n", configPath())
	}
	if os.Getenv("CDN_ACCESS_TOKEN") != "" || os.Getenv("CDNCTL_TOKEN") != "" {
		fmt.Fprintln(os.Stderr, T("Note: a token is still set via CDN_ACCESS_TOKEN/CDNCTL_TOKEN; unset it to fully log out."))
	}
	if !hadToken {
		fmt.Println(T("No stored login; nothing to clear."))
		return nil
	}
	fmt.Println(T("Logged out. Cleared token, default account, and stored email."))
	for _, note := range notes {
		fmt.Fprintln(os.Stderr, note)
	}
	if args.Bools["local"] {
		fmt.Fprintln(os.Stderr, T("The server was not asked (--local): a copy of this token still works until it expires."))
	}
	if len(failures) > 0 {
		return errExitMessage(1, fmt.Sprintf(T("The token is removed from this computer, but the server did not confirm the sign-out: %s"), strings.Join(failures, "; "))+
			"\n"+T("A copy of this token may still work until it expires."))
	}
	return nil
}

// endSession asks the server to end the session of one saved token. The note
// is what a person should know when there was nothing to end; the error is why
// the server could not be told, or refused.
func endSession(stored config) (note string, err error) {
	switch {
	case strings.HasPrefix(stored.Token, acmeTokenPrefix):
		return T("The saved token was a certificate token, not a login: it still works wherever else it is used. `cdnctl acme-token revoke` ends it."), nil
	case strings.HasPrefix(stored.Token, "cdnctl_"):
		return T("The saved token was a deploy token, not a login: it still works wherever else it is used. `cdnctl deploy-token revoke` ends it."), nil
	}
	req, err := http.NewRequest(http.MethodDelete, endpoint(logoutConfig(stored), "tokens/current"), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+stored.Token)
	for name, value := range protectHeaders() {
		req.Header.Set(name, value)
	}
	resp, err := doRequestTimeout(req, logoutTimeout)
	if err != nil {
		return "", err
	}
	if revoked, _ := resp["revoked"].(bool); revoked && httpStatusOf(resp) == http.StatusOK {
		return T("The session is ended on the server too."), nil
	}
	if httpStatusOf(resp) == http.StatusUnauthorized {
		return T("The server no longer accepted this token: it had expired or its session was already ended."), nil
	}
	if protectRouteMissing(resp) {
		return "", errors.New(T("this installation cannot end a session from the terminal yet"))
	}
	if refused, reason := apiRefused(resp); refused {
		return "", errors.New(reason)
	}
	return "", errors.New(T("unexpected response from the API"))
}

// logoutConfig is the server a saved token is sent to: the one the environment
// names, as for every command, else the one saved next to the token itself.
func logoutConfig(stored config) config {
	cfg := readConfig()
	if os.Getenv("CDN_ENDPOINT") == "" && os.Getenv("CDNCTL_ENDPOINT") == "" && stored.Endpoint != "" {
		cfg.Endpoint = stored.Endpoint
	}
	cfg.Token = stored.Token
	return cfg
}

// forgetLogins removes the session from the config files.
func forgetLogins(logins []savedLogin) error {
	for _, login := range logins {
		stored := login.stored
		stored.Token = ""
		stored.Account = ""
		stored.Email = ""
		cleaned, err := marshalIndentNoHTMLEscape(stored)
		if err != nil {
			return err
		}
		if err := os.WriteFile(login.path, append(cleaned, '\n'), 0o600); err != nil {
			return err
		}
	}
	// The config file may not exist at all; make sure the primary one does, so a
	// later login has somewhere to write.
	cfg := readConfig()
	cfg.Token = ""
	cfg.Account = ""
	cfg.Email = ""
	return writeConfig(cfg)
}

func cmdSessions(args parsedArgs) error {
	if len(args.Positionals) != 1 || args.Positionals[0] != "list" {
		return protectUsage("cdnctl sessions list [--format table|json]")
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	if err := needSession(); err != nil {
		return err
	}
	resp, err := requestJSONWithHeaders(http.MethodGet, "tokens", nil, protectHeaders())
	if err != nil {
		return err
	}
	if protectRouteMissing(resp) {
		return errExitMessage(1, T("This installation cannot list the terminal sessions yet."))
	}
	if done, err := protectEnd(resp, format, T("The sessions could not be read: %s")); done {
		return err
	}
	if _, isList := resp["tokens"].([]any); !isList {
		return errExitMessage(1, fmt.Sprintf(T("The sessions could not be read: %s"), T("unexpected response from the API")))
	}

	// The API says whether it records when a token was last used; until it does
	// the column would only hold dashes.
	tracked, _ := resp["last_used_tracked"].(bool)
	header := []string{"ID", T("NAME"), T("SIGNED IN"), T("EXPIRES")}
	if tracked {
		header = append(header, T("LAST USED"))
	}
	rows := [][]string{append(header, T("IN USE"))}
	for _, session := range arrayMap(resp["tokens"]) {
		row := []string{
			terminalSafe(strval(session["id"])),
			terminalSafe(strval(session["name"])),
			protectLocalTime(strval(session["created_at"])),
			protectLocalTime(strval(session["expires_at"])),
		}
		if tracked {
			row = append(row, protectLocalTime(strval(session["last_used_at"])))
		}
		current := ""
		if inUse, _ := session["current"].(bool); inUse {
			current = "*"
		}
		rows = append(rows, append(row, current))
	}
	protectTable(rows)
	fmt.Fprintln(os.Stderr, T("A sign-in with e-mail and password, or one made before the server named terminal sessions, is listed only while it is the one in use. `cdnctl logout` ends the session in use."))
	return nil
}
