package main

import (
	"net/http"
	"strings"
)

// Password sign-in for an account with two-factor sign-in. POST /api/login
// answers 401 with code two_factor_required when the password was right and
// no code came with it; the code travels as "code" in the same request.

func init() {
	addFlags("login", "code")
}

// loginAsk asks one question at the terminal; a variable so a test can answer.
var loginAsk = promptValue

// loginCode is the value of --code, without the spaces people type into it.
func loginCode(args parsedArgs) string {
	code := option(args, "code", "")
	if code == "true" {
		return ""
	}
	return strings.Join(strings.Fields(code), "")
}

// loginSecondFactor handles the answer "a code is needed": at a terminal the
// code is asked for once and the sign-in is sent again with it. Without a
// terminal the answer is returned as it is, and loginRefusal names --code.
func loginSecondFactor(cfg config, payload map[string]any, response map[string]any) (map[string]any, error) {
	if strval(response["code"]) != "two_factor_required" {
		return response, nil
	}
	typed, asked := loginAsk(T("Two-factor code"), false)
	code := strings.Join(strings.Fields(typed), "")
	if !asked || code == "" {
		return response, nil
	}
	payload["code"] = code
	return requestJSONPublic(cfg, http.MethodPost, "login", payload)
}

// loginRefusal is the sentence for a refused password sign-in, or "" when the
// API's own message (already printed) says all there is to say.
func loginRefusal(payload map[string]any, response map[string]any) string {
	_, sentCode := payload["code"]
	switch {
	case strval(response["code"]) == "two_factor_required":
		return T("This account has two-factor sign-in. Run the command again with --code <code>: the six digits from your authenticator app, or one of your recovery codes. Or run `cdnctl login` at a terminal and sign in through the browser.")
	case sentCode && httpStatusOf(response) == http.StatusUnauthorized:
		return T("The e-mail, the password or the two-factor code was not accepted. A code from the authenticator app is valid for about half a minute, and a recovery code works once.")
	}
	return ""
}
