package main

import (
	"strings"
	"testing"
)

const (
	cdnAccountShowPath = "/api/accounts/pull-cdn/acct-uuid/show"
	cdnSourcePreview   = "/api/accounts/content_source_preview/acct-uuid"
	cdnSourceSetPath   = "/api/accounts/selected_cdn_method_type/acct-uuid"
	cdnSourcePreviewed = `{"status":"success","preview":{"from":"pull-cdn","to":"hosting","changes":1,"host_header_reset":"www.example.com","token":"prev-tok",
 "hostnames":[{"host":"www.example.com","service":false,"changes":true,"now":{"kind":"origin","detail":"origin.example.com"},"after":{"kind":"app","detail":"shop"}},
  {"host":"static.example.com","service":false,"changes":false,"now":{"kind":"origin","detail":"origin.example.com"},"after":{"kind":"origin","detail":"origin.example.com"}}]}}`
	cdnAccountStored = `{"status":"success","account":{"cdn_method_type":"pull-cdn","distribution_transfer_type":"basic-transfer","image_optimization":1,"image_avif":0,"mobile_redirect":"m.example.com","ftp_password":"hunter2-internal"},"origin_dns":[]}`
)

func TestCdnSourceShow(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnAccountShowPath, cdnAccountStored)
	stdout, _, code, _ := cdnRun(t, "cdn", "source", "show", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Content source: pull: the CDN fetches the content from your origin server") {
		t.Errorf("exit %d: %q", code, stdout)
	}
	stdout, _, _, _ = cdnRun(t, "cdn", "source", "show", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); got["cdn_method_type"] != "pull-cdn" || strings.Contains(stdout, "hunter2") {
		t.Errorf("json: %s", stdout)
	}
}

func TestCdnSourceSetPreviewsFirstAndSendsThePreviewToken(t *testing.T) {
	// No --yes: exit 2 before any request.
	code, hit := runArgsExpectExit(t, []string{"cdn", "source", "set", "hosting", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}

	fake := newCdnFake(t)
	fake.on("GET", cdnSourcePreview, cdnSourcePreviewed)
	fake.on("POST", cdnSourceSetPath, `{"status":"success","message":"Done.","uuid":"acct-uuid","account":{"ftp_password":"hunter2-internal"}}`)

	// --dry-run needs no --yes, prints the preview and changes nothing.
	stdout, _, code, _ := cdnRun(t, "cdn", "source", "set", "hosting", "--dry-run", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "www.example.com") || !strings.Contains(stdout, "origin server (origin.example.com)") || !strings.Contains(stdout, "app (shop)") || !strings.Contains(stdout, "Dry run: nothing was changed.") {
		t.Fatalf("dry run: exit %d\n%s", code, stdout)
	}
	if strings.Contains(stdout, "static.example.com") {
		t.Errorf("a domain that does not change is listed:\n%s", stdout)
	}
	if !strings.Contains(stdout, "The Host header set for the origin (www.example.com) is not carried over.") {
		t.Errorf("host header note missing:\n%s", stdout)
	}
	if calls := fake.sent("GET", cdnSourcePreview); len(calls) != 1 || calls[0].Query != "to=hosting" || len(fake.sent("POST", cdnSourceSetPath)) != 0 {
		t.Errorf("dry run calls: %s", fake.log())
	}

	// The real run: the preview again, then the change with that preview's token.
	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--app", "app-1", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Content source is now hosting: the content comes from an app that runs on the platform.") || strings.Contains(stdout, "hunter2") {
		t.Fatalf("exit %d: %s", code, stdout)
	}
	body := fake.body("POST", cdnSourceSetPath)
	if body["cdn_method_type"] != "hosting" || body["confirm_token"] != "prev-tok" || body["app_uuid"] != "app-1" {
		t.Errorf("body: %v", body)
	}
	if log := fake.log(); log != "GET "+cdnSourcePreview+", POST "+cdnSourceSetPath {
		t.Errorf("order: %s", log)
	}
	jsonOut, _, _, _ := cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, jsonOut); got["cdn_method_type"] != "hosting" || strings.Contains(jsonOut, "hunter2") {
		t.Errorf("json: %s", jsonOut)
	}

	// Several apps could take the domains: they are listed with the flag that names one.
	fake.on("POST", cdnSourceSetPath, `{"status":"warning","message":"Choose the app that takes over your domains.","domains":["www.example.com"],"apps":[{"uuid":"app-1","name":"shop","status":"running"},{"uuid":"app-2","name":"blog","status":"running"}]}`)
	_, _, code, message := cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "Choose the app that takes over your domains.") || !strings.Contains(message, "app-2  blog  running") || !strings.Contains(message, "--app <uuid>") {
		t.Errorf("apps: exit %d, %q", code, message)
	}
	// The account changed since the preview.
	fake.on("POST", cdnSourceSetPath, `{"status":"confirm","message":"Check the list and confirm.","preview":{}}`)
	_, _, code, message = cdnRun(t, "cdn", "source", "set", "hosting", "--yes", "--account", "acct-uuid")
	if code != 1 || !strings.Contains(message, "something changed on the account since the preview") {
		t.Errorf("confirm: exit %d, %q", code, message)
	}
	// The preview itself is refused: nothing is posted.
	fake.reset()
	fake.on("GET", cdnSourcePreview, `{"status":"warning","message":"Invalid method type."}`)
	_, _, code, message = cdnRun(t, "cdn", "source", "set", "push", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The change could not be previewed: Invalid method type." || len(fake.sent("POST", cdnSourceSetPath)) != 0 {
		t.Errorf("preview refusal: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "source", "set", "ftp", "--yes", "--account", "acct-uuid"); code != 2 {
		t.Errorf("unknown source: exit %d, want 2", code)
	}
}

func TestCdnTransferSet(t *testing.T) {
	code, hit := runArgsExpectExit(t, []string{"cdn", "transfer", "set", "cname", "--account", "acct-uuid"})
	if code != 2 || hit {
		t.Fatalf("exit %d, server hit %v; want 2 and no request", code, hit)
	}
	fake := newCdnFake(t)
	const route = "/api/accounts/selected_distribution_transfer/acct-uuid"
	fake.on("POST", route, `{"status":"success","message":"Done.","account":{"ftp_password":"hunter2-internal"}}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "transfer", "set", "cname", "--yes", "--account", "acct-uuid")
	if body := fake.body("POST", route); code != 0 || body["transfer_type"] != "cname-transfer" || !strings.Contains(stdout, "Transfer type is now cname.") || strings.Contains(stdout, "hunter2") {
		t.Errorf("exit %d, body %v, %q", code, body, stdout)
	}
	fake.on("POST", route, `{"status":"warning","message":"You need to delete other domain settings first."}`)
	_, _, code, message := cdnRun(t, "cdn", "transfer", "set", "cname", "--yes", "--account", "acct-uuid")
	if code != 1 || message != "The transfer type was not changed: You need to delete other domain settings first." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "transfer", "set", "full", "--yes", "--account", "acct-uuid"); code != 2 {
		t.Errorf("full is not a transfer type of this route: exit %d, want 2", code)
	}
}

func TestCdnImages(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnAccountShowPath, cdnAccountStored)
	stdout, _, code, _ := cdnRun(t, "cdn", "images", "status", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "Image optimization is on. Images are delivered as WebP") {
		t.Errorf("status: exit %d, %q", code, stdout)
	}

	const onOff = "/api/accounts/acct-uuid/image_optimization"
	fake.on("POST", onOff, `{"status":"success","message":"Off.",`+cdnReceipt+`}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "images", "off", "--account", "acct-uuid")
	if body := fake.body("POST", onOff); code != 0 || body["type"] != false || !strings.Contains(stdout, "Image optimization is off.") || !strings.Contains(stdout, "It is being published") {
		t.Errorf("off: exit %d, body %v, %q", code, body, stdout)
	}
	fake.reset()
	cdnRun(t, "cdn", "images", "on", "--account", "acct-uuid")
	if body := fake.body("POST", onOff); body["type"] != true {
		t.Errorf("on: body %v", body)
	}

	const avif = "/api/accounts/acct-uuid/image_avif"
	fake.on("POST", avif, `{"status":"success","image_avif":true,`+cdnReceipt+`}`)
	stdout, _, code, _ = cdnRun(t, "cdn", "images", "format", "webp-avif", "--account", "acct-uuid")
	if body := fake.body("POST", avif); code != 0 || body["enabled"] != true || !strings.Contains(stdout, "AVIF where the browser accepts it") {
		t.Errorf("format: exit %d, body %v, %q", code, body, stdout)
	}
	// AVIF is switched off on the installation: the route answers 404.
	fake.on("POST", avif, cdnAnswer(404, `{"status":"error","message":"AVIF is not available."}`))
	_, _, code, message := cdnRun(t, "cdn", "images", "format", "webp-avif", "--account", "acct-uuid")
	if code != 1 || message != "This feature is not available on this installation." {
		t.Errorf("avif off: exit %d, %q", code, message)
	}
	if _, _, code, _ := cdnRun(t, "cdn", "images", "format", "png", "--account", "acct-uuid"); code != 2 {
		t.Errorf("unknown format: exit %d, want 2", code)
	}
}

func TestCdnImagesCheck(t *testing.T) {
	fake := newCdnFake(t)
	const route = "/api/accounts/acct-uuid/image_check"
	fake.on("GET", route, `{"status":"ok","url":"https://www.example.com/","summary":{"images":12,"checked":10,"avif":6,"webp":3,"original_only":1,"other":0},"images":[]}`)
	stdout, _, code, _ := cdnRun(t, "cdn", "images", "check", "--host", "WWW.example.com", "--account", "acct-uuid")
	if code != 0 || !strings.Contains(stdout, "https://www.example.com/: 10 images checked. AVIF: 6, WebP: 3, original format only: 1.") {
		t.Errorf("ok: exit %d, %q", code, stdout)
	}
	if calls := fake.sent("GET", route); len(calls) != 1 || calls[0].Query != "host=www.example.com" {
		t.Errorf("calls: %+v", calls)
	}
	fake.on("GET", route, cdnAnswer(422, `{"status":"error","error_code":"unknown_host"}`))
	_, _, code, message := cdnRun(t, "cdn", "images", "check", "--host", "other.example.org", "--account", "acct-uuid")
	if code != 1 || message != "The images could not be checked: other.example.org is not a domain of this account" {
		t.Errorf("unknown host: exit %d, %q", code, message)
	}
	fake.on("GET", route, cdnAnswer(429, `{"status":"error","error_code":"busy","retry_after":10}`))
	stdout, _, code, _ = cdnRun(t, "cdn", "images", "check", "--host", "www.example.com", "--account", "acct-uuid", "--format", "json")
	if got := oneJSONObject(t, stdout); code != 1 || got["error_code"] != "busy" {
		t.Errorf("busy json: exit %d, %v", code, got)
	}
	_, _, _, message = cdnRun(t, "cdn", "images", "check", "--host", "www.example.com", "--account", "acct-uuid")
	if !strings.Contains(message, "try again in 10 seconds") {
		t.Errorf("busy: %q", message)
	}
}

func TestCdnMobileRedirect(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnAccountShowPath, cdnAccountStored)
	const route = "/api/accounts/acct-uuid/set_mobile_redirect"
	fake.on("POST", route, `{"status":"success",`+cdnReceipt+`}`)

	stdout, _, _, _ := cdnRun(t, "cdn", "mobile-redirect", "show", "--account", "acct-uuid")
	if !strings.Contains(stdout, "Visitors on mobile browsers are sent to m.example.com.") {
		t.Errorf("show: %q", stdout)
	}
	stdout, _, code, _ := cdnRun(t, "cdn", "mobile-redirect", "set", "M.Example.com", "--account", "acct-uuid")
	if body := fake.body("POST", route); code != 0 || body["address"] != "m.example.com" || !strings.Contains(stdout, "sent to m.example.com.") {
		t.Errorf("set: exit %d, body %v, %q", code, body, stdout)
	}
	fake.reset()
	stdout, _, code, _ = cdnRun(t, "cdn", "mobile-redirect", "off", "--account", "acct-uuid")
	if body := fake.body("POST", route); code != 0 || body["address"] != false || !strings.Contains(stdout, "The mobile redirect is off.") {
		t.Errorf("off: exit %d, body %v, %q", code, body, stdout)
	}
	fake.on("POST", route, `{"status":"error","message":"m.example.com is served by this account; the redirect would loop."}`)
	_, _, code, message := cdnRun(t, "cdn", "mobile-redirect", "set", "m.example.com", "--account", "acct-uuid")
	if code != 1 || message != "The mobile redirect was not changed: m.example.com is served by this account; the redirect would loop." {
		t.Errorf("refusal: exit %d, %q", code, message)
	}
	for _, argv := range [][]string{
		{"cdn", "mobile-redirect", "set", "--account", "acct-uuid"},
		{"cdn", "mobile-redirect", "set", "not a host", "--account", "acct-uuid"},
		{"cdn", "mobile-redirect", "--account", "acct-uuid"},
	} {
		if _, _, code, _ := cdnRun(t, argv...); code != 2 {
			t.Errorf("%v: exit %d, want 2", argv, code)
		}
	}
}

func TestCdnSourceAndImagesMcpTools(t *testing.T) {
	fake := newCdnFake(t)
	fake.on("GET", cdnAccountShowPath, cdnAccountStored)
	fake.on("GET", cdnSourcePreview, cdnSourcePreviewed)
	fake.on("GET", "/api/accounts/acct-uuid/image_check", `{"status":"ok","url":"https://www.example.com/","summary":{"checked":2,"avif":1,"webp":1,"original_only":0},"images":[]}`)
	answers := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		mcpCallLine(2, "source_preview", `{"account":"acct-uuid","to":"hosting"}`),
		mcpCallLine(3, "images_status", `{"account":"acct-uuid"}`),
		mcpCallLine(4, "images_check", `{"account":"acct-uuid","host":"www.example.com"}`),
	)
	names := cdnMcpNames(answers[0])
	for _, tool := range []string{"source_preview", "images_status", "images_check"} {
		if !strings.Contains(names, " "+tool+" ") {
			t.Errorf("tools/list lacks %s", tool)
		}
	}
	// Changing the content source is the user's command, never a tool.
	for _, tool := range []string{"source_set", "transfer_set"} {
		if strings.Contains(names, " "+tool+" ") {
			t.Errorf("%s is listed", tool)
		}
	}
	if text, isError := mcpText(t, answers[1]); isError || !strings.Contains(text, `"token": "prev-tok"`) {
		t.Errorf("source_preview: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[2]); isError || !strings.Contains(text, `"image_optimization": true`) {
		t.Errorf("images_status: isError %v, %s", isError, text)
	}
	if text, isError := mcpText(t, answers[3]); isError || !strings.Contains(text, `"avif": 1`) {
		t.Errorf("images_check: isError %v, %s", isError, text)
	}
	// Three reads, no write.
	if got := fake.log(); got != "GET "+cdnSourcePreview+", GET "+cdnAccountShowPath+", GET /api/accounts/acct-uuid/image_check" {
		t.Errorf("calls: %s", got)
	}
}
