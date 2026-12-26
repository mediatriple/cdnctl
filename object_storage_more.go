package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Object storage beyond the first set: bucket settings (visibility, size
// limit, CORS), a second try for a bucket whose creation failed, region, limit
// and CORS at creation, and the list of access keys. cmdObjectStorage (main.go)
// asks objectStorageExtra first.

func init() {
	addFlags("object-storage", "format", "region", "quota_mb", "cors_file")
	addSwitches("object-storage", "yes", "json", "no_quota", "no_cors")
}

const (
	usageBucketsCreate = "cdnctl object-storage buckets create --name <bucket> [--visibility private|public] [--region <region>] [--quota-mb N] [--cors-file cors.json] [--account <uuid>]"
	usageBucketsUpdate = "cdnctl object-storage buckets update --bucket <bucket_uuid> [--visibility private|public] [--quota-mb N | --no-quota] [--cors-file cors.json | --no-cors] [--yes] [--account <uuid>] [--json]"
	usageBucketsRetry  = "cdnctl object-storage buckets retry --bucket <bucket_uuid> [--account <uuid>] [--json]"
	usageAccessKeys    = "cdnctl object-storage access-keys list [--bucket <bucket_uuid|name>] [--account <uuid>] [--format table|json]"
)

// objectStorageExtra runs the object-storage commands of this file. handled
// is false for one that belongs to cmdObjectStorage itself.
func objectStorageExtra(resource, action string, args parsedArgs) (handled bool, err error) {
	switch resource + " " + action {
	case "buckets create":
		return true, objectStorageBucketCreate(args)
	case "buckets update":
		return true, objectStorageBucketUpdate(args)
	case "buckets retry":
		return true, objectStorageBucketRetry(args)
	case "access-keys list":
		return true, objectStorageAccessKeysList(args)
	}
	return false, nil
}

func objectStorageBucketsBase(account string) string {
	return platformContainerBase(account) + "/object-storage/buckets"
}

// objectStorageVisibility reads --visibility: "" when absent, an error for
// anything but private and public.
func objectStorageVisibility(args parsedArgs) (string, error) {
	value, given := args.Options["visibility"]
	if !given {
		return "", nil
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "private" && value != "public" {
		return "", errExitMessage(2, T("--visibility must be private or public."))
	}
	return value, nil
}

// objectStorageCors reads the CORS rules of --cors-file: JSON, an object or a list.
func objectStorageCors(args parsedArgs) (any, bool, error) {
	path := platformFlag(args, "cors_file")
	if _, given := args.Options["cors_file"]; !given {
		return nil, false, nil
	}
	if path == "" {
		return nil, true, errExitMessage(2, T("--cors-file needs the path of a JSON file with the CORS rules."))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, errExitMessage(2, fmt.Sprintf(T("The CORS file %s cannot be read: %s"), path, err.Error()))
	}
	var rules any
	if err := json.Unmarshal(data, &rules); err != nil {
		return nil, true, errExitMessage(2, fmt.Sprintf(T("The CORS file %s is not valid JSON: %s"), path, err.Error()))
	}
	switch rules.(type) {
	case map[string]any, []any:
		return rules, true, nil
	}
	return nil, true, errExitMessage(2, fmt.Sprintf(T("The CORS file %s must hold a JSON object or a list of rules."), path))
}

// objectStorageBucketCreate is `buckets create`: name and visibility as
// before, now with region, size limit and CORS. It prints the API's answer.
func objectStorageBucketCreate(args parsedArgs) error {
	name, err := platformNeed(args, "name", usageBucketsCreate)
	if err != nil {
		return err
	}
	visibility, err := objectStorageVisibility(args)
	if err != nil {
		return err
	}
	if visibility == "" {
		visibility = "private"
	}
	payload := map[string]any{"name": name, "visibility": visibility}
	if region := platformFlag(args, "region"); region != "" {
		payload["region"] = region
	}
	if quota, given, err := platformCount(args, "quota_mb", 1); err != nil {
		return err
	} else if given {
		payload["quota_mb"] = quota
	}
	if cors, given, err := objectStorageCors(args); err != nil {
		return err
	} else if given {
		payload["cors"] = cors
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, objectStorageBucketsBase(account), payload)
	if err != nil {
		return err
	}
	if err := printJSON(resp); err != nil {
		return err
	}
	if err := answeredRefusal(resp); err != nil {
		return err
	}
	// The API answers "success" for the bucket it recorded; whether the storage
	// has it is the bucket's own status.
	bucket := childMap(resp, "bucket")
	uuid := terminalSafe(strval(bucket["uuid"]))
	switch strval(bucket["status"]) {
	case "failed":
		reason := terminalText(strval(bucket["last_error"]), "")
		if reason == "" {
			reason = T("unknown")
		}
		return errExitMessage(1, fmt.Sprintf(T("The bucket was not created: %s"), reason)+"\n"+
			fmt.Sprintf(T("Try again with: cdnctl object-storage buckets retry --bucket %s"), uuid))
	case "pending":
		fmt.Fprintln(os.Stderr, T("The bucket is still being created. `cdnctl object-storage buckets list` shows when it is ready."))
	}
	return nil
}

func objectStorageBucketUpdate(args parsedArgs) error {
	bucket, err := platformNeed(args, "bucket", usageBucketsUpdate)
	if err != nil {
		return err
	}
	payload := map[string]any{}
	var changed []string

	visibility, err := objectStorageVisibility(args)
	if err != nil {
		return err
	}
	if visibility != "" {
		payload["visibility"] = visibility
		if visibility == "public" {
			changed = append(changed, T("Anyone with the address can now read the objects of this bucket."))
		} else {
			changed = append(changed, T("Only its access keys can now read the objects of this bucket."))
		}
	}

	quota, quotaGiven, err := platformCount(args, "quota_mb", 1)
	if err != nil {
		return err
	}
	if quotaGiven && args.Bools["no_quota"] {
		return errExitMessage(2, T("Give --quota-mb or --no-quota, not both."))
	}
	if quotaGiven {
		payload["quota_mb"] = quota
		changed = append(changed, fmt.Sprintf(T("Size limit: %d MB."), quota))
	} else if args.Bools["no_quota"] {
		payload["clear_quota"] = true
		changed = append(changed, T("The size limit is removed."))
	}

	cors, corsGiven, err := objectStorageCors(args)
	if err != nil {
		return err
	}
	if corsGiven && args.Bools["no_cors"] {
		return errExitMessage(2, T("Give --cors-file or --no-cors, not both."))
	}
	if corsGiven {
		payload["cors"] = cors
		changed = append(changed, T("The CORS rules are replaced by the file's."))
	} else if args.Bools["no_cors"] {
		payload["clear_cors"] = true
		changed = append(changed, T("The CORS rules are removed."))
	}

	if len(payload) == 0 {
		return errExitMessage(2, T("Nothing to change: give --visibility, --quota-mb or --no-quota, --cors-file or --no-cors.")+
			"\n"+fmt.Sprintf(T("usage: %s"), usageBucketsUpdate))
	}
	// A public bucket is readable by anyone: that is a deliberate act, as a delete is.
	if visibility == "public" && !args.Bools["yes"] {
		return errExitMessage(2, T("A public bucket lets anyone on the internet read every object in it. Add --yes to make it public. Nothing was sent."))
	}

	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPatch, objectStorageBucketsBase(account)+"/"+bucket, payload)
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		return platformFail(args, resp, fmt.Sprintf(T("The bucket was not changed: %s"), reason))
	}
	name := firstNonEmpty(strval(childMap(resp, "bucket")["name"]), bucket)
	sentences := append([]string{fmt.Sprintf(T("Bucket %s updated. The change is in effect now."), terminalSafe(name))}, changed...)
	return platformDone(args, resp, sentences...)
}

func objectStorageBucketRetry(args parsedArgs) error {
	bucket, err := platformNeed(args, "bucket", usageBucketsRetry)
	if err != nil {
		return err
	}
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := requestJSON(http.MethodPost, objectStorageBucketsBase(account)+"/"+bucket+"/retry", map[string]any{})
	if err != nil {
		return err
	}
	if refused, reason := apiRefused(resp); refused {
		// The sentence that helps is the bucket's own error, when there is one.
		if detail := strings.TrimSpace(strval(childMap(resp, "bucket")["last_error"])); detail != "" {
			reason += "\n" + terminalSafe(detail)
		}
		return platformFail(args, resp, fmt.Sprintf(T("The bucket was not created: %s"), reason))
	}
	name := firstNonEmpty(strval(childMap(resp, "bucket")["name"]), bucket)
	return platformDone(args, resp, fmt.Sprintf(T("Bucket %s is created and ready to use."), terminalSafe(name)))
}

// objectStorageAccessKeysList lists the active access keys of the account's
// buckets. They come inside the buckets answer; the secret half of a key is
// never in it, and is dropped here too should it ever be.
func objectStorageAccessKeysList(args parsedArgs) error {
	account, err := resolveAccountE(args)
	if err != nil {
		return err
	}
	resp, err := platformGet(objectStorageBucketsBase(account), T("The access keys could not be read: %s"))
	if err != nil {
		return err
	}
	only := platformFlag(args, "bucket")
	keys := []map[string]any{}
	matched := only == ""
	for _, bucket := range arrayMap(resp["buckets"]) {
		if only != "" && only != strval(bucket["uuid"]) && only != strval(bucket["name"]) {
			continue
		}
		matched = true
		list := arrayMap(bucket["access_keys"])
		if list == nil {
			list = arrayMap(bucket["accessKeys"])
		}
		for _, key := range list {
			row := map[string]any{}
			for field, value := range key {
				if field != "secret_key" && field != "secret" {
					row[field] = value
				}
			}
			row["bucket_uuid"] = bucket["uuid"]
			row["bucket_name"] = bucket["name"]
			keys = append(keys, row)
		}
	}
	if !matched {
		return errExitMessage(1, fmt.Sprintf(T("No bucket %s on this account. `cdnctl object-storage buckets list` shows the buckets."), only))
	}
	if platformJSON(args) {
		return printJSON(map[string]any{"status": "success", "access_keys": keys})
	}
	if len(keys) == 0 {
		fmt.Println(T("No active access key. Create one with `cdnctl object-storage access-keys create --bucket <bucket_uuid>`: the secret is shown once, then."))
		return nil
	}
	rows := [][]string{}
	for _, key := range keys {
		rows = append(rows, []string{
			platformCell(key["uuid"]), platformCell(key["name"]), platformCell(key["access_key"]),
			platformCell(key["bucket_name"]), platformDay(key["last_used_at"]), platformDay(key["created_at"]),
		})
	}
	platformTable([]string{"KEY_UUID", "NAME", "ACCESS_KEY", "BUCKET", "LAST_USED", "CREATED"}, rows)
	fmt.Fprintln(os.Stderr, T("The secret of a key is shown only when it is created or rotated; it cannot be read again."))
	return nil
}
