package main

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// cdnctl notifications: the notices the panel's bell shows: a failed deploy,
// a certificate that could not be renewed, a quota that runs out. They belong
// to the signed-in user, across accounts: there is no --account here.
//
// The list route is addressed by the user's numeric id, which GET profile
// gives; the API shows a user their own notifications whatever id is sent.
func init() {
	registerCommand("notifications", cmdNotifications)
	addFlags("notifications", "format", "limit")
	addSwitches("notifications", "unread", "all", "yes")
}

var notificationsUsageLines = []string{
	"cdnctl notifications list [--unread] [--limit 20] [--format table|json]",
	"cdnctl notifications count [--format table|json]",
	"cdnctl notifications read <id> ... [--format table|json]",
	"cdnctl notifications read --all [--format table|json]",
	"cdnctl notifications rm <id> ... --yes [--format table|json]",
}

func cmdNotifications(args parsedArgs) error {
	if len(args.Positionals) == 0 {
		return protectUsage(notificationsUsageLines...)
	}
	format, err := protectFormat(args)
	if err != nil {
		return err
	}
	action, rest := args.Positionals[0], args.Positionals[1:]
	switch action {
	case "list":
		if len(rest) != 0 {
			return protectUsage(notificationsUsageLines...)
		}
		return notificationsList(args, format)
	case "count":
		if len(rest) != 0 {
			return protectUsage(notificationsUsageLines...)
		}
		resp, err := requestJSONWithHeaders(http.MethodGet, "notification/user/notifications/count", nil, protectHeaders())
		if err != nil {
			return err
		}
		if done, err := protectEnd(resp, format, T("The notifications could not be read: %s")); done {
			return err
		}
		count, _ := intFrom(resp["notification_count"])
		fmt.Println(count)
		fmt.Fprintln(os.Stderr, T("unread notifications"))
		return nil
	case "read", "rm":
		ids, err := notificationIDs(rest)
		if err != nil {
			return err
		}
		if action == "rm" {
			if len(ids) == 0 || args.Bools["all"] {
				return protectUsage(notificationsUsageLines...)
			}
			if err := requireYes(args, T("delete the notifications")); err != nil {
				return err
			}
			resp, err := requestJSONWithHeaders(http.MethodPost, "notification/delete_selected_id", map[string]any{"ids": ids}, protectHeaders())
			if err != nil {
				return err
			}
			if done, err := protectEnd(resp, format, T("The notifications were not deleted: %s")); done {
				return err
			}
			fmt.Printf(T("Deleted %d notifications.")+"\n", notificationsAffected(resp, len(ids)))
			return nil
		}
		if (len(ids) == 0) == !args.Bools["all"] {
			return protectUsage(notificationsUsageLines...)
		}
		if args.Bools["all"] {
			user, err := notificationsUser()
			if err != nil {
				return err
			}
			resp, err := requestJSONWithHeaders(http.MethodPost, "notification/user/"+strconv.Itoa(user)+"/readAll", map[string]any{}, protectHeaders())
			if err != nil {
				return err
			}
			if done, err := protectEnd(resp, format, T("The notifications were not marked as read: %s")); done {
				return err
			}
			fmt.Println(T("All notifications of your accounts are marked as read."))
			return nil
		}
		resp, err := requestJSONWithHeaders(http.MethodPost, "notification/read/selectedId", map[string]any{"ids": ids}, protectHeaders())
		if err != nil {
			return err
		}
		if done, err := protectEnd(resp, format, T("The notifications were not marked as read: %s")); done {
			return err
		}
		fmt.Printf(T("Marked %d notifications as read.")+"\n", notificationsAffected(resp, len(ids)))
		return nil
	}
	return protectUsage(notificationsUsageLines...)
}

// notificationsAffected is how many of the asked ids the API says it changed.
// It answers success for an id that is not one of yours too, so the difference
// is said. An installation that does not count yet is taken at its word.
func notificationsAffected(resp map[string]any, asked int) int {
	affected, counted := intFrom(resp["affected"])
	if !counted {
		return asked
	}
	if missing := asked - affected; missing > 0 {
		fmt.Fprintf(os.Stderr, T("%d of the ids are not notifications of yours. `cdnctl notifications list` shows the ids.")+"\n", missing)
	}
	return affected
}

// notificationIDs reads the ids given as words (or comma-separated).
func notificationIDs(words []string) ([]int, error) {
	ids := []int{}
	for _, word := range words {
		for _, part := range strings.Split(word, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.Atoi(part)
			if err != nil || id < 1 {
				return nil, errExitMessage(2, fmt.Sprintf(T("%s is not a notification id. `cdnctl notifications list` shows the ids."), terminalSafe(part)))
			}
			if !containsInt(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids, nil
}

func containsInt(list []int, wanted int) bool {
	for _, item := range list {
		if item == wanted {
			return true
		}
	}
	return false
}

// notificationsUser is the signed-in user's numeric id.
func notificationsUser() (int, error) {
	resp, err := requestJSONWithHeaders(http.MethodGet, "profile", nil, protectHeaders())
	if err != nil {
		return 0, err
	}
	if refused, reason := protectReason(resp); refused {
		return 0, errExitMessage(1, fmt.Sprintf(T("The notifications could not be read: %s"), reason))
	}
	id, ok := intFrom(childMap(resp, "user")["id"])
	if !ok || id < 1 {
		return 0, errExitMessage(1, fmt.Sprintf(T("The notifications could not be read: %s"), T("unexpected response from the API")))
	}
	return id, nil
}

func notificationUnread(notification map[string]any) bool {
	if read, isBool := notification["is_read"].(bool); isBool {
		return !read
	}
	read, _ := intFrom(notification["is_read"])
	return read == 0
}

func notificationsList(args parsedArgs, format string) error {
	limit, err := protectInt(args, "limit", 20)
	if err != nil {
		return err
	}
	if limit < 1 || limit > 500 {
		return errExitMessage(2, T("--limit must be between 1 and 500"))
	}
	user, err := notificationsUser()
	if err != nil {
		return err
	}
	kept := []any{}
	for page := 1; page <= 10 && len(kept) < limit; page++ {
		resp, err := requestJSONWithHeaders(http.MethodGet, "notification/user/"+strconv.Itoa(user)+"?paginate=100&order_by=created_at&direction=desc&page="+strconv.Itoa(page), nil, protectHeaders())
		if err != nil {
			return err
		}
		if refused, reason := protectReason(resp); refused {
			if format == "json" {
				_ = printJSON(resp)
				return errExit(1)
			}
			return errExitMessage(1, fmt.Sprintf(T("The notifications could not be read: %s"), reason))
		}
		for _, notification := range arrayMap(resp["data"]) {
			if args.Bools["unread"] && !notificationUnread(notification) {
				continue
			}
			if len(kept) < limit {
				kept = append(kept, notification)
			}
		}
		meta := childMap(resp, "meta")
		current, _ := intFrom(meta["current_page"])
		if last, _ := intFrom(meta["last_page"]); current >= last {
			break
		}
	}
	if format == "json" {
		return printJSON(map[string]any{"status": "success", "data": kept})
	}
	if len(kept) == 0 {
		fmt.Fprintln(os.Stderr, T("No notifications."))
		return nil
	}
	rows := [][]string{{"ID", T("WHEN"), T("ACCOUNT"), T("NEW"), T("NOTIFICATION")}}
	for _, notification := range arrayMap(kept) {
		unread := "-"
		if notificationUnread(notification) {
			unread = T("yes")
		}
		text := terminalText(strval(notification["title"]), "")
		if description := terminalText(strval(notification["description"]), ""); description != "" && description != text {
			text += ": " + description
		}
		rows = append(rows, []string{
			wafNumber(notification["id"]),
			protectLocalTime(strval(notification["created_at"])),
			terminalSafe(firstString(childMap(notification, "account"), "domain", "alias", "-")),
			unread,
			strings.Join(strings.Fields(text), " "),
		})
	}
	protectTable(rows)
	return nil
}
