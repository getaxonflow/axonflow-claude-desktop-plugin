// Copyright 2026 AxonFlow
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxRefusalTextRunes caps the platform text quoted into a refusal message.
const maxRefusalTextRunes = 300

// refusalMessage is the ONE place a 4xx from the policy service becomes the
// text the user reads. Every such refusal stays JSON-RPC -32003 and fails
// closed; only the words differ, so a quota is never described as a credential
// problem and a credential problem never as a policy deny.
//
// subject names the plane: "policy service" for decide, "response governance"
// for check-output.
//
// The body's `verdict` is deliberately IGNORED. On decide every error body is a
// DecideErrorResponse carrying `verdict: deny` (a 400 for a malformed body, a
// 401, a 403 for a mismatched organization alike): that is a fail-closed
// envelope, not a policy decision, and reading it as one would turn a
// credential rejection into a -32001 policy deny.
func refusalMessage(subject string, ce *clientError) string {
	said, limitType, resetsAt := platformErrorText(ce.Body)
	// A feature gate is not a period limit, so it never prints a reset time.
	if strings.HasPrefix(limitType, "feature_") {
		resetsAt = ""
	}
	limit := limitSuffix(limitType, resetsAt, ce.RetryAfter)
	plan, periodResetsAt, upgradeURL := planFields(ce.Body)
	if plan != "" && (ce.StatusCode == 429 || (limitType != "" && ce.StatusCode != 401 && ce.StatusCode != 402)) {
		// A server that names the plan gets a notice that names it. An older
		// server (no plan_display_name) keeps the wording below, unchanged.
		// The proxy fails closed, so the notice says the call was refused.
		// A feature gate is not a period limit: no reset, no resume time.
		if strings.HasPrefix(limitType, "feature_") {
			return fmt.Sprintf("%s refused the request (HTTP %d%s). This tool call was refused: %s reached a limit.", subject, ce.StatusCode, limit, plan)
		}
		resumes := "after the limit resets"
		if periodResetsAt != "" && limitType != "per_minute" && limitType != "rate_limited" {
			resumes = "at " + periodResetsAt
		}
		return fmt.Sprintf("%s refused the request (HTTP %d%s). This tool call was refused: %s limit reached; it resumes %s or with an upgrade: %s", subject, ce.StatusCode, limit, plan, resumes, upgradeURL)
	}
	switch {
	case ce.StatusCode == 401:
		return fmt.Sprintf("%s rejected the proxy's credentials (HTTP 401): %s. Check AXONFLOW_CLIENT_ID, AXONFLOW_CLIENT_SECRET and AXONFLOW_USER_TOKEN", subject, strings.TrimRight(said, "."))
	case ce.StatusCode == 402:
		return fmt.Sprintf("%s refused the request: a tier limit of this deployment was reached (HTTP 402%s): %s", subject, limit, said)
	case ce.StatusCode == 429:
		return fmt.Sprintf("%s refused the request: a rate limit was reached (HTTP 429%s): %s", subject, limit, said)
	case limitType != "":
		return fmt.Sprintf("%s refused the request: a tier limit was reached (HTTP %d%s): %s", subject, ce.StatusCode, limit, said)
	case ce.StatusCode == 404 || ce.StatusCode == 405:
		return fmt.Sprintf("%s rejected the request (HTTP %d): %s. Check AXONFLOW_ENDPOINT: it may not point at an AxonFlow agent that serves this route", subject, ce.StatusCode, strings.TrimRight(said, "."))
	default:
		return fmt.Sprintf("%s rejected the request (HTTP %d): %s", subject, ce.StatusCode, said)
	}
}

// responseGovernanceRefusalMessage deliberately does not inspect ce.Body.
// The check-output request contains the still-unredacted backend result, so an
// upstream error body may reflect protected content. Returning or logging that
// body would route the content around the output-governance boundary that just
// failed closed. Status and a numeric Retry-After remain safe and actionable.
func responseGovernanceRefusalMessage(ce *clientError) string {
	retry := limitSuffix("", "", ce.RetryAfter)
	switch ce.StatusCode {
	case 401:
		return "response governance rejected the proxy's credentials (HTTP 401). Check AXONFLOW_CLIENT_ID, AXONFLOW_CLIENT_SECRET and AXONFLOW_USER_TOKEN"
	case 402:
		return fmt.Sprintf("response governance refused the check: a tier limit was reached (HTTP 402%s)", retry)
	case 429:
		return fmt.Sprintf("response governance refused the check: a rate limit was reached (HTTP 429%s)", retry)
	case 404, 405:
		return fmt.Sprintf("response governance rejected the check (HTTP %d). Check AXONFLOW_ENDPOINT: it may not point at an AxonFlow agent that serves this route", ce.StatusCode)
	default:
		return fmt.Sprintf("response governance rejected the check (HTTP %d%s)", ce.StatusCode, retry)
	}
}

// platformErrorText reads the platform's words from an error body, which comes
// in three shapes on the routes this proxy calls: `{"error": "..."}` (a
// DecideErrorResponse, a handler-written error, a RateLimitEnvelope),
// `{"error": {"code": N, "message": "..."}}` (the middleware's JSONError, which
// is also how decide answers a 402), and anything else, quoted raw. It also
// returns the RateLimitEnvelope's limit_type and resets_at when they are
// strings.
func platformErrorText(body string) (text, limitType, resetsAt string) {
	// Every field is decoded raw and read as a string only when it IS one, so
	// one mistyped field (a numeric limit_type) cannot hide the others.
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &parsed); err == nil {
		limitType = cleanRefusalText(jsonString(parsed["limit_type"]))
		resetsAt = cleanRefusalText(jsonString(parsed["resets_at"]))
		var asObject map[string]json.RawMessage
		switch {
		case jsonIsString(parsed["error"]):
			text = jsonString(parsed["error"])
		case json.Unmarshal(parsed["error"], &asObject) == nil && jsonIsString(asObject["message"]):
			text = jsonString(asObject["message"])
			// A string code (ERR_...) is kept; a numeric one repeats the HTTP
			// status the message already names.
			if code := jsonString(asObject["code"]); code != "" {
				text = code + ": " + text
			}
		case jsonIsString(parsed["message"]):
			text = jsonString(parsed["message"])
		default:
			text = body
		}
	} else {
		text = body
	}
	if text = cleanRefusalText(text); text == "" {
		text = "(the response carried no error text)"
	}
	return text, limitType, resetsAt
}

// hostedPricingURL is printed when the envelope's upgrade_url is absent or not
// an https getaxonflow.com link.
const hostedPricingURL = "https://getaxonflow.com/saas-pricing/"

var (
	resetTimePattern  = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)
	upgradeURLPattern = regexp.MustCompile(`^https://([a-z0-9][a-z0-9-]*\.)*getaxonflow\.com(/[A-Za-z0-9._~/?=&%-]*)?$`)
)

// maxResetTimeLen and maxUpgradeURLLen cap a server value before it is
// matched, so an oversized value is rejected without being scanned.
const (
	maxResetTimeLen  = 40
	maxUpgradeURLLen = 200
)

// validResetTime reports whether s is a reset time that may be printed: at
// most 40 bytes, the exact RFC 3339 shape with an offset of at most 23:59, and
// a real date and time (time.Parse rejects 2027-02-29 and 02-31; the pattern
// rejects offsets such as +24:00 and +12:60, which time.Parse accepts).
func validResetTime(s string) bool {
	if len(s) > maxResetTimeLen || !resetTimePattern.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// planFields reads the plan fields of a Hosted limit envelope, each checked
// before it can be printed: plan_display_name keeps only ASCII letters, digits
// and single spaces (at most 40 characters, "" when nothing is left);
// period_resets_at is kept only when validResetTime accepts it; upgrade_url
// only when it is at most 200 bytes and an https link on getaxonflow.com, and
// the Hosted pricing page otherwise. A raw server value is never returned.
func planFields(body string) (plan, periodResetsAt, upgradeURL string) {
	upgradeURL = hostedPricingURL
	var parsed map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &parsed) != nil {
		return "", "", upgradeURL
	}
	plan = cleanPlanName(jsonString(parsed["plan_display_name"]))
	if p := jsonString(parsed["period_resets_at"]); validResetTime(p) {
		periodResetsAt = p
	}
	if u := jsonString(parsed["upgrade_url"]); len(u) <= maxUpgradeURLLen && upgradeURLPattern.MatchString(u) {
		upgradeURL = u
	}
	return plan, periodResetsAt, upgradeURL
}

// cleanPlanName keeps only [A-Za-z0-9 ] from a plan name, collapses and trims
// spaces, and caps the result at 40 characters.
func cleanPlanName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == ' ' {
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) > 40 {
		out = strings.TrimSpace(out[:40])
	}
	return out
}

// jsonIsString reports whether a raw JSON value is a string. A JSON null is
// not: encoding/json decodes null into a string without an error.
func jsonIsString(raw json.RawMessage) bool {
	var s string
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '"' && json.Unmarshal(trimmed, &s) == nil
}

// jsonString returns a raw JSON value's string, or "" when it is not a string.
func jsonString(raw json.RawMessage) string {
	var s string
	if !jsonIsString(raw) || json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// limitSuffix renders `, limit_type "daily_quota", resets at <time>, retry
// after 30 s` from whichever parts are present. A resets_at that
// validResetTime rejects is omitted, never echoed; a Retry-After that is not a
// whole number of seconds is omitted.
func limitSuffix(limitType, resetsAt, retryAfter string) string {
	var parts []string
	if limitType != "" {
		parts = append(parts, fmt.Sprintf("limit_type %q", limitType))
	}
	// A resets_at that is not a valid reset time is not printed at all.
	if validResetTime(resetsAt) {
		parts = append(parts, "resets at "+resetsAt)
	}
	if ra := strings.TrimSpace(retryAfter); ra != "" && isAllDigits(ra) {
		parts = append(parts, "retry after "+ra+" s")
	}
	if len(parts) == 0 {
		return ""
	}
	return ", " + strings.Join(parts, ", ")
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// cleanRefusalText makes platform text safe for a one-line message: control
// characters (C0, DEL, C1), format characters (bidi overrides, zero-width
// characters) and line and paragraph separators become spaces, runs of spaces
// collapse, and the result is capped at maxRefusalTextRunes runes.
func cleanRefusalText(s string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' || r == ' ' {
			if !lastSpace {
				b.WriteByte(' ')
			}
			lastSpace = true
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	out := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(out) > maxRefusalTextRunes {
		runes := []rune(out)
		out = string(runes[:maxRefusalTextRunes]) + "…"
	}
	return out
}

// denyReason renders a deny's reasons for the JSON-RPC message: every reason,
// in the platform's order, joined with "; ", cleaned and capped like refusal
// text. The machine code the platform sends first (e.g. unknown_constraint)
// stays first, so a script matching on it still matches; the sentence after it
// is what a person needs to read. data.reasons keeps them verbatim.
func denyReason(reasons []string, fallback string) string {
	var kept []string
	for _, r := range reasons {
		if r = cleanRefusalText(r); r != "" {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		return fallback
	}
	return cleanRefusalText(strings.Join(kept, "; "))
}
