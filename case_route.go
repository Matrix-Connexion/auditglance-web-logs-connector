package main

import (
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxVisibleQueryKeys = 16
	maxCaseQueryPairs   = 4
	maxCaseValueRunes   = 64
)

type caseRouteDetails struct {
	IDs   bool `json:"ids"`
	Query bool `json:"query"`
}

func (options *caseRouteDetails) flags() caseRouteDetails {
	if options == nil {
		return caseRouteDetails{}
	}
	return *options
}

func (options *caseRouteDetails) UnmarshalJSON(data []byte) error {
	var flags struct {
		IDs   *bool `json:"ids"`
		Query *bool `json:"query"`
	}
	if err := strictJSON(data, &flags); err != nil || flags.IDs == nil || flags.Query == nil {
		return errors.New("case route details require boolean ids and query options")
	}
	options.IDs, options.Query = *flags.IDs, *flags.Query
	return nil
}

type caseQueryPair struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type caseRouteExample struct {
	Template string          `json:"template"`
	Path     string          `json:"path,omitempty"`
	Query    []caseQueryPair `json:"query,omitempty"`
}

// A continued manual search may lose an option while its snapshot is alive.
// Filter this freshly decoded snapshot before its rows are sent to the API.
func (options caseRouteDetails) restrict(example *caseRouteExample) *caseRouteExample {
	if example == nil || (!options.IDs && !options.Query) {
		return nil
	}
	if !options.IDs {
		example.Path = ""
	}
	if !options.Query {
		example.Query = nil
	} else if !options.IDs {
		example.Query = slices.DeleteFunc(example.Query, func(pair caseQueryPair) bool { return caseIDQueryKey(pair.Key) })
	}
	if example.Path == "" && len(example.Query) == 0 {
		return nil
	}
	return example
}

var (
	caseQueryKey        = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)
	caseCredentialKey   = regexp.MustCompile(`auth|token|key|signature|session|sessid|cookie|secret|passw|passphrase|passcode|pwd|credential|bearer|csrf|xsrf|ticket|assertion|nonce|hmac|jwt|codeverifier|codechallenge|(?:onetime|verification|security|access|otp|pin)code|^(?:sig|code|otp|pin|sid|sas|pass)$`)
	caseCredentialPart  = regexp.MustCompile(`(?i)(?:^|[-_])(?:sig|sid|otp|pin|sas)(?:$|[-_])`)
	caseCamelCredential = regexp.MustCompile(`(?:Sig|SIG|Sid|SID|Otp|OTP|Pin|PIN)(?:$|[-_]|[A-Z])`)
	caseKeySeparators   = strings.NewReplacer("-", "", "_", "")
	caseTokenSeparators = strings.NewReplacer("-", "_", "~", "_", "+", "_")
	caseIDComponent     = regexp.MustCompile(`(?i)(?:^|[-_])(?:id|uid|uuid|guid|ulid|identifier)s?(?:$|[-_])`)
	caseCamelID         = regexp.MustCompile(`(?:Id|ID|Uid|UID|Uuid|UUID|Guid|GUID|Ulid|ULID|Identifier)(?:s|S)?(?:$|[-_]|[A-Z])|^(?:id|uid|uuid|guid|ulid|identifier)s?[A-Z]`)
	caseJoinedID        = regexp.MustCompile(`(?i)^(?:user|account|customer|order|item|tenant|client|request|trace|project|product|record|site|source|event|post|device|object|case|org|organization|role)ids?$`)
	caseQueryValue      = regexp.MustCompile(`^[\p{L}\p{N} ,._~+:\-]+$`)
	caseCredentialText  = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+|\b(?:gh[pousr]_|github_pat_|glpat-|xox[baprs]-|(?:sk|rk|pk)[_-]|AIza)[a-z0-9_-]{6,}|\b(?:AKIA|ASIA)[a-z0-9]{16}|\beyj[a-z0-9_-]{5,}\.[a-z0-9_-]+\.[a-z0-9_-]*`)
	caseAssignment      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_-]*\s*:`)
	caseOpaqueToken     = regexp.MustCompile(`[A-Za-z0-9_+~-]{32,}`)
	caseHexSecret       = regexp.MustCompile(`(?i)^[0-9a-f]{32,}$`)
	caseSensitivePart   = regexp.MustCompile(`(?i)^(?:auth[-_]?tokens?|access[-_]?tokens?|refresh[-_]?tokens?|api[-_]?keys?|passwords?|passwd|passphrases?|passcodes?|credentials?|sessions?|signatures?|cookies?|jwt|ticket|keys?)$`)
)

func credentialQueryName(key string) bool {
	return caseCredentialKey.MatchString(caseKeySeparators.Replace(strings.ToLower(key))) ||
		caseCredentialPart.MatchString(key) || caseCamelCredential.MatchString(key)
}

func validVisibleQueryKey(key string) bool {
	return caseQueryKey.MatchString(key) && !credentialQueryName(key)
}

func (scope V2Scope) validateVisibleQueryKeys() error {
	if len(scope.VisibleQueryKeys) == 0 {
		return nil
	}
	if scope.Kind != "site" || len(scope.VisibleQueryKeys) > maxVisibleQueryKeys {
		return errors.New("visibleQueryKeys permits up to 16 names on a site scope")
	}
	for i, key := range scope.VisibleQueryKeys {
		if !validVisibleQueryKey(key) || slices.Contains(scope.VisibleQueryKeys[:i], key) {
			return errors.New("visibleQueryKeys requires unique non-credential parameter names of 1 to 32 characters")
		}
	}
	return nil
}

func caseIDQueryKey(key string) bool {
	return caseIDComponent.MatchString(key) || caseCamelID.MatchString(key) || caseJoinedID.MatchString(key)
}

func safeCaseQueryValue(value string) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maxCaseValueRunes ||
		value != strings.TrimSpace(value) || !caseQueryValue.MatchString(value) || caseCredentialText.MatchString(value) {
		return false
	}
	for _, name := range caseAssignment.FindAllString(value, -1) {
		name = strings.TrimSpace(strings.TrimSuffix(name, ":"))
		if credentialQueryName(name) {
			return false
		}
	}
	for _, token := range caseOpaqueToken.FindAllString(value, -1) {
		if idPattern.MatchString(strings.ToLower(token)) {
			continue
		}
		if caseHexSecret.MatchString(token) || looksLikeRawSecret(caseTokenSeparators.Replace(token)) {
			return false
		}
	}
	return true
}

// Only requested fields in the site's allowlist are decoded. The raw query
// stays in the current record and is never attached to a row or snapshot.
func (options caseRouteDetails) queryPairs(raw string, allowed []string) []caseQueryPair {
	if !options.Query || len(allowed) == 0 || raw == "" {
		return nil
	}
	values := make(map[string]string)
	for field := range strings.SplitSeq(raw, "&") {
		name, encoded, found := strings.Cut(field, "=")
		if !found || len(name) > 32*3 || len(encoded) > maxCaseValueRunes*utf8.UTFMax*3 {
			continue
		}
		key, err := url.QueryUnescape(name)
		if err != nil || !slices.Contains(allowed, key) || values[key] != "" || !validVisibleQueryKey(key) || (!options.IDs && caseIDQueryKey(key)) {
			continue
		}
		value, err := url.QueryUnescape(encoded)
		if err == nil && safeCaseQueryValue(value) {
			values[key] = strings.Clone(value)
		}
	}
	var pairs []caseQueryPair
	for _, key := range allowed {
		if value, ok := values[key]; ok {
			pairs = append(pairs, caseQueryPair{Key: key, Value: value})
			if len(pairs) == maxCaseQueryPairs {
				break
			}
		}
	}
	return pairs
}

// The existing parser and the selected scope's path policy have both
// approved the path before this point. A known credential with a file suffix
// can still have a grouped label, but must never provide a concrete example.
func (options caseRouteDetails) example(approved, rawQuery string, allowed []string) *caseRouteExample {
	if approved == "" || (!options.IDs && (!options.Query || len(allowed) == 0 || rawQuery == "")) {
		return nil
	}
	decoded, err := url.PathUnescape(approved)
	if err != nil {
		return nil
	}
	segments := strings.Split(decoded, "/")
	for i, segment := range segments {
		base, _ := trafficSegmentParts(segment)
		if caseCredentialText.MatchString(segment) || credentialToken.MatchString(base) || looksLikeRawSecret(base) ||
			(caseSensitivePart.MatchString(segment) && i+1 < len(segments) && segments[i+1] != "") {
			return nil
		}
	}
	template := trafficPathLabel(approved)
	if template == "" {
		return nil
	}
	example := caseRouteExample{Template: template, Query: options.queryPairs(rawQuery, allowed)}
	if options.IDs && approved != template && strings.Contains(template, "/:id") {
		example.Path = strings.Clone(approved)
	}
	if example.Path == "" && len(example.Query) == 0 {
		return nil
	}
	return &example
}
