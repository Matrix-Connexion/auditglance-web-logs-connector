package main

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

const maxTrafficPathLabel = 512

var (
	trafficIdentifier = regexp.MustCompile(`(?i)^(?:[0-9]+|[0-9a-f]{16,}|[0-7][0-9A-HJKMNP-TV-Z]{25})$`)
	trafficExtension  = regexp.MustCompile(`^\.[A-Za-z]{1,8}[0-9]{0,3}$`)
)

func trafficSegmentParts(segment string) (base, extension string) {
	extension = path.Ext(segment)
	if trafficExtension.MatchString(extension) && len(extension) < len(segment) {
		return strings.TrimSuffix(segment, extension), extension
	}
	return segment, ""
}

// The parser and scope path policy supply the approved URI before grouping.
func trafficPathLabel(approved string) string {
	if approved == "" {
		return ""
	}
	segments := strings.Split(approved, "/")
	for i, encoded := range segments {
		if encoded == "" {
			continue
		}
		segment, err := url.PathUnescape(encoded)
		if err != nil {
			return ""
		}
		base, extension := trafficSegmentParts(segment)
		if trafficIdentifier.MatchString(base) || idPattern.MatchString(strings.ToLower(base)) ||
			credentialToken.MatchString(base) || looksLikeRawSecret(base) {
			segments[i] = ":id" + extension
		} else {
			segments[i] = strings.ReplaceAll(segment, " ", "%20")
		}
	}
	label := strings.Join(segments, "/")
	if len(label) > maxTrafficPathLabel {
		return ""
	}
	return label
}

func trafficPathCategory(label string) string {
	folded := strings.ToLower(strings.TrimSuffix(label, "/"))
	for _, prefix := range []string{"/api", "/mcp", "/.well-known"} {
		if matchesPathPrefix(folded, prefix) {
			return "service"
		}
	}
	for _, prefix := range []string{"/assets", "/static", "/_next/static", "/_nuxt", "/build/assets"} {
		if matchesPathPrefix(folded, prefix) {
			return "asset"
		}
	}
	extension := path.Ext(folded)
	switch extension {
	case ".avif", ".bmp", ".cjs", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg", ".js", ".map", ".mjs",
		".mp3", ".mp4", ".ogg", ".otf", ".pdf", ".png", ".svg", ".ttf", ".wav", ".webm", ".webp", ".woff", ".woff2":
		return "asset"
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(folded, "/"), "/")
	if strings.HasPrefix(first, ".") || strings.HasPrefix(first, "_") {
		return "other"
	}
	switch first {
	case "graphql", "health", "healthz", "livez", "metrics", "ready", "readyz", "rpc", "webhooks":
		return "other"
	}
	switch extension {
	case "", ".html", ".htm":
		return "page"
	default:
		return "other"
	}
}
