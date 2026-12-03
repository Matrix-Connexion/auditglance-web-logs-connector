package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	discoveryConfigBytes      = 256 << 10
	discoveryTotalConfigBytes = 2 << 20
	discoveryMaxIncludes      = 96
	discoveryMaxSites         = 128
)

var errDiscoveryConfig = errors.New("unsupported or unreadable web server configuration")
var discoveryDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

type discoveryDirective struct {
	words    []string
	children []discoveryDirective
	block    bool
}

type discoveryConfigReader struct {
	fs           fs.FS
	server       string
	files, bytes int
	directives   int
	active       map[string]bool
	snippets     map[string][]discoveryDirective
}

func (reader *discoveryConfigReader) read(name string) ([]byte, error) {
	if !cleanAbsolutePath(name) || strings.HasPrefix(name, "/proc/") || strings.HasPrefix(name, "/dev/") || strings.HasPrefix(name, "/sys/") || reader.files >= discoveryMaxIncludes || reader.bytes >= discoveryTotalConfigBytes {
		return nil, errDiscoveryConfig
	}
	file, err := reader.fs.Open(strings.TrimPrefix(name, "/"))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > discoveryConfigBytes {
		return nil, errDiscoveryConfig
	}
	reader.files++
	data, err := io.ReadAll(io.LimitReader(file, int64(min(discoveryConfigBytes, discoveryTotalConfigBytes-reader.bytes))+1))
	if err != nil || len(data) > discoveryConfigBytes || len(data)+reader.bytes > discoveryTotalConfigBytes {
		return nil, errDiscoveryConfig
	}
	reader.bytes += len(data)
	return data, nil
}

func (reader *discoveryConfigReader) includes(base, name string) ([]string, error) {
	pattern := discoveryAbsolute(base, name)
	if pattern == "" {
		return nil, errDiscoveryConfig
	}
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}, nil
	}
	directory, mask := path.Dir(pattern), path.Base(pattern)
	if strings.ContainsAny(directory, "*?[") {
		return nil, errDiscoveryConfig
	}
	if _, err := path.Match(mask, ""); err != nil {
		return nil, errDiscoveryConfig
	}
	folder, err := reader.fs.Open(strings.TrimPrefix(directory, "/"))
	if err != nil {
		return nil, err
	}
	defer folder.Close()
	dir, ok := folder.(fs.ReadDirFile)
	if !ok {
		return nil, errDiscoveryConfig
	}
	entries, err := dir.ReadDir(257)
	if len(entries) > 256 || (err != nil && !errors.Is(err, io.EOF)) {
		return nil, errDiscoveryConfig
	}
	var matched []string
	for _, entry := range entries {
		if ok, _ := path.Match(mask, entry.Name()); ok && !entry.IsDir() {
			matched = append(matched, path.Join(directory, entry.Name()))
		}
	}
	sort.Strings(matched)
	return matched, nil
}

// The lexer only reads words, quoted values and directive boundaries. It never expands a variable or invokes a command.
func discoveryLex(data string, mode string) []string {
	var tokens []string
	var word strings.Builder
	var quote byte
	var started bool
	flush := func() {
		if started {
			tokens = append(tokens, word.String())
			word.Reset()
			started = false
		}
	}
	lines := mode == "caddy" || mode == "apache"
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c == '\\' && i+1 < len(data) {
			next := data[i+1]
			if next == '\n' && lines {
				i++
				continue
			}
			if next == '\\' || next == '\'' || next == '"' || next == ' ' || next == '\t' {
				word.WriteByte(next)
				started = true
				i++
				continue
			}
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				word.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			started = true
		case '#':
			if mode == "words" || started {
				word.WriteByte(c)
				started = true
				continue
			}
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case ' ', '\t', '\r':
			flush()
		case '\n':
			flush()
			if lines {
				tokens = append(tokens, "\n")
			}
		case '{', '}':
			separate := mode == "nginx" || (mode == "caddy" && !started && (i+1 == len(data) || strings.ContainsRune(" \t\r\n;}", rune(data[i+1]))))
			if separate {
				flush()
				tokens = append(tokens, string(c))
			} else {
				word.WriteByte(c)
				started = true
			}
		case ';':
			if mode == "nginx" {
				flush()
				tokens = append(tokens, ";")
			} else {
				word.WriteByte(c)
				started = true
			}
		default:
			word.WriteByte(c)
			started = true
		}
	}
	if quote != 0 {
		return nil
	}
	flush()
	return tokens
}

func discoveryWords(text string) []string { return discoveryLex(text, "words") }

func discoveryBlocks(tokens []string, index *int, caddy, inner bool, depth int) ([]discoveryDirective, error) {
	if depth > 40 {
		return nil, errDiscoveryConfig
	}
	var directives []discoveryDirective
	var words []string
	line := func() {
		if len(words) > 0 {
			directives = append(directives, discoveryDirective{words: words})
			words = nil
		}
	}
	for *index < len(tokens) {
		token := tokens[*index]
		*index++
		switch token {
		case "{":
			if !caddy && len(words) == 0 {
				return nil, errDiscoveryConfig
			}
			children, err := discoveryBlocks(tokens, index, caddy, true, depth+1)
			if err != nil {
				return nil, err
			}
			directives = append(directives, discoveryDirective{words: words, children: children, block: true})
			words = nil
		case "}":
			if !inner || !caddy && len(words) > 0 {
				return nil, errDiscoveryConfig
			}
			line()
			return directives, nil
		case ";":
			line()
		case "\n":
			if !(caddy && len(words) > 0 && strings.HasSuffix(words[len(words)-1], ",")) {
				line()
			}
		default:
			words = append(words, token)
		}
	}
	if inner || !caddy && len(words) > 0 {
		return nil, errDiscoveryConfig
	}
	line()
	return directives, nil
}

func (reader *discoveryConfigReader) blocks(name, base string, depth int) ([]discoveryDirective, error) {
	if depth > 12 || reader.active[name] {
		return nil, errDiscoveryConfig
	}
	reader.active[name] = true
	defer delete(reader.active, name)
	data, err := reader.read(name)
	if err != nil {
		return nil, err
	}
	tokens := discoveryLex(string(data), reader.server)
	if len(tokens) == 0 && len(strings.TrimSpace(string(data))) > 0 && !strings.HasPrefix(strings.TrimSpace(string(data)), "#") {
		return nil, errDiscoveryConfig
	}
	index := 0
	directives, err := discoveryBlocks(tokens, &index, reader.server == "caddy", false, 0)
	if err != nil {
		return nil, err
	}
	if reader.server == "caddy" {
		base = path.Dir(name)
		for _, directive := range directives {
			if directive.block && len(directive.words) == 1 && strings.HasPrefix(directive.words[0], "(") && strings.HasSuffix(directive.words[0], ")") {
				key := strings.Trim(directive.words[0], "()")
				reader.snippets[key] = directive.children
			}
		}
	}
	return reader.expand(directives, base, depth)
}

func (reader *discoveryConfigReader) expand(directives []discoveryDirective, base string, depth int) ([]discoveryDirective, error) {
	reader.directives += len(directives)
	if depth > 40 || reader.directives > 50_000 {
		return nil, errDiscoveryConfig
	}
	var result []discoveryDirective
	for _, directive := range directives {
		if len(directive.words) > 0 && ((reader.server == "caddy" && directive.words[0] == "import") || (reader.server == "nginx" && directive.words[0] == "include")) {
			if len(directive.words) != 2 || directive.block {
				return nil, errDiscoveryConfig
			}
			name := directive.words[1]
			if snippet, ok := reader.snippets[name]; ok && reader.server == "caddy" {
				part, err := reader.expand(snippet, base, depth+1)
				if err != nil {
					return nil, err
				}
				result = append(result, part...)
				continue
			}
			files, err := reader.includes(base, name)
			if err != nil {
				return nil, err
			}
			for _, file := range files {
				part, err := reader.blocks(file, base, depth+1)
				if err != nil {
					return nil, err
				}
				result = append(result, part...)
			}
			continue
		}
		if directive.block {
			children, err := reader.expand(directive.children, base, depth+1)
			if err != nil {
				return nil, err
			}
			directive.children = children
		}
		result = append(result, directive)
	}
	return result, nil
}

type discoveryRawLog struct {
	path, format, diagnostic, stdStream string
	hostAware, global                   bool
}
type discoveryRawSite struct {
	hosts, match []string
	logs         []discoveryRawLog
	diagnostics  []string
	nonExact     bool
}

func discoveryName(raw string) string {
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if len(raw) == 0 || len(raw) > 253 || net.ParseIP(raw) != nil || !discoveryDomain.MatchString(raw) {
		return ""
	}
	return raw
}

func discoveryAddress(raw string) string {
	raw = strings.TrimSuffix(raw, ",")
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return ""
	}
	return discoveryName(parsed.Hostname())
}

func discoveryHosts(args []string, addresses bool) []string {
	var hosts []string
	for _, arg := range args {
		for _, part := range strings.Split(arg, ",") {
			var host string
			if addresses {
				host = discoveryAddress(part)
			} else {
				host = discoveryName(part)
			}
			if host != "" && !slices.Contains(hosts, host) {
				hosts = append(hosts, host)
			}
		}
	}
	return hosts
}

func allDiscoveryHostsExact(args []string, addresses bool) bool {
	for _, arg := range args {
		for _, part := range strings.Split(arg, ",") {
			if part != "" && len(discoveryHosts([]string{part}, addresses)) == 0 {
				return false
			}
		}
	}
	return true
}

func discoverConfig(install DiscoveredInstallation, filesystem fs.FS, config, base string, mapper discoveryMapper) DiscoveredInstallation {
	reader := discoveryConfigReader{fs: filesystem, server: install.Server, active: make(map[string]bool), snippets: make(map[string][]discoveryDirective)}
	var sites []discoveryRawSite
	var err error
	switch install.Server {
	case "nginx":
		var dockerDefaults discoveryMapper
		if install.Runtime == "docker" || install.Runtime == "docker-compose" {
			dockerDefaults = mapper
		}
		sites, err = discoverNginx(&reader, config, base, dockerDefaults)
	case "caddy":
		sites, err = discoverCaddy(&reader, config, base)
	case "apache":
		sites, err = discoverApache(&reader, config, base)
	}
	if err != nil || len(sites) > discoveryMaxSites {
		install.Diagnostics = append(install.Diagnostics, "The active configuration, include files, or logging directives could not be determined safely. Enter its log path manually.")
		return install
	}
	install.Sites = classifyDiscoveryLogs(sites, mapper)
	if len(install.Sites) == 0 {
		install.Diagnostics = append(install.Diagnostics, "No supported file log was found. Journal, stdout, and ambiguous logs need manual setup.")
	}
	return install
}

func stdStreamName(value string) string {
	switch value {
	case "stdout", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1", "/proc/1/fd/1":
		return "stdout"
	case "stderr", "/dev/stderr", "/dev/fd/2", "/proc/self/fd/2", "/proc/1/fd/2":
		return "stderr"
	}
	return ""
}

func discoveryFileLog(base, value, format string, hostAware bool) discoveryRawLog {
	if stream := stdStreamName(value); stream != "" {
		if format == "" {
			return discoveryRawLog{diagnostic: "This stream uses stdout or stderr with an unrecognized format. Review its format manually."}
		}
		return discoveryRawLog{path: "/dev/" + stream, format: format, hostAware: hostAware, stdStream: stream}
	}
	if strings.HasPrefix(value, "syslog") || strings.HasPrefix(value, "|") {
		return discoveryRawLog{diagnostic: "This stream uses stdout, stderr, a journal, or a pipe. Configure a readable file log to use it."}
	}
	name := discoveryAbsolute(base, value)
	if name == "" {
		return discoveryRawLog{diagnostic: "A dynamic or unresolved log path needs manual setup."}
	}
	if format == "" {
		return discoveryRawLog{path: name, diagnostic: "The log format is ambiguous or unsupported. Review its format manually."}
	}
	return discoveryRawLog{path: name, format: format, hostAware: hostAware}
}

func classifyDiscoveryLogs(raw []discoveryRawSite, mapper discoveryMapper) []DiscoveredSite {
	type usage struct {
		site int
		log  discoveryRawLog
	}
	type resolvedTarget struct {
		path, envelope, stream string
	}
	var sites []DiscoveredSite
	var files []string
	byFile := make(map[string][]usage)
	targets := make(map[string]resolvedTarget)
	ambiguous := make(map[string]bool)
	for index, site := range raw {
		name := fmt.Sprintf("Site %d", index+1)
		if len(site.hosts) > 0 {
			name = site.hosts[0]
		}
		sites = append(sites, DiscoveredSite{Name: name, Hosts: site.hosts, Diagnostics: site.diagnostics})
		for _, log := range site.logs {
			if log.diagnostic != "" {
				manual := DiscoveredLog{Scope: "manual", Diagnostic: log.diagnostic}
				if log.path != "" {
					if mapped, err := mapper(log.path); err == nil {
						physical, envelope, stream := decodeDockerJSONTarget(mapped)
						manual.fileKey = discoveryFileKey(physical) + "|" + envelope + "|" + stream
						ambiguous[manual.fileKey] = true
					}
				}
				sites[index].Logs = append(sites[index].Logs, manual)
				continue
			}
			mapped, err := mapper(log.path)
			physical, envelope, stream := decodeDockerJSONTarget(mapped)
			if err != nil || (log.stdStream != "" && envelope != "docker-json") {
				diag := "The configured destination is not an existing regular host file or a verified local Docker mount."
				if log.stdStream != "" {
					diag = "This stream uses stdout, stderr, a journal, or a pipe. Configure a readable file log to use it."
				}
				sites[index].Logs = append(sites[index].Logs, DiscoveredLog{Scope: "manual", Diagnostic: diag})
				continue
			}
			key := discoveryFileKey(physical) + "|" + envelope + "|" + stream
			target := resolvedTarget{path: physical, envelope: envelope, stream: stream}
			if _, seen := byFile[key]; !seen {
				files = append(files, key)
				targets[key] = target
			} else if targets[key] != target {
				ambiguous[key] = true
			}
			byFile[key] = append(byFile[key], usage{index, log})
		}
	}
	shared := DiscoveredSite{Name: "Installation logs"}
	for _, key := range files {
		uses := byFile[key]
		target := targets[key]
		name := target.path
		format := uses[0].log.format
		sameFormat, hostAware, global := true, true, false
		owners := make(map[int]bool)
		for _, use := range uses {
			sameFormat = sameFormat && use.log.format == format
			hostAware = hostAware && use.log.hostAware
			global = global || use.log.global
			owners[use.site] = true
		}
		if !sameFormat || ambiguous[key] {
			shared.Logs = append(shared.Logs, DiscoveredLog{Scope: "manual", Diagnostic: "One file has ambiguous or conflicting log directives. Review its scope and format manually.", fileKey: key})
			continue
		}
		if len(owners) == 1 && !global && len(raw[uses[0].site].hosts) > 0 && !raw[uses[0].site].nonExact {
			i := uses[0].site
			sites[i].Logs = append(sites[i].Logs, DiscoveredLog{Path: name, Format: format, Scope: "dedicated", Envelope: target.envelope, DockerStream: target.stream, fileKey: key})
			continue
		}
		byHost := make(map[string]int)
		if hostAware {
			for owner := range owners {
				for _, hostname := range raw[owner].match {
					byHost[hostname]++
				}
			}
			for owner := range raw {
				if !owners[owner] {
					continue
				}
				var unambiguous []string
				for _, hostname := range raw[owner].match {
					if byHost[hostname] == 1 {
						unambiguous = append(unambiguous, hostname)
					}
				}
				if len(unambiguous) > 0 {
					sites[owner].Logs = append(sites[owner].Logs, DiscoveredLog{Path: name, Format: format, Scope: "host-aware", Hostname: unambiguous[0], Hostnames: unambiguous, Envelope: target.envelope, DockerStream: target.stream, fileKey: key})
				}
			}
		}
		shared.Logs = append(shared.Logs, DiscoveredLog{Path: name, Format: format, Scope: "server-wide", Envelope: target.envelope, DockerStream: target.stream, fileKey: key})
	}
	var result []DiscoveredSite
	for _, site := range sites {
		if len(site.Logs) > 0 || len(site.Hosts) > 0 || len(site.Diagnostics) > 0 {
			result = append(result, site)
		}
	}
	if len(shared.Logs) > 0 {
		for _, log := range shared.Logs {
			if log.Scope == "server-wide" {
				shared.Diagnostics = []string{"Installation-wide streams cover all sites that write to the file. Select them only when that full scope is approved."}
				break
			}
		}
		result = append(result, shared)
	}
	return result
}
