package main

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"
)

const nginxCombined = `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
const apacheCombined = `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"`

func discoverNginx(reader *discoveryConfigReader, config, base string, dockerDefaults discoveryMapper) ([]discoveryRawSite, error) {
	directives, err := reader.blocks(config, path.Dir(config), 0)
	if err != nil {
		return nil, err
	}
	formats := map[string]string{"combined": "nginx-access"}
	var sites []discoveryRawSite
	for _, http := range directives {
		if !directiveIs(http, "http") || !http.block {
			continue
		}
		for _, directive := range http.children {
			if !directiveIs(directive, "log_format") || len(directive.words) < 3 {
				continue
			}
			name := directive.words[1]
			format := directive.words[2:]
			if format[0] == "escape=default" {
				format = format[1:]
			}
			formats[name] = ""
			switch strings.Join(format, "") {
			case nginxCombined:
				formats[name] = "nginx-access"
			case "$server_name " + nginxCombined:
				formats[name] = "nginx-vhost-access"
			}
		}
		rootError := nginxLogs(directives, base, formats, "error_log")
		httpError := nginxLogs(http.children, base, formats, "error_log")
		if rootError == nil && httpError == nil {
			rootError = nginxDockerDefault(dockerDefaults, "/var/log/nginx/error.log", "nginx-error", "stderr")
		}
		if httpError == nil {
			httpError = rootError
		}
		httpAccess := nginxLogs(http.children, base, formats, "access_log")
		if httpAccess == nil {
			httpAccess = nginxDockerDefault(dockerDefaults, "/var/log/nginx/access.log", "nginx-access", "stdout")
		}
		for _, server := range http.children {
			if !directiveIs(server, "server") || !server.block {
				continue
			}
			var site discoveryRawSite
			for _, directive := range server.children {
				if directiveIs(directive, "server_name") && len(directive.words) > 1 {
					site.hosts = discoveryHosts(append(site.hosts, directive.words[1:]...), false)
					site.nonExact = site.nonExact || !allDiscoveryHostsExact(directive.words[1:], false)
					if len(site.match) == 0 {
						if name := discoveryName(directive.words[1]); name != "" {
							site.match = []string{name}
						}
					}
				}
			}
			if site.nonExact {
				site.match = nil
				site.diagnostics = append(site.diagnostics, "A wildcard or dynamic server name limits this site's automatic hostname scope.")
			}
			site.logs = append(parentDiscoveryLogs(nginxLogs(server.children, base, formats, "access_log"), httpAccess), parentDiscoveryLogs(nginxLogs(server.children, base, formats, "error_log"), httpError)...)
			for _, child := range server.children {
				if child.block {
					site.logs = append(site.logs, nginxNestedLogs(child.children, base, formats)...)
				}
			}
			if len(site.logs) == 0 {
				site.diagnostics = []string{"No explicit file log was found for this site. Verify server defaults manually."}
			}
			sites = append(sites, site)
		}
		if len(httpError) > 0 || len(rootError) > 0 {
			sites = append(sites, discoveryRawSite{logs: append(parentDiscoveryLogs(nil, rootError), parentDiscoveryLogs(nil, httpError)...)})
		}
		if len(sites) == 0 && len(httpAccess) > 0 {
			sites = append(sites, discoveryRawSite{logs: parentDiscoveryLogs(nil, httpAccess)})
		}
	}
	return sites, nil
}

func nginxDockerDefault(mapper discoveryMapper, filename, format, expectedStream string) []discoveryRawLog {
	if mapper == nil {
		return nil
	}
	// Standard Nginx images link these implicit files to Docker's stdout and stderr.
	// Offer a default only when the host mapper verifies that channel and its log file.
	mapped, err := mapper(filename)
	_, envelope, stream := decodeDockerJSONTarget(mapped)
	if err != nil || envelope != "docker-json" || stream != expectedStream {
		return nil
	}
	return []discoveryRawLog{{path: filename, format: format, stdStream: stream}}
}

func directiveIs(directive discoveryDirective, name string) bool {
	return len(directive.words) > 0 && directive.words[0] == name
}

func parentDiscoveryLogs(own, parent []discoveryRawLog) []discoveryRawLog {
	if own != nil {
		return append([]discoveryRawLog{}, own...)
	}
	inherited := append([]discoveryRawLog{}, parent...)
	for i := range inherited {
		inherited[i].global = true
	}
	return inherited
}

func nginxLogs(directives []discoveryDirective, base string, formats map[string]string, kind string) []discoveryRawLog {
	var output []discoveryRawLog
	for _, directive := range directives {
		if !directiveIs(directive, kind) || len(directive.words) < 2 || directive.block {
			continue
		}
		file := directive.words[1]
		if file == "off" {
			if output == nil {
				output = []discoveryRawLog{}
			}
			continue
		}
		format := "nginx-error"
		if kind == "access_log" {
			format = "nginx-access"
			if len(directive.words) > 2 {
				format = formats[directive.words[2]]
			}
		}
		log := discoveryFileLog(base, file, format, format == "nginx-vhost-access")
		for _, arg := range directive.words[2:] {
			if arg == "gzip" || strings.HasPrefix(arg, "gzip=") {
				log.diagnostic = "Compressed active logs need manual setup."
			}
		}
		output = append(output, log)
	}
	return output
}

func nginxNestedLogs(directives []discoveryDirective, base string, formats map[string]string) []discoveryRawLog {
	logs := append(nginxLogs(directives, base, formats, "access_log"), nginxLogs(directives, base, formats, "error_log")...)
	for i := range logs {
		logs[i].diagnostic = "A location or conditional directive assigns this log. Review its coverage manually."
	}
	for _, directive := range directives {
		if directive.block {
			logs = append(logs, nginxNestedLogs(directive.children, base, formats)...)
		}
	}
	return logs
}

func discoverCaddy(reader *discoveryConfigReader, config, base string) ([]discoveryRawSite, error) {
	directives, err := reader.blocks(config, base, 0)
	if err != nil {
		return nil, err
	}
	if len(directives) > 0 && !directives[0].block && len(discoveryHosts(directives[0].words, true)) > 0 {
		directives = []discoveryDirective{{words: directives[0].words, block: true, children: directives[1:]}}
	}
	var sites []discoveryRawSite
	for _, directive := range directives {
		if !directive.block {
			return nil, errDiscoveryConfig
		}
		if len(directive.words) == 0 {
			logs := caddyLogs(directive.children, base, "caddy-error")
			for i := range logs {
				logs[i].global = true
			}
			if len(logs) > 0 {
				sites = append(sites, discoveryRawSite{logs: logs})
			}
			continue
		}
		if strings.HasPrefix(directive.words[0], "(") {
			continue
		}
		hosts := discoveryHosts(directive.words, true)
		logs := caddyLogs(directive.children, base, "caddy-access")
		site := discoveryRawSite{hosts: hosts, match: hosts, logs: logs, nonExact: !allDiscoveryHostsExact(directive.words, true)}
		if len(logs) == 0 {
			site.diagnostics = []string{"No access log directive was found for this site."}
		}
		if len(hosts) == 0 {
			site.diagnostics = append(site.diagnostics, "This site has no exact hostname. Use installation-wide or manual setup.")
		}
		sites = append(sites, site)
	}
	return sites, nil
}

func caddyLogs(directives []discoveryDirective, base, format string) []discoveryRawLog {
	var logs []discoveryRawLog
	for _, directive := range directives {
		if !directiveIs(directive, "log") {
			continue
		}
		var destination string
		fileOutput, validFormat, filtered := false, true, false
		for _, setting := range directive.children {
			switch {
			case directiveIs(setting, "output") && len(setting.words) == 3 && setting.words[1] == "file":
				fileOutput = true
				destination = setting.words[2]
			case directiveIs(setting, "output") && len(setting.words) == 2 && (setting.words[1] == "stdout" || setting.words[1] == "stderr"):
				fileOutput = true
				destination = setting.words[1]
			case directiveIs(setting, "format"):
				validFormat = len(setting.words) == 2 && setting.words[1] == "json" && !setting.block
			case directiveIs(setting, "include") || directiveIs(setting, "exclude") || directiveIs(setting, "hostnames") || directiveIs(setting, "no_hostname"):
				filtered = true
			}
		}
		if !fileOutput {
			logs = append(logs, discoveryRawLog{diagnostic: "Caddy uses a non-file writer for this stream."})
			continue
		}
		log := discoveryFileLog(base, destination, format, format == "caddy-access")
		if !validFormat || filtered {
			log.diagnostic = "The Caddy log encoder or routing is customized. Verify its site scope and format manually."
		}
		logs = append(logs, log)
	}
	return logs
}

var discoveryApacheVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

type discoveryApacheReader struct {
	reader    *discoveryConfigReader
	base      string
	variables map[string]string
	formats   map[string]string
}

func discoverApache(reader *discoveryConfigReader, config, base string) ([]discoveryRawSite, error) {
	apache := discoveryApacheReader{reader: reader, base: base, variables: map[string]string{}, formats: map[string]string{}}
	if base == "/etc/apache2" {
		data, _ := reader.read("/etc/apache2/envvars")
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
			name, value, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(name) == "APACHE_LOG_DIR" {
				value = strings.Trim(strings.TrimSpace(value), "\"'")
				if cleanAbsolutePath(value) && !strings.ContainsAny(value, ";|`$") {
					apache.variables["APACHE_LOG_DIR"] = value
				}
				// The stock Debian envvars uses a service-name suffix. Only its default service has an empty suffix.
				if value == "/var/log/apache2$SUFFIX" && config == "/etc/apache2/apache2.conf" {
					apache.variables["APACHE_LOG_DIR"] = "/var/log/apache2"
				}
			}
		}
	}
	directives, err := apache.load(config, 0)
	if err != nil {
		return nil, err
	}
	for _, directive := range directives {
		if directiveIs(directive, "logformat") && len(directive.words) == 3 {
			apache.formats[directive.words[2]] = apacheFormat(directive.words[1])
		}
	}
	var sites []discoveryRawSite
	mainLogs := apache.logs(directives)
	for _, directive := range directives {
		if !directiveIs(directive, "virtualhost") {
			continue
		}
		var site discoveryRawSite
		var names []string
		for _, setting := range directive.children {
			if len(setting.words) < 2 {
				continue
			}
			if directiveIs(setting, "servername") && len(setting.words) == 2 {
				if name := discoveryAddress(setting.words[1]); name != "" {
					site.match = []string{name}
				} else {
					site.nonExact = true
				}
			}
			if directiveIs(setting, "serveralias") {
				names = append(names, setting.words[1:]...)
			}
		}
		site.hosts = discoveryHosts(append(append([]string{}, site.match...), names...), false)
		if site.nonExact || !allDiscoveryHostsExact(names, false) {
			site.nonExact = true
			site.match = nil
			site.diagnostics = append(site.diagnostics, "A wildcard or dynamic Apache host alias limits this site's automatic hostname scope.")
		}
		site.logs = apache.logs(directive.children)
		// CustomLog and ErrorLog inherit independently, and a global error stream also contains server lifecycle messages.
		for _, parent := range mainLogs {
			if parent.format == "apache-error" && apache.hasLogs(directive.children, "errorlog") {
				continue
			}
			if parent.format != "apache-error" && (apache.hasLogs(directive.children, "customlog") || apache.hasLogs(directive.children, "transferlog")) {
				continue
			}
			parent.global = true
			site.logs = append(site.logs, parent)
		}
		if len(site.logs) == 0 {
			site.diagnostics = []string{"No explicit file log was found for this virtual host."}
		}
		sites = append(sites, site)
	}
	for i := range mainLogs {
		mainLogs[i].global = true
	}
	if len(mainLogs) > 0 {
		sites = append(sites, discoveryRawSite{logs: mainLogs})
	}
	return sites, nil
}

func (apache *discoveryApacheReader) resolve(value string) string {
	return discoveryApacheVariable.ReplaceAllStringFunc(value, func(variable string) string {
		if known, ok := apache.variables[variable[2:len(variable)-1]]; ok {
			return known
		}
		return variable
	})
}

func (apache *discoveryApacheReader) hasLogs(directives []discoveryDirective, name string) bool {
	for _, directive := range directives {
		if directiveIs(directive, name) {
			return true
		}
	}
	return false
}

func (apache *discoveryApacheReader) load(config string, depth int) ([]discoveryDirective, error) {
	if depth > 12 || apache.reader.active[config] {
		return nil, errDiscoveryConfig
	}
	apache.reader.active[config] = true
	defer delete(apache.reader.active, config)
	data, err := apache.reader.read(config)
	if err != nil {
		return nil, err
	}
	tokens := discoveryLex(string(data), "apache")
	var lines [][]string
	var line []string
	for _, token := range append(tokens, "\n") {
		if token == "\n" {
			if len(line) > 0 {
				lines = append(lines, line)
				line = nil
			}
		} else {
			line = append(line, token)
		}
	}
	index := 0
	directives, err := apacheBlocks(lines, &index, "", 0)
	if err != nil {
		return nil, err
	}
	return apache.expand(directives, depth)
}

func apacheBlocks(lines [][]string, index *int, close string, depth int) ([]discoveryDirective, error) {
	if depth > 40 {
		return nil, errDiscoveryConfig
	}
	var output []discoveryDirective
	for *index < len(lines) {
		line := lines[*index]
		*index++
		word := strings.ToLower(line[0])
		if strings.HasPrefix(word, "</") {
			if strings.TrimSuffix(word[2:], ">") != close {
				return nil, errDiscoveryConfig
			}
			return output, nil
		}
		if strings.HasPrefix(word, "<") {
			word = strings.TrimSuffix(word[1:], ">")
			line[0] = word
			if len(line) > 1 {
				line[len(line)-1] = strings.TrimSuffix(line[len(line)-1], ">")
			}
			children, err := apacheBlocks(lines, index, word, depth+1)
			if err != nil {
				return nil, err
			}
			output = append(output, discoveryDirective{words: line, children: children, block: true})
			continue
		}
		line[0] = word
		output = append(output, discoveryDirective{words: line})
	}
	if close != "" {
		return nil, errDiscoveryConfig
	}
	return output, nil
}

func (apache *discoveryApacheReader) expand(directives []discoveryDirective, depth int) ([]discoveryDirective, error) {
	var output []discoveryDirective
	for _, directive := range directives {
		words := directive.words
		switch words[0] {
		case "define":
			if len(words) == 3 && discoveryID.MatchString(words[1]) && discoveryAbsolute(apache.base, words[2]) != "" {
				apache.variables[words[1]] = words[2]
			}
		case "serverroot":
			if len(words) != 2 {
				return nil, errDiscoveryConfig
			}
			base := discoveryAbsolute(apache.base, apache.resolve(words[1]))
			if base == "" {
				return nil, errDiscoveryConfig
			}
			apache.base = base
		case "include", "includeoptional":
			if len(words) != 2 {
				return nil, errDiscoveryConfig
			}
			files, err := apache.reader.includes(apache.base, apache.resolve(words[1]))
			if words[0] == "includeoptional" && errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			for _, file := range files {
				part, err := apache.load(file, depth+1)
				if words[0] == "includeoptional" && errors.Is(err, fs.ErrNotExist) {
					continue
				}
				if err != nil {
					return nil, err
				}
				output = append(output, part...)
			}
		case "virtualhost":
			children, err := apache.expand(directive.children, depth+1)
			if err != nil {
				return nil, err
			}
			directive.children = children
			output = append(output, directive)
		case "ifmodule", "ifdefine", "if", "ifversion":
			kind := ""
			if len(words) > 1 {
				kind = words[1]
			}
			if words[0] == "ifmodule" && (kind == "log_config_module" || kind == "mod_log_config.c") {
				children, err := apache.expand(directive.children, depth+1)
				if err != nil {
					return nil, err
				}
				output = append(output, children...)
			} else if apacheConditionalLogs(directive.children) {
				return nil, errDiscoveryConfig
			}
		default:
			output = append(output, directive)
		}
	}
	return output, nil
}

func apacheConditionalLogs(directives []discoveryDirective) bool {
	for _, directive := range directives {
		switch directive.words[0] {
		case "include", "includeoptional", "customlog", "transferlog", "errorlog", "globallog", "virtualhost", "logformat", "serverroot":
			return true
		}
		if apacheConditionalLogs(directive.children) {
			return true
		}
	}
	return false
}

func apacheFormat(format string) string {
	format = strings.Replace(format, "%a ", "%h ", 1)
	switch format {
	case apacheCombined:
		return "apache-access"
	case "%v:%p " + apacheCombined, "%v " + apacheCombined:
		return "apache-vhost-access"
	}
	return ""
}

func (apache *discoveryApacheReader) logs(directives []discoveryDirective) []discoveryRawLog {
	var output []discoveryRawLog
	for _, directive := range directives {
		words := directive.words
		if len(words) < 2 || directive.block {
			continue
		}
		file := apache.resolve(words[1])
		switch words[0] {
		case "errorlog":
			stream := discoveryFileLog(apache.base, file, "apache-error", false)
			if apache.hasLogs(directives, "errorlogformat") {
				stream.diagnostic = "Apache uses a custom error log format. Verify the stream manually."
			}
			output = append(output, stream)
		case "customlog", "globallog", "transferlog":
			format := ""
			if len(words) > 2 {
				format = apache.formats[words[2]]
				if format == "" {
					format = apacheFormat(words[2])
				}
			}
			stream := discoveryFileLog(apache.base, file, format, format == "apache-vhost-access")
			stream.global = words[0] == "globallog"
			output = append(output, stream)
		}
	}
	return output
}
