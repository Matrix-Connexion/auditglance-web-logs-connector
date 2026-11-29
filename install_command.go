package main

import (
	"fmt"
	"io"
)

const hostHelp = `AuditGlance Web Logs Connector

  install --api-base HTTPS_ORIGIN --connector-base HTTPS_ORIGIN [--ca-file PEM_FILE]
  configure [--file APPROVED_JSON]
  upgrade
  uninstall [--yes]
  doctor
  export-service-journal --output-dir DIRECTORY --unit NAME.service [--unit NAME.service]
  --version

Host management commands require Linux with systemd and sudo.
`

func hostCommonCommand(args []string, output io.Writer) bool {
	if len(args) == 1 {
		switch args[0] {
		case "--version", "version":
			fmt.Fprintln(output, connectorVersion)
			return true
		case "--help", "-h", "help":
			fmt.Fprint(output, hostHelp)
			return true
		}
	}
	return false
}
