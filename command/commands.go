package command

import (
	"github.com/dihedron/dart/command/version"
)

// Commands is the set of root command groups.
type Commands struct {
	// Version prints dart version information and exits.
	Version version.Version `command:"version" alias:"v" description:"Show the command version and exit."`
}
