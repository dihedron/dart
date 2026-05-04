package command

import (
	"github.com/dihedron/dart/command/sign"
	"github.com/dihedron/dart/command/version"
)

// Commands is the set of root command groups.
type Commands struct {
	// Version prints dart version information and exits.
	Version version.Version `command:"version" alias:"v" description:"Show the command version and exit."`
	// Sign generates and signs a JSON document containing a set of custom claims using a PKCS#11 smartcard.
	Sign sign.Sign `command:"sign" alias:"s" description:"Sign a JSON document with custom claims using a smartcard."`
}
