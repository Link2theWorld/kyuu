package decoyinference

import (
	"io"
	"log"
)

// discardLog drops net/http connection errors: they can quote bytes sent by the client.
var discardLog = log.New(io.Discard, "", 0)
