// Command hlreg is the tooling of the Hearthloom public ember registry:
// it checks pull requests, builds the static site, and makes and uses the
// registry's keys. Run `hlreg -h` for its commands.
package main

import (
	"os"

	"github.com/metavert-io/hearthloom-embers/internal/cli"
)

func main() {
	os.Exit(cli.Main(cli.DefaultEnv(), os.Args[1:]))
}
