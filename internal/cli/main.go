// Package cli implements the msgdb-dump command.
package cli

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kitsch-9527/msgdb-dump/dump"
)

// Main runs the command using the process arguments and standard streams.
func Main() {
	exeDir, _ := filepath.Abs(filepath.Dir(os.Args[0]))
	outDir := flag.String("out-dir", exeDir, "output directory (default: executable directory)")
	lang := flag.String("lang", "1033,2052", "comma-separated list of LCIDs (e.g. 1033,2052)")
	providers := flag.String("providers", "", "comma-separated glob patterns to filter providers (empty=all)")
	withWELM := flag.String("with-welm", "", "path to schema v7 WELM seed database")
	update := flag.Bool("update", false, "compatibility option (output is always rebuilt)")
	importDLL := flag.String("import-dll", "", "scan supplemental PE files (not persisted as v9 variants)")
	flag.Parse()

	if *outDir == "" {
		*outDir = exeDir
	}
	fmt.Printf("[info] output directory: %s\n", *outDir)

	args := &dump.DumpArgs{
		OutDir:    *outDir,
		Lang:      *lang,
		Providers: *providers,
		WithWELM:  *withWELM,
		Update:    *update,
		ImportDLL: *importDLL,
	}

	if err := dump.RunDump(args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
