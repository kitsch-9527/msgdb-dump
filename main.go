package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/kitsch-9527/msgdb-dump/dump"
)

func main() {
	outDir := flag.String("out-dir", "", "output directory (required)")
	lang := flag.String("lang", "1033", "comma-separated list of LCIDs (e.g. 1033,2052)")
	providers := flag.String("providers", "", "comma-separated glob patterns to filter providers (empty=all)")
	splitDLLs := flag.Bool("split-dlls", false, "write per-DLL databases in dlldb/ subdirectory")
	withWELM := flag.String("with-welm", "", "path to WELM seed database for import")
	update := flag.Bool("update", false, "update existing database (re-run extraction)")
	flag.Parse()

	if *outDir == "" {
		fmt.Fprintln(os.Stderr, "[error] --out-dir is required")
		flag.Usage()
		os.Exit(1)
	}

	args := &dump.DumpArgs{
		OutDir:    *outDir,
		Lang:      *lang,
		Providers: *providers,
		SplitDLLs: *splitDLLs,
		WithWELM:  *withWELM,
		Update:    *update,
	}

	if err := dump.RunDump(args); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
