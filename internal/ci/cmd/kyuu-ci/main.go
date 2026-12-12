package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Link2theWorld/kyuu/internal/ci"
	"github.com/Link2theWorld/kyuu/internal/ui"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}
	switch args[0] {
	case "gate":
		return runGate(args[1:])
	case "sbom":
		return runSBOM(args[1:])
	case "-h", "--help", "help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "kyuu-ci: unknown subcommand %q\n", args[0])
		printUsage()
		return 2
	}
}

func runGate(args []string) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	var (
		repoRoot    string
		sarifPath   string
		intelDir    string
		excludeCSV  string
		changedCSV  string
		toolVersion string
		failOnRoot  bool
		noColor     bool
	)
	fs.StringVar(&repoRoot, "repo", ".", "Repository root directory to evaluate")
	fs.StringVar(&sarifPath, "sarif", "", "Write SARIF v2.1.0 output to file path")
	fs.StringVar(&intelDir, "intel-dir", "", "Offline OSV/KEV/EPSS intel directory")
	fs.StringVar(&excludeCSV, "exclude", "demo,testdata", "Comma-separated repo-relative prefixes to exclude")
	fs.StringVar(&changedCSV, "files", "", "Optional comma-separated list of changed PR files")
	fs.StringVar(&toolVersion, "version", "0.2.0", "Tool version recorded in SARIF")
	fs.BoolVar(&failOnRoot, "fail-on-root", true, "Fail gate when container configs run as root")
	fs.BoolVar(&noColor, "no-color", false, "Emit plain text without ANSI color sequences")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := ci.GateOptions{
		RepoRoot:            repoRoot,
		IntelDir:            intelDir,
		ExcludePrefixes:     splitCSV(excludeCSV),
		IncludePaths:        splitCSV(changedCSV),
		FailOnRootContainer: failOnRoot,
		SARIFOutputPath:     sarifPath,
		ToolVersion:         toolVersion,
	}
	res, err := ci.EvaluateGate(context.Background(), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kyuu-ci gate error: %v\n", err)
		return 2
	}
	mode := ui.ColorModeAuto
	if noColor {
		mode = ui.ColorModePlain
	}
	ci.RenderTerminalReport(os.Stdout, res, mode)
	return res.ExitCode
}

func runSBOM(args []string) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	var (
		goModPath   string
		outputPath  string
		version     string
		toolVersion string
		licenseSPDX string
		moduleName  string
	)
	fs.StringVar(&goModPath, "gomod", "go.mod", "Path to go.mod")
	fs.StringVar(&outputPath, "out", "", "Output file path for CycloneDX 1.5 JSON (writes to stdout if empty)")
	fs.StringVar(&version, "version", "", "Project release version")
	fs.StringVar(&toolVersion, "tool-version", "", "KYUU generator version")
	fs.StringVar(&licenseSPDX, "license", "", "Project SPDX license identifier")
	fs.StringVar(&moduleName, "module", "", "Optional module name override")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := ci.SBOMOptions{
		GoModPath:   goModPath,
		ModuleName:  moduleName,
		Version:     version,
		ToolVersion: toolVersion,
		LicenseSPDX: licenseSPDX,
	}
	if strings.TrimSpace(outputPath) != "" {
		if _, err := ci.WriteCycloneDXSBOMFile(outputPath, opts); err != nil {
			fmt.Fprintf(os.Stderr, "kyuu-ci sbom error: %v\n", err)
			return 1
		}
		return 0
	}
	_, raw, err := ci.GenerateCycloneDXSBOM(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kyuu-ci sbom error: %v\n", err)
		return 1
	}
	_, _ = os.Stdout.Write(raw)
	return 0
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: kyuu-ci <gate|sbom> [flags]")
}
