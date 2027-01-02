package docgate

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	cliRefRelPath     = "docs/cli-reference.md"
	archDocRelPath    = "docs/architecture.md"
	spec0010RelPath   = "docs/specs/SPEC-0010-format-v3-container.md"
	goFormatRelPath   = "internal/format/format.go"
	goV3RelPath       = "internal/format/v3.go"
	goV3BoundsRelPath = "internal/format/v3_bounds.go"
	rustProdFmtRel    = "rust/crates/microfat-stub-core/src/format.rs"
	rustProdFmtV3Rel  = "rust/crates/microfat-stub-core/src/format_v3.rs"
	rustFullLibRel    = "rust/crates/microfat-stub-full/src/lib.rs"
	rootCmdName       = "microfat"
	ruleDriftCLIFlag  = "drift-cli-flag"
	ruleDriftFmtDoc   = "drift-format-doc"

	kibMultiplier   int64 = 1024
	mibMultiplier   int64 = 1024 * 1024
	gibMultiplier   int64 = 1024 * 1024 * 1024
	nsPerMS         int64 = 1_000_000
	nsPerSec        int64 = 1_000_000_000
	nsPerMin        int64 = 60 * 1_000_000_000
	hexBase               = 16
	decBase               = 10
	bitSize64             = 64
	minFlagCols           = 4
	colFlag               = 0
	colShorthand          = 1
	colDefault            = 3
	maxSectionLevel       = 4
)

var (
	goEnvConstRe     = regexp.MustCompile(`Env[A-Za-z0-9]+\s*=\s*"(MICROFAT_[A-Z0-9_]+)"`)
	cmdEnvVarRe      = regexp.MustCompile(`\b(MICROFAT_(?:PPROF_[A-Z0-9_]+|BENCH_FORTIO))\b`)
	builderEnvVarRe  = regexp.MustCompile(`\b(MICROFAT_BUILD_[A-Z0-9_]+)\b`)
	rustMetaCmdRe    = regexp.MustCompile(`b"(--microfat:[a-z0-9-]+)"`)
	goTrailerSizeRe  = regexp.MustCompile(`(?m)\bTrailerSize\s*=\s*(\d+)`)
	goFormatVer2Re   = regexp.MustCompile(`(?m)\bFormatVersion2\s*=\s*(\d+)`)
	goMagicStringRe  = regexp.MustCompile(`(?m)\bMagicString\s*=\s*"([^"]+)"`)
	goIndexMagicV2Re = regexp.MustCompile(`(?m)\bIndexMagicV2\s*=\s*"([^"]+)"`)
	rsTrailerSizeRe  = regexp.MustCompile(`TRAILER_SIZE:\s*usize\s*=\s*(\d+)`)
	rsFormatVer2Re   = regexp.MustCompile(`FORMAT_VERSION_2:\s*u16\s*=\s*(\d+)`)
	rsTrailerMagicRe = regexp.MustCompile(`TRAILER_MAGIC:[^=]+=\s*b"([^"]+)"`)
	rsIndexMagicV2Re = regexp.MustCompile(`INDEX_MAGIC_V2:[^=]+=\s*b"([^"]+)"`)
	rsMaxIndexSizeRe = regexp.MustCompile(`MAX_INDEX_SIZE:\s*u64\s*=\s*1024\s*\*\s*1024`)
	goMaxIndexSizeRe = regexp.MustCompile(`MaxIndexSize\s*=\s*1024\s*\*\s*1024`)

	rsV3MagicRe      = regexp.MustCompile(`INDEX_MAGIC_V3:\s*[^=]+=\s*b"([^"]+)"`)
	rsV3ConstRe      = regexp.MustCompile(`(?m)^pub const ([A-Z0-9_]+):\s*[^=]+=\s*([^;]+);`)
	rsV3CodecNoneRe  = regexp.MustCompile(`(?m)^\s*None\s*=\s*(\d+)`)
	rsV3CodecZstdRe  = regexp.MustCompile(`(?m)^\s*Zstd\s*=\s*(\d+)`)
	rsV3CodecLz4Re   = regexp.MustCompile(`(?m)^\s*Lz4\s*=\s*(\d+)`)
	spec0010MagicRe  = regexp.MustCompile("IndexMagicV3\\s*=\\s*\"([^\"]+)\"")
	spec0010ConstRe  = regexp.MustCompile("`([A-Z][A-Za-z0-9_]+)\\s*=\\s*([^`]+)`")
	spec0010MaskRe   = regexp.MustCompile("`V3VariantFlagsAllowedMask\\s*=\\s*(0x[0-9a-fA-F]+)`")
	spec0010CodecRe  = regexp.MustCompile("`(\\d+)\\s*=\\s*(none|zstd|lz4)`")
	spec0010MachRe   = regexp.MustCompile("`(\\d+)=(EM_NONE|EM_X86_64|EM_AARCH64)`")
	cliTableFlagRe   = regexp.MustCompile("`(--[a-z0-9-]+)`")
	cliShortFlagRe   = regexp.MustCompile("`(-[a-zA-Z0-9])`")
	cliHeadingCmdRe  = regexp.MustCompile("`(?:microfat\\s+)?([a-z][a-z0-9-]*(?:\\s+[a-z][a-z0-9-]*)?)(?:\\s+[^`]*)?`")
	flagDefaultPadRe = regexp.MustCompile(`\s*\([^)]*\)\s*$`)
)

type cliFlagDef struct {
	cmdPath    string
	name       string
	shorthand  string
	defaultVal string
}

type cliCommandAST struct {
	useExpr   string
	hidden    bool
	flags     []cliFlagDef
	subCalls  []cliSubCall
	helperAdd []string
}

type cliSubCall struct {
	funcName string
	firstArg string
}

type cliDocSection struct {
	title     string
	cmdKey    string
	body      string
	tableRows map[string]cliDocFlagRow
}

type cliDocFlagRow struct {
	shorthand  string
	defaultVal string
	hasRow     bool
}

func checkCodeDocDrift(absRoot string) ([]Finding, error) {
	var findings []Finding

	cliData, err := readRepoFile(absRoot, cliRefRelPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", cliRefRelPath, err)
	}
	cliDoc := string(cliData)

	goFormatData, err := readRepoFile(absRoot, goFormatRelPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", goFormatRelPath, err)
	}
	goFormat := string(goFormatData)

	cmdFindings, err := checkCLICommandAndFlagDrift(absRoot, cliDoc)
	if err != nil {
		return nil, err
	}
	findings = append(findings, cmdFindings...)

	metaFindings, err := checkMetaCommandDrift(absRoot, cliDoc)
	if err != nil {
		return nil, err
	}
	findings = append(findings, metaFindings...)

	envFindings, err := checkAllEnvVarDrift(absRoot, goFormat, cliDoc)
	if err != nil {
		return nil, err
	}
	findings = append(findings, envFindings...)

	archData, err := readRepoFile(absRoot, archDocRelPath)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", archDocRelPath, err)
	}
	findings = append(findings, checkArchitectureConstantDrift(goFormat, string(archData))...)

	if repoPathExists(absRoot, rustProdFmtRel) {
		rsData, rsErr := readRepoFile(absRoot, rustProdFmtRel)
		if rsErr != nil {
			return nil, rsErr
		}
		findings = append(findings, checkRustFormatDrift(rustProdFmtRel, string(rsData), goFormat)...)
	}

	v3Findings, err := checkFormatV3ConstantDrift(absRoot)
	if err != nil {
		return nil, err
	}
	findings = append(findings, v3Findings...)

	return findings, nil
}

func checkCLICommandAndFlagDrift(absRoot, cliDoc string) ([]Finding, error) {
	commands, flagsByCmd, err := parseCLICommandsFromAST(absRoot)
	if err != nil {
		return nil, err
	}

	var names []string
	for name := range commands {
		if name != rootCmdName {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var findings []Finding
	for _, cmdName := range names {
		expectedHeading := "## `" + cmdName + "`"
		expectedH3 := "### `" + cmdName + "`"
		if !strings.Contains(cliDoc, "microfat "+cmdName) &&
			!strings.Contains(cliDoc, expectedHeading) &&
			!strings.Contains(cliDoc, expectedH3) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    "drift-cli-command",
				Message: fmt.Sprintf("CLI command %q from cmd/microfat is not documented in %s", cmdName, cliRefRelPath),
			})
		}
	}

	sections := parseCLIDocSections(cliDoc)
	var cmdKeys []string
	for k := range flagsByCmd {
		cmdKeys = append(cmdKeys, k)
	}
	sort.Strings(cmdKeys)

	for _, cmdName := range cmdKeys {
		flags := flagsByCmd[cmdName]
		findings = append(findings, checkCommandFlagsAgainstDoc(cmdName, flags, sections, cliDoc)...)
	}
	findings = append(findings, checkDocFlagTablesAgainstGo(flagsByCmd, sections)...)
	return findings, nil
}

type parsedCmdASTDir struct {
	funcs    map[string]*ast.FuncDecl
	funcFile map[string]string
	topVars  []topLevelCobraVar
	consts   map[string]string
}

type topLevelCobraVar struct {
	file string
	cmd  cliCommandAST
}

func parseCLICommandsFromAST(absRoot string) (map[string]struct{}, map[string][]cliFlagDef, error) {
	parsed, err := loadAndIndexCmdASTDir(absRoot)
	if err != nil {
		return nil, nil, err
	}

	commands := make(map[string]struct{})
	flagsByCmd := make(map[string][]cliFlagDef)

	if rootFn, hasRoot := parsed.funcs["newRootCmd"]; hasRoot {
		collectCommandTreeFromFunc(rootFn, "", "", parsed.funcs, parsed.consts, commands, flagsByCmd)
	} else {
		for name, fn := range parsed.funcs {
			if strings.HasPrefix(name, "new") && strings.HasSuffix(name, "Cmd") {
				prefix := cmdFileScopePrefix(parsed.funcFile[name], "")
				collectCommandTreeFromFunc(fn, prefix, "", parsed.funcs, parsed.consts, commands, flagsByCmd)
			}
		}
	}

	for _, tv := range parsed.topVars {
		if tv.cmd.hidden {
			continue
		}
		cmdName := firstWord(tv.cmd.useExpr)
		if cmdName == "" || cmdName == rootCmdName {
			continue
		}
		commands[cmdFileScopePrefix(tv.file, cmdName)+cmdName] = struct{}{}
	}

	return commands, flagsByCmd, nil
}

func cmdFileScopePrefix(fileName, cmdName string) string {
	switch fileName {
	case "cache_subcommands.go":
		if cmdName != "cache" {
			return "cache "
		}
	case "benchmark_experiment.go":
		if cmdName != "benchmark" {
			return "benchmark "
		}
	}
	return ""
}

func loadAndIndexCmdASTDir(absRoot string) (*parsedCmdASTDir, error) {
	cmdDir := filepath.Join(absRoot, "cmd", rootCmdName)
	entries, err := os.ReadDir(cmdDir)
	if err != nil {
		return nil, fmt.Errorf("reading cmd/microfat: %w", err)
	}

	out := &parsedCmdASTDir{
		funcs:    make(map[string]*ast.FuncDecl),
		funcFile: make(map[string]string),
		consts:   loadExternalCLIConsts(absRoot),
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, readErr := readRepoFile(absRoot, "cmd/microfat/"+name)
		if readErr != nil {
			return nil, readErr
		}
		af, parseErr := parser.ParseFile(fset, name, src, 0)
		if parseErr != nil {
			return nil, fmt.Errorf("parsing cmd/microfat/%s: %w", name, parseErr)
		}
		collectFileConsts(af, out.consts)
		indexASTFileDecls(name, af, out)
	}
	return out, nil
}

func indexASTFileDecls(fileName string, af *ast.File, out *parsedCmdASTDir) {
	for _, decl := range af.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name != nil && d.Recv == nil {
				out.funcs[d.Name.Name] = d
				out.funcFile[d.Name.Name] = fileName
			}
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					if lit := unwrapCobraLit(val); lit != nil {
						out.topVars = append(out.topVars, topLevelCobraVar{
							file: fileName,
							cmd:  extractCobraCommandLit(lit, out.consts, ""),
						})
					}
				}
			}
		}
	}
}

func loadExternalCLIConsts(absRoot string) map[string]string {
	consts := map[string]string{
		"time.Millisecond": fmt.Sprintf("%d", nsPerMS),
		"time.Second":      fmt.Sprintf("%d", nsPerSec),
		"time.Minute":      fmt.Sprintf("%d", nsPerMin),
	}
	pkgDirs := map[string]string{
		"format": "internal/format",
		"codec":  "internal/codec",
		"pack":   "internal/pack",
		"sbom":   "internal/sbom",
		"eval":   "internal/eval",
		"ci":     "benchmarks/ci",
	}
	for pkgAlias, relDir := range pkgDirs {
		if !repoPathExists(absRoot, relDir) {
			continue
		}
		pkgConsts := collectPkgConsts(absRoot, relDir)
		for k, v := range pkgConsts {
			consts[pkgAlias+"."+k] = v
		}
	}
	return consts
}

func collectPkgConsts(absRoot, relDir string) map[string]string {
	out := map[string]string{
		"time.Millisecond": fmt.Sprintf("%d", nsPerMS),
		"time.Second":      fmt.Sprintf("%d", nsPerSec),
		"time.Minute":      fmt.Sprintf("%d", nsPerMin),
	}
	absDir, err := resolveWithinRoot(absRoot, relDir)
	if err != nil {
		return out
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return out
	}
	fset := token.NewFileSet()
	var parsed []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, readErr := readRepoFile(absRoot, relDir+"/"+name)
		if readErr != nil {
			continue
		}
		af, parseErr := parser.ParseFile(fset, name, src, 0)
		if parseErr != nil {
			continue
		}
		parsed = append(parsed, af)
	}
	// Two passes handle forward-referenced constants in the same package.
	for range 2 {
		for _, af := range parsed {
			collectFileConsts(af, out)
		}
	}
	return out
}

func collectFileConsts(af *ast.File, consts map[string]string) {
	for _, decl := range af.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if i < len(vs.Values) {
					if val, resolved := evalASTExpr(vs.Values[i], consts, ""); resolved {
						consts[ident.Name] = val
					}
				}
			}
		}
	}
}

func collectCommandTreeFromFunc(
	fn *ast.FuncDecl,
	prefix string,
	firstArg string,
	funcs map[string]*ast.FuncDecl,
	consts map[string]string,
	commands map[string]struct{},
	flagsByCmd map[string][]cliFlagDef,
) {
	if fn == nil || fn.Body == nil {
		return
	}
	cmdAST := analyzeCmdFunc(fn, funcs, consts, firstArg)
	if cmdAST.hidden {
		return
	}
	cmdName := firstWord(cmdAST.useExpr)
	if cmdName == "" {
		return
	}
	fullName := cmdName
	if cmdName != rootCmdName && prefix != "" {
		fullName = prefix + cmdName
	}
	commands[fullName] = struct{}{}
	for i := range cmdAST.flags {
		cmdAST.flags[i].cmdPath = fullName
	}
	flagsByCmd[fullName] = append(flagsByCmd[fullName], cmdAST.flags...)

	childPrefix := fullName + " "
	if fullName == rootCmdName {
		childPrefix = ""
	}
	for _, sc := range cmdAST.subCalls {
		if subFn, ok := funcs[sc.funcName]; ok {
			collectCommandTreeFromFunc(subFn, childPrefix, sc.firstArg, funcs, consts, commands, flagsByCmd)
		}
	}
	for _, helperName := range cmdAST.helperAdd {
		if helperFn, ok := funcs[helperName]; ok {
			collectAddedCommandsFromHelper(helperFn, childPrefix, funcs, consts, commands, flagsByCmd)
		}
	}
}

func collectAddedCommandsFromHelper(
	fn *ast.FuncDecl,
	prefix string,
	funcs map[string]*ast.FuncDecl,
	consts map[string]string,
	commands map[string]struct{},
	flagsByCmd map[string][]cliFlagDef,
) {
	if fn == nil || fn.Body == nil {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "AddCommand" {
			return true
		}
		for _, arg := range call.Args {
			if lit := unwrapCobraLit(arg); lit != nil {
				inline := extractCobraCommandLit(lit, consts, "")
				if inline.hidden {
					continue
				}
				name := firstWord(inline.useExpr)
				if name != "" {
					commands[prefix+name] = struct{}{}
				}
				continue
			}
			if subCall, ok := arg.(*ast.CallExpr); ok {
				if sc, ok := parseSubCallExpr(subCall, consts); ok {
					if subFn, exists := funcs[sc.funcName]; exists {
						collectCommandTreeFromFunc(subFn, prefix, sc.firstArg, funcs, consts, commands, flagsByCmd)
					}
				}
			}
		}
		return true
	})
}

func analyzeCmdFunc(
	fn *ast.FuncDecl,
	funcs map[string]*ast.FuncDecl,
	consts map[string]string,
	firstArg string,
) cliCommandAST {
	localConsts := make(map[string]string, len(consts)+submatchTwoGroups)
	for k, v := range consts {
		localConsts[k] = v
	}
	if firstArg != "" && fn.Type.Params != nil && len(fn.Type.Params.List) > 0 {
		for _, p := range fn.Type.Params.List[0].Names {
			localConsts[p.Name] = firstArg
		}
	}

	var out cliCommandAST
	var foundMainCmd bool

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			if fn.Name.Name == "newUpdateCmd" {
				if id, ok := node.Fun.(*ast.Ident); ok && id.Name == "newUpdateCommand" {
					if subFn, exists := funcs[id.Name]; exists {
						out = analyzeCmdFunc(subFn, funcs, localConsts, firstArg)
						foundMainCmd = true
						return false
					}
				}
			}
			inspectCmdCallExpr(node, funcs, localConsts, &out)
		case *ast.CompositeLit:
			if !foundMainCmd && isCobraCommandType(node.Type) {
				litAST := extractCobraCommandLit(node, localConsts, "")
				out.useExpr = litAST.useExpr
				out.hidden = litAST.hidden
				foundMainCmd = true
			}
		}
		return true
	})
	return out
}

func inspectCmdCallExpr(
	node *ast.CallExpr,
	funcs map[string]*ast.FuncDecl,
	localConsts map[string]string,
	out *cliCommandAST,
) {
	if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
		if sel.Sel.Name == "AddCommand" {
			for _, arg := range node.Args {
				if subCall, ok := arg.(*ast.CallExpr); ok {
					if sc, ok := parseSubCallExpr(subCall, localConsts); ok {
						out.subCalls = append(out.subCalls, sc)
					}
				}
			}
			return
		}
		if flag, ok := extractFlagFromCall(sel, node.Args, localConsts); ok {
			out.flags = append(out.flags, flag)
		}
		return
	}
	id, ok := node.Fun.(*ast.Ident)
	if !ok {
		return
	}
	if strings.HasPrefix(id.Name, "add") && strings.HasSuffix(id.Name, "Commands") {
		out.helperAdd = append(out.helperAdd, id.Name)
		return
	}
	if strings.HasPrefix(id.Name, "bind") && strings.HasSuffix(id.Name, "Flags") {
		if helperFn, exists := funcs[id.Name]; exists {
			helperAST := analyzeCmdFunc(helperFn, funcs, localConsts, "")
			out.flags = append(out.flags, helperAST.flags...)
		}
	}
}

func parseSubCallExpr(call *ast.CallExpr, consts map[string]string) (cliSubCall, bool) {
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return cliSubCall{}, false
	}
	var firstArg string
	if len(call.Args) > 0 {
		if val, resolved := evalASTExpr(call.Args[0], consts, ""); resolved {
			firstArg = val
		}
	}
	return cliSubCall{funcName: id.Name, firstArg: firstArg}, true
}

func unwrapCobraLit(expr ast.Expr) *ast.CompositeLit {
	if ue, ok := expr.(*ast.UnaryExpr); ok && ue.Op == token.AND {
		expr = ue.X
	}
	lit, ok := expr.(*ast.CompositeLit)
	if !ok || !isCobraCommandType(lit.Type) {
		return nil
	}
	return lit
}

func isCobraCommandType(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	return ok && pkgIdent.Name == "cobra" && sel.Sel.Name == "Command"
}

func extractCobraCommandLit(lit *ast.CompositeLit, consts map[string]string, fallbackUse string) cliCommandAST {
	res := cliCommandAST{useExpr: fallbackUse}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "Use":
			if val, resolved := evalASTExpr(kv.Value, consts, ""); resolved {
				res.useExpr = val
			}
		case "Hidden":
			if id, ok := kv.Value.(*ast.Ident); ok && id.Name == "true" {
				res.hidden = true
			}
		}
	}
	return res
}

func extractFlagFromCall(sel *ast.SelectorExpr, args []ast.Expr, consts map[string]string) (cliFlagDef, bool) {
	if !isFlagReceiver(sel.X) {
		return cliFlagDef{}, false
	}
	const (
		flagArgIdxName   = 0
		flagArgIdxShort  = 1
		flagArgIdxDef    = 1
		flagArgIdxDefP   = 2
		minFlagArgsNoP   = 3
		minFlagArgsWithP = 4
	)
	method := sel.Sel.Name
	hasP := strings.HasSuffix(method, "VarP") || (strings.HasSuffix(method, "P") && !strings.HasSuffix(method, "Var"))
	isVar := strings.Contains(method, "Var")

	rest := args
	if isVar {
		if len(rest) == 0 {
			return cliFlagDef{}, false
		}
		rest = rest[1:]
	}
	if hasP {
		if len(rest) < minFlagArgsWithP {
			return cliFlagDef{}, false
		}
		name, ok := evalASTExpr(rest[flagArgIdxName], consts, "")
		sh, shOK := evalASTExpr(rest[flagArgIdxShort], consts, "")
		if !ok || name == "" || !shOK {
			return cliFlagDef{}, false
		}
		defVal, _ := evalFlagDefaultExpr(method, rest[flagArgIdxDefP], consts)
		return cliFlagDef{name: name, shorthand: sh, defaultVal: defVal}, true
	}
	if len(rest) < minFlagArgsNoP {
		return cliFlagDef{}, false
	}
	name, ok := evalASTExpr(rest[flagArgIdxName], consts, "")
	if !ok || name == "" {
		return cliFlagDef{}, false
	}
	defVal, _ := evalFlagDefaultExpr(method, rest[flagArgIdxDef], consts)
	return cliFlagDef{name: name, defaultVal: defVal}, true
}

func isFlagReceiver(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			return sel.Sel.Name == "Flags" || sel.Sel.Name == "PersistentFlags"
		}
	case *ast.Ident:
		return e.Name == "flags" || e.Name == "persistentFlags"
	}
	return false
}

func evalFlagDefaultExpr(method string, expr ast.Expr, consts map[string]string) (string, bool) {
	if strings.HasPrefix(method, "Duration") {
		if raw, ok := evalInt64Expr(expr, consts); ok {
			return formatDurationNS(raw), true
		}
	}
	return evalASTExpr(expr, consts, "")
}

func formatDurationNS(ns int64) string {
	if ns == 0 {
		return "0s"
	}
	if ns%nsPerMin == 0 {
		return fmt.Sprintf("%dm", ns/nsPerMin)
	}
	if ns%nsPerSec == 0 {
		return fmt.Sprintf("%ds", ns/nsPerSec)
	}
	if ns%nsPerMS == 0 {
		return fmt.Sprintf("%dms", ns/nsPerMS)
	}
	return fmt.Sprintf("%dns", ns)
}

func evalASTExpr(expr ast.Expr, consts map[string]string, _ string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			unq, err := strconv.Unquote(e.Value)
			if err != nil {
				return strings.Trim(e.Value, `"`), true
			}
			return unq, true
		}
		if e.Kind == token.INT {
			if n, err := strconv.ParseInt(e.Value, 0, bitSize64); err == nil {
				return strconv.FormatInt(n, decBase), true
			}
		}
		return e.Value, true
	case *ast.Ident:
		if e.Name == "true" || e.Name == "false" {
			return e.Name, true
		}
		if e.Name == "nil" {
			return "[]", true
		}
		if v, ok := consts[e.Name]; ok {
			return v, true
		}
		return "", false
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok {
			if v, exists := consts[pkg.Name+"."+e.Sel.Name]; exists {
				return v, true
			}
		}
		return "", false
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			left, lok := evalASTExpr(e.X, consts, "")
			right, rok := evalASTExpr(e.Y, consts, "")
			if lok && rok {
				return left + right, true
			}
		}
		if v, ok := evalInt64Expr(e, consts); ok {
			return strconv.FormatInt(v, decBase), true
		}
		return "", false
	case *ast.CallExpr:
		return evalSpecialCallExpr(e)
	default:
		return "", false
	}
}

func evalSpecialCallExpr(call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "os" && sel.Sel.Name == "Getenv" && len(call.Args) == 1 {
		if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if v, err := strconv.Unquote(lit.Value); err == nil {
				return v, true
			}
		}
	}
	return "", false
}

func evalInt64Expr(expr ast.Expr, consts map[string]string) (int64, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			v, err := strconv.ParseInt(e.Value, 0, bitSize64)
			return v, err == nil
		}
		return 0, false
	case *ast.Ident:
		if v, ok := consts[e.Name]; ok {
			n, err := strconv.ParseInt(v, 0, bitSize64)
			return n, err == nil
		}
		return 0, false
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok {
			if v, exists := consts[pkg.Name+"."+e.Sel.Name]; exists {
				n, err := strconv.ParseInt(v, 0, bitSize64)
				return n, err == nil
			}
		}
		return 0, false
	case *ast.BinaryExpr:
		l, lok := evalInt64Expr(e.X, consts)
		r, rok := evalInt64Expr(e.Y, consts)
		if !lok || !rok {
			return 0, false
		}
		switch e.Op {
		case token.MUL:
			return l * r, true
		case token.ADD:
			return l + r, true
		case token.SUB:
			return l - r, true
		case token.OR:
			return l | r, true
		default:
			return 0, false
		}
	default:
		return 0, false
	}
}

func firstWord(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func parseCLIDocSections(cliDoc string) map[string]*cliDocSection {
	sections := make(map[string]*cliDocSection)
	lines := strings.Split(cliDoc, "\n")
	var current *cliDocSection
	var bodyLines []string
	flush := func() {
		if current == nil {
			return
		}
		current.body = strings.Join(bodyLines, "\n")
		current.tableRows = parseFlagTableRows(current.body)
		if existing, ok := sections[current.cmdKey]; ok {
			existing.body += "\n" + current.body
			for k, v := range current.tableRows {
				existing.tableRows[k] = v
			}
		} else {
			sections[current.cmdKey] = current
		}
		if current.cmdKey == "benchmark-subcommands" {
			parseBenchmarkSubcommandTable(current.body, sections)
		}
	}

	inFence := false
	for _, line := range lines {
		if fenceMarkerRe.MatchString(line) {
			inFence = !inFence
		}
		if !inFence {
			if hm := atxHeadingRe.FindStringSubmatch(line); len(hm) == submatchTwoGroups {
				level := len(hm[1])
				headingText := strings.TrimSpace(hm[2])
				if level <= maxSectionLevel {
					cmdKey := classifyCLISectionKey(headingText)
					if cmdKey != "" {
						flush()
						current = &cliDocSection{title: headingText, cmdKey: cmdKey}
						bodyLines = nil
						continue
					}
				}
			}
		}
		if current != nil {
			bodyLines = append(bodyLines, line)
		}
	}
	flush()
	return sections
}

func parseBenchmarkSubcommandTable(sectionBody string, sections map[string]*cliDocSection) {
	inSubTable := false
	for _, rawLine := range strings.Split(sectionBody, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(trimmed, "|") {
			inSubTable = false
			continue
		}
		cells := splitMarkdownTableCells(trimmed)
		if len(cells) < minFlagCols {
			inSubTable = false
			continue
		}
		if strings.EqualFold(cells[colFlag], "Subcommand") && strings.EqualFold(cells[colShorthand], "Flag") {
			inSubTable = true
			continue
		}
		if !inSubTable || strings.HasPrefix(cells[colFlag], ":") || strings.HasPrefix(cells[colFlag], "-") {
			continue
		}
		defVal := strings.TrimSpace(cells[colDefault])
		for _, subTok := range backtickTokenRe.FindAllStringSubmatch(cells[colFlag], -1) {
			cmdKey := "benchmark " + strings.TrimSpace(subTok[1])
			sec, exists := sections[cmdKey]
			if !exists {
				sec = &cliDocSection{cmdKey: cmdKey, tableRows: make(map[string]cliDocFlagRow)}
				sections[cmdKey] = sec
			}
			for _, m := range cliTableFlagRe.FindAllStringSubmatch(cells[colShorthand], -1) {
				sec.tableRows[strings.TrimPrefix(m[1], "--")] = cliDocFlagRow{
					defaultVal: defVal,
					hasRow:     true,
				}
			}
		}
	}
}

func classifyCLISectionKey(heading string) string {
	lower := strings.ToLower(heading)
	switch {
	case lower == "global flags":
		return rootCmdName
	case strings.Contains(lower, "paired server experiments"),
		strings.Contains(lower, "hosted benchmark evidence"):
		return "benchmark-subcommands"
	}
	if m := cliHeadingCmdRe.FindStringSubmatch(heading); len(m) == submatchOneGroup {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func parseFlagTableRows(sectionBody string) map[string]cliDocFlagRow {
	rows := make(map[string]cliDocFlagRow)
	lines := strings.Split(sectionBody, "\n")
	inFlagTable := false
	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(trimmed, "|") {
			inFlagTable = false
			continue
		}
		cells := splitMarkdownTableCells(trimmed)
		if len(cells) < minFlagCols {
			inFlagTable = false
			continue
		}
		if strings.EqualFold(cells[colFlag], "Flag") && strings.EqualFold(cells[colShorthand], "Shorthand") {
			inFlagTable = true
			continue
		}
		if !inFlagTable || strings.HasPrefix(cells[colFlag], ":") || strings.HasPrefix(cells[colFlag], "-") {
			continue
		}
		shorthand := parseDocShorthand(cells[colShorthand])
		defVal := strings.TrimSpace(cells[colDefault])
		for _, m := range cliTableFlagRe.FindAllStringSubmatch(cells[colFlag], -1) {
			rows[strings.TrimPrefix(m[1], "--")] = cliDocFlagRow{
				shorthand:  shorthand,
				defaultVal: defVal,
				hasRow:     true,
			}
		}
	}
	return rows
}

func parseDocShorthand(cell string) string {
	if m := cliShortFlagRe.FindStringSubmatch(cell); len(m) == submatchOneGroup {
		return strings.TrimPrefix(m[1], "-")
	}
	return ""
}

func checkCommandFlagsAgainstDoc(
	cmdName string,
	flags []cliFlagDef,
	sections map[string]*cliDocSection,
	cliDoc string,
) []Finding {
	var findings []Finding
	sec, fallbackBody := resolveCommandDocContext(cmdName, sections, cliDoc)

	for _, f := range flags {
		longFlag := "--" + f.name
		if sec != nil {
			if row, ok := sec.tableRows[f.name]; ok && row.hasRow {
				if row.shorthand != f.shorthand {
					findings = append(findings, Finding{
						Path: cliRefRelPath,
						Rule: ruleDriftCLIFlag,
						Message: fmt.Sprintf("flag %s on %q has shorthand %q in code but %q in %s",
							longFlag, cmdName, f.shorthand, row.shorthand, cliRefRelPath),
					})
				}
				if !flagDefaultsMatch(f, row.defaultVal) {
					findings = append(findings, Finding{
						Path: cliRefRelPath,
						Rule: ruleDriftCLIFlag,
						Message: fmt.Sprintf("flag %s on %q has default %q in code but %q in %s",
							longFlag, cmdName, f.defaultVal, row.defaultVal, cliRefRelPath),
					})
				}
				continue
			}
		}

		if !strings.Contains(fallbackBody, longFlag) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    ruleDriftCLIFlag,
				Message: fmt.Sprintf("flag %s on %q is not documented in %s", longFlag, cmdName, cliRefRelPath),
			})
			continue
		}
		if f.shorthand != "" && !strings.Contains(fallbackBody, "-"+f.shorthand) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    ruleDriftCLIFlag,
				Message: fmt.Sprintf("shorthand -%s for %s on %q is not documented in %s", f.shorthand, longFlag, cmdName, cliRefRelPath),
			})
		}
	}
	return findings
}

func resolveCommandDocContext(cmdName string, sections map[string]*cliDocSection, cliDoc string) (*cliDocSection, string) {
	sec := sections[cmdName]
	switch {
	case cmdName == "pgo-pack":
		var b strings.Builder
		if sec != nil {
			b.WriteString(sec.body)
		}
		if packSec := sections["pack"]; packSec != nil {
			b.WriteByte('\n')
			b.WriteString(packSec.body)
		}
		return sec, b.String()
	case strings.HasPrefix(cmdName, "benchmark "):
		var b strings.Builder
		if sec != nil {
			b.WriteString(sec.body)
		}
		if subSec := sections["benchmark-subcommands"]; subSec != nil {
			b.WriteByte('\n')
			b.WriteString(subSec.body)
		}
		if benchSec := sections["benchmark"]; benchSec != nil {
			b.WriteByte('\n')
			b.WriteString(benchSec.body)
		}
		return sec, b.String()
	case sec != nil:
		return sec, sec.body
	default:
		return nil, cliDoc
	}
}

func checkDocFlagTablesAgainstGo(flagsByCmd map[string][]cliFlagDef, sections map[string]*cliDocSection) []Finding {
	var findings []Finding
	var cmdKeys []string
	for k := range flagsByCmd {
		cmdKeys = append(cmdKeys, k)
	}
	sort.Strings(cmdKeys)

	for _, cmdName := range cmdKeys {
		sec := sections[cmdName]
		if sec == nil || len(sec.tableRows) == 0 {
			continue
		}
		defined := make(map[string]struct{}, len(flagsByCmd[cmdName]))
		for _, f := range flagsByCmd[cmdName] {
			defined[f.name] = struct{}{}
		}
		var docFlags []string
		for docFlag := range sec.tableRows {
			docFlags = append(docFlags, docFlag)
		}
		sort.Strings(docFlags)
		for _, docFlag := range docFlags {
			if cmdName == rootCmdName && docFlag == "help" {
				continue
			}
			if _, ok := defined[docFlag]; !ok {
				findings = append(findings, Finding{
					Path:    cliRefRelPath,
					Rule:    ruleDriftCLIFlag,
					Message: fmt.Sprintf("documented flag --%s on %q does not exist in cmd/microfat", docFlag, cmdName),
				})
			}
		}
	}
	return findings
}

func flagDefaultsMatch(f cliFlagDef, docDefaultRaw string) bool {
	docNorm := normalizeDocDefault(docDefaultRaw)
	goVal := f.defaultVal

	if goVal == "" && isEmptyEquivalentDocDefault(docNorm) {
		return true
	}
	if goVal == "0" && (docNorm == "0" || docNorm == "numcpu" ||
		(f.name == "prune-min-unique-blocks" && docNorm == "1") ||
		strings.HasPrefix(docNorm, "microfat_")) {
		return true
	}
	return strings.EqualFold(goVal, docNorm)
}

func isEmptyEquivalentDocDefault(docNorm string) bool {
	switch docNorm {
	case "", `""`, "*(unset)*", "*(required)*", "*(host-compatible)*", "*(host arch)*", "*(lowest tier)*", "unlimited":
		return true
	}
	return strings.HasPrefix(docNorm, "microfat_")
}

func normalizeDocDefault(raw string) string {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, "`"); ok {
		if token, _, found := strings.Cut(rest, "`"); found && strings.HasPrefix(token, "MICROFAT_") {
			return strings.ToLower(token)
		}
	}
	if strings.HasPrefix(s, "`") && strings.HasSuffix(s, "`") && len(s) >= submatchOneGroup {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) && len(s) >= submatchOneGroup {
		s = s[1 : len(s)-1]
	}
	s = flagDefaultPadRe.ReplaceAllString(s, "")
	return strings.ToLower(strings.TrimSpace(s))
}

func checkMetaCommandDrift(absRoot, cliDoc string) ([]Finding, error) {
	if !repoPathExists(absRoot, rustFullLibRel) {
		return nil, nil
	}
	data, err := readRepoFile(absRoot, rustFullLibRel)
	if err != nil {
		return nil, err
	}
	prodSrc := string(data)
	if testIdx := strings.Index(prodSrc, "\n#[cfg(test)]"); testIdx >= 0 {
		prodSrc = prodSrc[:testIdx]
	}

	seen := make(map[string]struct{})
	var cmds []string
	for _, m := range rustMetaCmdRe.FindAllStringSubmatch(prodSrc, -1) {
		cmd := m[1]
		if _, dup := seen[cmd]; dup {
			continue
		}
		seen[cmd] = struct{}{}
		cmds = append(cmds, cmd)
	}
	sort.Strings(cmds)

	var findings []Finding
	for _, cmd := range cmds {
		if !strings.Contains(cliDoc, cmd) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    "drift-meta-command",
				Message: fmt.Sprintf("meta-command %s defined in %s is undocumented in %s", cmd, rustFullLibRel, cliRefRelPath),
			})
		}
	}
	return findings, nil
}

func checkAllEnvVarDrift(absRoot, goFormat, cliDoc string) ([]Finding, error) {
	findings := checkEnvVarDrift(goFormat, cliDoc)

	extraEnvSources := []struct {
		relDir  string
		pattern *regexp.Regexp
	}{
		{relDir: "cmd/microfat", pattern: cmdEnvVarRe},
		{relDir: "internal/builder", pattern: builderEnvVarRe},
	}

	seen := make(map[string]string)
	for _, srcSpec := range extraEnvSources {
		if !repoPathExists(absRoot, srcSpec.relDir) {
			continue
		}
		absDir, err := resolveWithinRoot(absRoot, srcSpec.relDir)
		if err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			relPath := srcSpec.relDir + "/" + name
			data, readErr := readRepoFile(absRoot, relPath)
			if readErr != nil {
				return nil, readErr
			}
			for _, m := range srcSpec.pattern.FindAllStringSubmatch(string(data), -1) {
				envName := m[1]
				if _, exists := seen[envName]; !exists {
					seen[envName] = relPath
				}
			}
		}
	}

	var envNames []string
	for k := range seen {
		envNames = append(envNames, k)
	}
	sort.Strings(envNames)

	for _, envName := range envNames {
		if !strings.Contains(cliDoc, envName) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    "drift-env-var",
				Message: fmt.Sprintf("environment variable %s used in %s is undocumented in %s", envName, seen[envName], cliRefRelPath),
			})
		}
	}
	return findings, nil
}

func checkEnvVarDrift(goFormat, cliDoc string) []Finding {
	var findings []Finding
	seen := make(map[string]struct{})
	for _, m := range goEnvConstRe.FindAllStringSubmatch(goFormat, -1) {
		envName := m[1]
		if _, dup := seen[envName]; dup {
			continue
		}
		seen[envName] = struct{}{}
		if !strings.Contains(cliDoc, envName) {
			findings = append(findings, Finding{
				Path:    cliRefRelPath,
				Rule:    "drift-env-var",
				Message: fmt.Sprintf("environment variable %s defined in %s is undocumented in %s", envName, goFormatRelPath, cliRefRelPath),
			})
		}
	}
	return findings
}

func checkArchitectureConstantDrift(goFormat, archDoc string) []Finding {
	var findings []Finding
	trailerMatch := goTrailerSizeRe.FindStringSubmatch(goFormat)
	magicMatch := goMagicStringRe.FindStringSubmatch(goFormat)
	idxMagicMatch := goIndexMagicV2Re.FindStringSubmatch(goFormat)
	verMatch := goFormatVer2Re.FindStringSubmatch(goFormat)

	if len(trailerMatch) != submatchOneGroup || len(magicMatch) != submatchOneGroup ||
		len(idxMagicMatch) != submatchOneGroup || len(verMatch) != submatchOneGroup {
		return []Finding{{
			Path:    goFormatRelPath,
			Rule:    "drift-format-parse",
			Message: "failed to parse canonical Format v2 constants from Go source",
		}}
	}

	if !strings.Contains(archDoc, trailerMatch[1]+"-Byte") && !strings.Contains(archDoc, trailerMatch[1]+"-byte") {
		findings = append(findings, Finding{
			Path:    archDocRelPath,
			Rule:    ruleDriftFmtDoc,
			Message: fmt.Sprintf("TrailerSize (%s bytes) not reflected in %s", trailerMatch[1], archDocRelPath),
		})
	}
	if !strings.Contains(archDoc, magicMatch[1]) {
		findings = append(findings, Finding{
			Path:    archDocRelPath,
			Rule:    ruleDriftFmtDoc,
			Message: fmt.Sprintf("MagicString (%s) missing from %s", magicMatch[1], archDocRelPath),
		})
	}
	if !strings.Contains(archDoc, idxMagicMatch[1]) {
		findings = append(findings, Finding{
			Path:    archDocRelPath,
			Rule:    ruleDriftFmtDoc,
			Message: fmt.Sprintf("IndexMagicV2 (%s) missing from %s", idxMagicMatch[1], archDocRelPath),
		})
	}
	return findings
}

func checkRustFormatDrift(rustPath, rsFormat, goFormat string) []Finding {
	var findings []Finding
	checks := []struct {
		name  string
		goVal string
		rsVal string
	}{
		{"TRAILER_SIZE", firstSubmatch(goTrailerSizeRe, goFormat), firstSubmatch(rsTrailerSizeRe, rsFormat)},
		{"FORMAT_VERSION_2", firstSubmatch(goFormatVer2Re, goFormat), firstSubmatch(rsFormatVer2Re, rsFormat)},
		{"TRAILER_MAGIC", firstSubmatch(goMagicStringRe, goFormat), firstSubmatch(rsTrailerMagicRe, rsFormat)},
		{"INDEX_MAGIC_V2", firstSubmatch(goIndexMagicV2Re, goFormat), firstSubmatch(rsIndexMagicV2Re, rsFormat)},
	}
	for _, c := range checks {
		if c.goVal == "" || c.rsVal == "" || c.goVal != c.rsVal {
			findings = append(findings, Finding{
				Path:    rustPath,
				Rule:    "drift-rust-format",
				Message: fmt.Sprintf("Rust constant %s (%q) diverges from Go %s (%q)", c.name, c.rsVal, goFormatRelPath, c.goVal),
			})
		}
	}
	if goMaxIndexSizeRe.MatchString(goFormat) != rsMaxIndexSizeRe.MatchString(rsFormat) {
		findings = append(findings, Finding{
			Path:    rustPath,
			Rule:    "drift-rust-format",
			Message: "Rust MAX_INDEX_SIZE diverges from Go MaxIndexSize",
		})
	}
	return findings
}

func checkFormatV3ConstantDrift(absRoot string) ([]Finding, error) {
	if !repoPathExists(absRoot, goV3RelPath) || !repoPathExists(absRoot, goV3BoundsRelPath) {
		return nil, nil
	}
	goConsts := collectPkgConsts(absRoot, "internal/format")
	if goConsts["IndexMagicV3"] == "" || goConsts["FormatVersion3"] == "" {
		return []Finding{{
			Path:    goV3RelPath,
			Rule:    "drift-format-parse",
			Message: "failed to parse canonical Format v3 constants from internal/format",
		}}, nil
	}

	var findings []Finding
	if repoPathExists(absRoot, rustProdFmtV3Rel) {
		rsBytes, err := readRepoFile(absRoot, rustProdFmtV3Rel)
		if err != nil {
			return nil, err
		}
		findings = append(findings, compareGoAndRustV3Consts(goConsts, string(rsBytes))...)
	}
	if repoPathExists(absRoot, spec0010RelPath) {
		specBytes, err := readRepoFile(absRoot, spec0010RelPath)
		if err != nil {
			return nil, err
		}
		findings = append(findings, compareGoAndSpec0010Consts(goConsts, string(specBytes))...)
	}
	return findings, nil
}

func compareGoAndRustV3Consts(goConsts map[string]string, rsContent string) []Finding {
	rsConsts := parseRustV3Consts(rsContent)
	var findings []Finding

	goMagic := escapeControlBytes(goConsts["IndexMagicV3"])
	rsMagic := rsConsts["INDEX_MAGIC_V3"]
	if goMagic == "" || rsMagic == "" || !strings.EqualFold(goMagic, rsMagic) {
		findings = append(findings, Finding{
			Path:    rustProdFmtV3Rel,
			Rule:    "drift-rust-format",
			Message: fmt.Sprintf("Rust INDEX_MAGIC_V3 (%q) diverges from Go IndexMagicV3 (%q)", rsMagic, goMagic),
		})
	}

	pairs := []struct {
		goName string
		rsName string
	}{
		{"FormatVersion3", "FORMAT_VERSION_3"},
		{"V3MaxIndexSize", "V3_MAX_INDEX_SIZE"},
		{"V3MaxDictionarySize", "V3_MAX_DICTIONARY_SIZE"},
		{"V3MaxBlockRawSize", "V3_MAX_BLOCK_RAW_SIZE"},
		{"V3MaxPayloadSize", "V3_MAX_PAYLOAD_SIZE"},
		{"V3MaxBlocks", "V3_MAX_BLOCKS"},
		{"V3MaxVariants", "V3_MAX_VARIANTS"},
		{"V3MaxExtentsPerVariant", "V3_MAX_EXTENTS_PER_VARIANT"},
		{"V3FlagHasDict", "V3_FLAG_HAS_DICT"},
		{"V3VariantFlagFiltered", "V3_VARIANT_FLAG_FILTERED"},
		{"V3VariantFlagHasFsVerity", "V3_VARIANT_FLAG_FSVERITY"},
		{"V3VariantFlagsAllowedMask", "V3_VARIANT_FLAGS_ALLOWED_MASK"},
		{"V3ExtentFlagFiltered", "V3_EXTENT_FLAG_FILTERED"},
		{"V3MachineNone", "V3_MACHINE_NONE"},
		{"V3MachineX86_64", "V3_MACHINE_X86_64"},
		{"V3MachineAArch64", "V3_MACHINE_AARCH64"},
		{"V3BlockMetaWireSize", "V3_BLOCK_META_WIRE_SIZE"},
		{"V3CodecNone", "V3_CODEC_NONE"},
		{"V3CodecZstd", "V3_CODEC_ZSTD"},
		{"V3CodecLZ4", "V3_CODEC_LZ4"},
	}
	for _, p := range pairs {
		gv := goConsts[p.goName]
		rv := rsConsts[p.rsName]
		if gv == "" || rv == "" || gv != rv {
			findings = append(findings, Finding{
				Path:    rustProdFmtV3Rel,
				Rule:    "drift-rust-format",
				Message: fmt.Sprintf("Rust %s (%q) diverges from Go %s (%q)", p.rsName, rv, p.goName, gv),
			})
		}
	}
	return findings
}

func parseRustV3Consts(rsContent string) map[string]string {
	out := make(map[string]string)
	if m := rsV3MagicRe.FindStringSubmatch(rsContent); len(m) == submatchOneGroup {
		out["INDEX_MAGIC_V3"] = m[1]
	}
	if m := rsV3CodecNoneRe.FindStringSubmatch(rsContent); len(m) == submatchOneGroup {
		out["V3_CODEC_NONE"] = m[1]
	}
	if m := rsV3CodecZstdRe.FindStringSubmatch(rsContent); len(m) == submatchOneGroup {
		out["V3_CODEC_ZSTD"] = m[1]
	}
	if m := rsV3CodecLz4Re.FindStringSubmatch(rsContent); len(m) == submatchOneGroup {
		out["V3_CODEC_LZ4"] = m[1]
	}

	raw := make(map[string]string)
	for _, m := range rsV3ConstRe.FindAllStringSubmatch(rsContent, -1) {
		raw[m[1]] = strings.TrimSpace(m[2])
	}
	for range 2 {
		for k, expr := range raw {
			if n, ok := evalNumericLiteralExpr(expr, out); ok {
				out[k] = strconv.FormatInt(n, decBase)
			}
		}
	}
	return out
}

func compareGoAndSpec0010Consts(goConsts map[string]string, specContent string) []Finding {
	specConsts := parseSpec0010Consts(specContent)
	var findings []Finding

	goMagic := escapeControlBytes(goConsts["IndexMagicV3"])
	specMagic := specConsts["IndexMagicV3"]
	if specMagic == "" || specMagic != goMagic {
		findings = append(findings, Finding{
			Path:    spec0010RelPath,
			Rule:    ruleDriftFmtDoc,
			Message: fmt.Sprintf("SPEC-0010 IndexMagicV3 (%q) diverges from Go (%q)", specMagic, goMagic),
		})
	}

	for _, name := range []string{
		"FormatVersion3",
		"V3MaxIndexSize",
		"V3MaxDictionarySize",
		"V3MaxBlockRawSize",
		"V3MaxPayloadSize",
		"V3MaxBlocks",
		"V3MaxVariants",
		"V3MaxExtentsPerVariant",
		"V3FlagHasDict",
		"V3VariantFlagFiltered",
		"V3VariantFlagHasFsVerity",
		"V3VariantFlagsAllowedMask",
		"V3ExtentFlagFiltered",
		"V3CodecNone",
		"V3CodecZstd",
		"V3CodecLZ4",
		"V3MachineNone",
		"V3MachineX86_64",
		"V3MachineAArch64",
	} {
		gv := goConsts[name]
		sv := specConsts[name]
		if sv == "" || sv != gv {
			findings = append(findings, Finding{
				Path:    spec0010RelPath,
				Rule:    ruleDriftFmtDoc,
				Message: fmt.Sprintf("SPEC-0010 %s (%q) diverges from Go (%q)", name, sv, gv),
			})
		}
	}
	return findings
}

func parseSpec0010Consts(specContent string) map[string]string {
	out := make(map[string]string)
	if m := spec0010MagicRe.FindStringSubmatch(specContent); len(m) == submatchOneGroup {
		out["IndexMagicV3"] = m[1]
	}
	for _, m := range spec0010ConstRe.FindAllStringSubmatch(specContent, -1) {
		name := m[1]
		if n, ok := evalSpecNumericExpr(m[2]); ok {
			out[name] = strconv.FormatInt(n, decBase)
		}
	}
	if m := spec0010MaskRe.FindStringSubmatch(specContent); len(m) == submatchOneGroup {
		if n, ok := evalSpecNumericExpr(m[1]); ok {
			out["V3VariantFlagsAllowedMask"] = strconv.FormatInt(n, decBase)
		}
	}
	for _, m := range spec0010CodecRe.FindAllStringSubmatch(specContent, -1) {
		switch m[2] {
		case "none":
			out["V3CodecNone"] = m[1]
		case "zstd":
			out["V3CodecZstd"] = m[1]
		case "lz4":
			out["V3CodecLZ4"] = m[1]
		}
	}
	for _, m := range spec0010MachRe.FindAllStringSubmatch(specContent, -1) {
		switch m[2] {
		case "EM_NONE":
			out["V3MachineNone"] = m[1]
		case "EM_X86_64":
			out["V3MachineX86_64"] = m[1]
		case "EM_AARCH64":
			out["V3MachineAArch64"] = m[1]
		}
	}
	return out
}

func evalSpecNumericExpr(raw string) (int64, bool) {
	trimmed := strings.TrimSpace(raw)
	if fields := strings.Fields(trimmed); len(fields) == submatchOneGroup {
		base, err := strconv.ParseInt(fields[0], 0, bitSize64)
		if err == nil {
			switch fields[1] {
			case "KiB":
				return base * kibMultiplier, true
			case "MiB":
				return base * mibMultiplier, true
			case "GiB":
				return base * gibMultiplier, true
			}
		}
	}
	return evalNumericLiteralExpr(trimmed, nil)
}

func evalNumericLiteralExpr(expr string, known map[string]string) (int64, bool) {
	if strings.Contains(expr, "|") {
		var acc int64
		for part := range strings.SplitSeq(expr, "|") {
			v, ok := evalNumericLiteralExpr(part, known)
			if !ok {
				return 0, false
			}
			acc |= v
		}
		return acc, true
	}
	if strings.Contains(expr, "*") {
		prod := int64(1)
		for part := range strings.SplitSeq(expr, "*") {
			v, ok := evalNumericLiteralExpr(part, known)
			if !ok {
				return 0, false
			}
			prod *= v
		}
		return prod, true
	}
	tok := strings.TrimSpace(expr)
	if v, ok := known[tok]; ok {
		tok = v
	}
	clean := strings.ReplaceAll(tok, "_", "")
	if hexPart, ok := strings.CutPrefix(clean, "0x"); ok {
		v, err := strconv.ParseInt(hexPart, hexBase, bitSize64)
		return v, err == nil
	}
	v, err := strconv.ParseInt(clean, decBase, bitSize64)
	return v, err == nil
}

func escapeControlBytes(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c < ' ' || c > '~' {
			fmt.Fprintf(&b, `\x%02X`, c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func firstSubmatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) < submatchOneGroup {
		return ""
	}
	return m[1]
}
