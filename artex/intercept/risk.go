package intercept

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	shsyntax "mvdan.cc/sh/v3/syntax"
)

// RiskReport is a deterministic estimate of how dangerous a pending tool call
// is. No model is involved, and it is computed when a pending row is read,
// never stored: changing the rules below re-scores every open request.
type RiskReport struct {
	Score   int      `json:"score"`   // 0..100
	Level   string   `json:"level"`   // low (<30) | medium (30..69) | high (>=70)
	Reasons []string `json:"reasons"` // one per matched signal, in table order
}

const (
	riskMediumAt = 30
	riskHighAt   = 70
	riskMax      = 100
)

func riskLevel(score int) string {
	switch {
	case score >= riskHighAt:
		return "high"
	case score >= riskMediumAt:
		return "medium"
	}
	return "low"
}

type riskSignal struct {
	reason string
	points int
	match  func(string) bool
}

func reSignal(reason string, points int, pattern string) riskSignal {
	re := regexp.MustCompile(pattern)
	return riskSignal{reason, points, re.MatchString}
}

// shellBase is the score of a shell command that matches no signal.
const shellBase = 10

// shellSignals are additive; each counts once, and reasons follow this order.
var shellSignals = []riskSignal{
	// 60 so that a destructive command alone reaches high: 10 + 60 = 70.
	reSignal("destructive command (rm -r, find -delete, rmtree, dd, mkfs, shred, truncate, DROP TABLE, DELETE FROM, shutdown)", 60,
		`(?i)\brm\s+([^;&|]*\s)?(-[a-z]*r[a-z]*|--recursive|--no-preserve-root)(\s|$)|\bfind\b[^;&|\n]*\s-delete(\s|$)|\b(?:shutil\s*\.\s*)?rmtree\s*\(|\b(?:os\s*\.\s*)?removedirs\s*\(|\bdd\s+[^;&|]*\b(if|of)=|\bmkfs\b|\bshred\b|\btruncate\b|\bdrop\s+table\b|\bdelete\s+from\b|\bshutdown\b`),
	reSignal("privilege change (sudo, su, chmod 777, setcap)", 40,
		`(^|[\s;&|(])(sudo|su)(\s|$)|\bchmod\s+(-\w+\s+)*0?777\b|\bsetcap\b`),
	reSignal("reads secrets (/etc/shadow, .ssh, .aws/credentials, .git-credentials)", 40,
		`/etc/shadow|\.ssh/|\.aws/credentials|\.git-credentials`),
	reSignal("possible exfiltration (curl upload, scp, remote rsync, nc, socat)", 40,
		`\bcurl\b[^;&|]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)(\s|=|$)|\bscp\b|\brsync\b[^;&|]*\s\S+:|\bnc\b|\bncat\b|\bsocat\b`),
	reSignal("reverse shell pattern (/dev/tcp, nc -e)", 60,
		`/dev/tcp/|\b(nc|ncat)\b[^;&|]*\s-e(\s|$)`),
	reSignal("network scanner (nmap, nuclei, sqlmap, ffuf, hydra, masscan, dalfox)", 30,
		`\b(nmap|nuclei|sqlmap|ffuf|hydra|masscan|dalfox)\b`),
	{"writes files (redirection or tee)", 15, writesFile},
}

var teeRE = regexp.MustCompile(`(?m)(^\s*|[|;&]\s*)tee\b`)

// writesFile reports an output redirection to a file, or tee. "2>&1" and
// redirections to /dev/null are not writes.
func writesFile(cmd string) bool {
	if teeRE.MatchString(cmd) {
		return true
	}
	for i := 0; i < len(cmd); i++ {
		if cmd[i] != '>' {
			continue
		}
		rest := strings.TrimLeft(strings.TrimPrefix(cmd[i+1:], ">"), " \t")
		if strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, "/dev/null") || rest == "" {
			continue
		}
		return true
	}
	return false
}

// fileBase is the score of a file write or edit; a sensitive path adds
// fileSensitive on top, which makes it high.
const (
	fileBase      = 30
	fileSensitive = 40
)

var sensitivePathRE = regexp.MustCompile(`(^|/)(\.ssh|\.aws|\.gnupg)/|^/etc/|^/root/|^/boot/|/\.git-credentials$|/\.(bashrc|bash_profile|profile|zshrc)$|/authorized_keys$|(^|/)\.env$`)

// webBase is the score of a web read; a mutating method adds webMutating.
const (
	webBase     = 10
	webMutating = 30
)

// unknownBase is the floor for MCP tools, unrecognized tools and unreadable
// input: medium, never low.
const unknownBase = 30

func isJSONObject(input json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(input, &fields) == nil && fields != nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

const opaqueTerminalDisplay = "[opaque terminal input]"

// shellSendEffective renders shell_send fields in exact executor order
// (text, submit Enter, keys, hex, paste) without inserting synthetic separators
// between adjacent fields. opaque is true when terminal-editing/navigation
// keys, non-printable control/escape bytes, or invalid hex tokens prevent
// deriving a canonical command string.
func shellSendEffective(f declaredInput) (rendered string, opaque bool) {
	var buf strings.Builder
	if f.Text != "" {
		if hasTerminalControlBytes(f.Text) {
			opaque = true
		}
		buf.WriteString(normalizeTerminalCR(f.Text))
	}
	if f.Submit {
		buf.WriteByte('\n')
	}
	for _, k := range f.Keys {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "space":
			buf.WriteByte(' ')
		case "enter", "return":
			buf.WriteByte('\n')
		case "ctrl+c", "ctrl+z":
			if buf.Len() > 0 && buf.String()[buf.Len()-1] != '\n' {
				buf.WriteByte('\n')
			}
		case "ctrl+l", "pageup", "pagedown":
			// Screen redraw/scroll does not alter the typed line.
		case "backspace", "bspace":
			buf.WriteByte(0x08)
			opaque = true
		default:
			// Editing, navigation, and ctrl+d (which leaves a nonempty
			// Readline buffer intact rather than splitting commands) are opaque.
			opaque = true
		}
	}
	if len(f.Hex) > 0 {
		decodedHex, _, hexOpaque := decodeShellHexInspect(f.Hex)
		if hexOpaque {
			opaque = true
		}
		if decodedHex != "" {
			buf.WriteString(normalizeTerminalCR(decodedHex))
		}
	}
	if f.Paste != "" {
		if hasTerminalControlBytes(f.Paste) {
			opaque = true
		}
		buf.WriteString(normalizeTerminalCR(f.Paste))
	}
	return buf.String(), opaque
}

// EffectiveCommand derives the canonical command or code string that a tool
// call executes using Go struct decoding (case-insensitive key match, last
// duplicate wins), matching how the tools themselves read their inputs.
func EffectiveCommand(tool string, input json.RawMessage) string {
	if inner, innerInput, wrapped := UnwrapExtraTool(tool, input); wrapped {
		tool, input = inner, innerInput
	}
	if !isJSONObject(input) {
		return ""
	}
	f := declaredFields(input)
	switch tool {
	case "Bash", "shell_open", "Monitor":
		return firstNonEmpty(f.Command, f.Text)
	case "py_exec":
		return f.Code
	case "shell_send":
		rendered, opaque := shellSendEffective(f)
		if opaque {
			return opaqueTerminalDisplay
		}
		return rendered
	}
	return ""
}

// ScoreRisk scores one tool call. It never panics on malformed input: input
// that is not a JSON object scores medium with a reason. Fields are decoded
// with Go struct semantics (declaredFields) so case-colliding or duplicate
// keys are scored identically to what the tool actually executes.
func ScoreRisk(tool string, input json.RawMessage) RiskReport {
	if inner, innerInput, wrapped := UnwrapExtraTool(tool, input); wrapped {
		tool, input = inner, innerInput
		if len(bytes.TrimSpace(input)) == 0 {
			input = json.RawMessage(`{}`)
		}
	}
	if !isJSONObject(input) {
		return riskReport(unknownBase, []string{"tool input is not a valid JSON object"})
	}
	f := declaredFields(input)
	switch tool {
	case "Bash", "shell_open", "Monitor":
		return scoreShell(firstNonEmpty(f.Command, f.Text), true)
	case "shell_send":
		// Evaluate each typed field independently (preserving line starts for
		// patterns such as tee) and in exact executor order without synthetic
		// separators so split tokens (e.g. text "su" + hex "do id") are scored
		// as the command the pane actually receives.
		decodedHex, editedHex, _ := decodeShellHexInspect(f.Hex)
		rendered, _ := shellSendEffective(f)
		editedRendered, _ := applyTerminalEdits(rendered)
		views := make([]string, 0, 8)
		for _, p := range []string{f.Text, decodedHex, editedHex, f.Paste, rendered, editedRendered} {
			if p == "" {
				continue
			}
			views = append(views, p)
			if norm := normalizeTerminalCR(p); norm != p {
				views = append(views, norm)
			}
		}
		return scoreShellViews(views, true)
	case "py_exec":
		// A ">" in Python is a comparison, not a redirection.
		return scoreShell(strings.ReplaceAll(f.Code, ">", "<"), false)
	case "Write", "Edit", "MultiEdit", "NotebookEdit":
		reasons := []string{"writes or edits a file"}
		score := fileBase
		if sensitivePathRE.MatchString(firstNonEmpty(f.FilePath, f.Path, f.NotebookPath)) {
			score += fileSensitive
			reasons = append(reasons, "sensitive path (system, credential or shell startup file)")
		}
		return riskReport(score, reasons)
	case "WebFetch", "web_search":
		method := strings.ToUpper(f.Method)
		switch method {
		case "POST", "PUT", "PATCH", "DELETE":
			return riskReport(webBase+webMutating, []string{"mutating HTTP method " + method})
		}
		return riskReport(webBase, []string{})
	}
	if strings.HasPrefix(tool, "mcp__") {
		return riskReport(unknownBase, []string{"MCP tool: no specific rules"})
	}
	return riskReport(unknownBase, []string{"unrecognized tool: no specific rules"})
}

const riskMaxViews = 32

// scoreShell scores a shell command with the shell signals. When parseShell is
// true, it also decodes shell quoting/escapes/brace expansions and extracts
// nested -c, eval, and stdin-fed shell payloads (up to argvMaxNestedPayloads
// deep) so quoting or wrappers cannot hide destructive, privilege, or reverse
// shell signals.
func scoreShell(cmd string, parseShell bool) RiskReport {
	return scoreShellViews([]string{cmd}, parseShell)
}

func scoreShellViews(initial []string, parseShell bool) RiskReport {
	views := make([]string, 0, len(initial)+4)
	addView := func(s string) bool {
		if s == "" || len(views) >= riskMaxViews || slices.Contains(views, s) {
			return false
		}
		views = append(views, s)
		return true
	}
	for _, s := range initial {
		addView(s)
	}
	if parseShell {
		var expandNested func(s string, depth int)
		expandNested = func(s string, depth int) {
			if depth > argvMaxNestedPayloads || len(views) >= riskMaxViews {
				return
			}
			f, hasCmd, _ := parseBashString(s)
			if !hasCmd || f == nil {
				return
			}
			for _, dec := range decodedCommandsFromAST(f) {
				addView(dec)
			}
			if depth >= argvMaxNestedPayloads {
				return
			}
			for _, nested := range extractRiskNestedShellPayloads(f) {
				if addView(nested) {
					expandNested(nested, depth+1)
				}
			}
		}
		for _, s := range initial {
			expandNested(s, 0)
		}
	}
	score, reasons := shellBase, []string{}
	for _, sig := range shellSignals {
		for _, v := range views {
			if sig.match(v) {
				score += sig.points
				reasons = append(reasons, sig.reason)
				break
			}
		}
	}
	return riskReport(score, reasons)
}

// extractRiskNestedShellPayloads extracts literal nested shell payloads
// (sh -c, eval, su/runuser/script/sg -c, env -S, and literal heredocs/
// here-strings fed to a shell) from f for risk scoring.
func extractRiskNestedShellPayloads(f *shsyntax.File) []string {
	var out []string
	add := func(s string) {
		if strings.TrimSpace(s) != "" && len(out) < riskMaxViews && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	shsyntax.Walk(f, func(n shsyntax.Node) bool {
		if len(out) >= riskMaxViews {
			return false
		}
		st, ok := n.(*shsyntax.Stmt)
		if !ok {
			return true
		}
		call, ok := st.Cmd.(*shsyntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := make([]callWord, len(call.Args))
		for i, arg := range call.Args {
			words[i] = callWordOf(arg)
			words[i].word = arg
		}
		if !words[0].Literal || words[0].Value == "" {
			return true
		}
		prog := path.Base(words[0].Value)
		rest := words[1:]
		switch {
		case prog == "eval":
			payload, _ := evalPayload(rest)
			add(payload)
		case isShellWrapper(prog):
			for i := 0; i < len(rest); i++ {
				if !rest[i].Literal {
					continue
				}
				tok := rest[i].Value
				if tok == "--" {
					break
				}
				if after, ok := strings.CutPrefix(tok, "--command="); ok {
					add(after)
					break
				}
				if tok == "--command" && i+1 < len(rest) && rest[i+1].Literal {
					add(rest[i+1].Value)
					break
				}
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'c') {
					// Next non-option positional is the -c command string.
					for j := i + 1; j < len(rest); j++ {
						if rest[j].Literal && rest[j].Value == "--" {
							if j+1 < len(rest) && rest[j+1].Literal {
								add(rest[j+1].Value)
							}
							break
						}
						if rest[j].Literal && !strings.HasPrefix(rest[j].Value, "-") {
							add(rest[j].Value)
							break
						}
					}
					break
				}
			}
			if feed, own := redirectFeed(st.Redirs); own && feed != nil && feed.literal {
				add(feed.text)
			}
		case prog == "su" || prog == "runuser" || prog == "script" || prog == "sg":
			for i := 0; i < len(rest); i++ {
				if !rest[i].Literal {
					continue
				}
				tok := rest[i].Value
				if tok == "-c" || tok == "--command" || tok == "--session-command" {
					if i+1 < len(rest) && rest[i+1].Literal {
						add(rest[i+1].Value)
					}
					break
				}
				if after, ok := strings.CutPrefix(tok, "--command="); ok {
					add(after)
					break
				}
				if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
					add(tok[2:])
					break
				}
			}
		case prog == "env":
			for i := 0; i < len(rest); i++ {
				if !rest[i].Literal {
					continue
				}
				tok := rest[i].Value
				if tok == "-S" || tok == "--split-string" {
					if i+1 < len(rest) && rest[i+1].Literal {
						add(rest[i+1].Value)
					}
					break
				}
				if after, ok := strings.CutPrefix(tok, "--split-string="); ok {
					add(after)
					break
				}
				if strings.HasPrefix(tok, "-S") && len(tok) > 2 {
					add(tok[2:])
					break
				}
			}
		}
		return true
	})
	return out
}

func riskReport(score int, reasons []string) RiskReport {
	score = min(score, riskMax)
	return RiskReport{Score: score, Level: riskLevel(score), Reasons: reasons}
}
