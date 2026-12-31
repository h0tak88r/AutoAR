package intercept

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// scanCommand reads the targets a command line declares. A simple curl or wget
// command skips the values of options that carry request body data: those words
// are sent to the target and do not name a connection. Any other command line,
// and every word not proven to be such a value, keeps the conservative
// command-string scan with Bash argument context for ambiguous shorthand forms.
func (l *targetList) scanCommand(command string) {
	if l.scanCurlOrWget(command) {
		return
	}
	l.scanWithCommandContext(command)
}

// commandOptionSet describes which options of one program take a value and
// which of those values are request body data. Values of non-data options stay
// in the scanned text: a header, proxy, URL option and similar value can name
// an address the call reaches. Data values are blanked.
type commandOptionSet struct {
	shortFlags map[byte]bool
	shortArgs  map[byte]bool
	shortData  map[byte]bool
	longFlags  map[string]bool
	longArgs   map[string]bool
	longData   map[string]bool
}

func byteSet(chars string) map[byte]bool {
	out := make(map[byte]bool, len(chars))
	for i := 0; i < len(chars); i++ {
		switch chars[i] {
		case ' ', '\t', '\n':
			continue
		}
		out[chars[i]] = true
	}
	return out
}

func nameSet(names string) map[string]bool {
	out := make(map[string]bool)
	for _, name := range strings.Fields(names) {
		out[name] = true
	}
	return out
}

var curlOptions = commandOptionSet{
	// Short options that take no value. Clusters are read left to right.
	shortFlags: byteSet("0 1 2 3 4 6 # a B f g G i I j J k l L n N O p q R s S v V Z"),
	// Short options whose value is not request body data.
	shortArgs: byteSet("A b c C D e E H K m o P Q r t T u U w x X y Y z"),
	shortData: byteSet("d F"),
	longFlags: nameSet("silent show-error location insecure include head verbose fail fail-with-body " +
		"globoff get compressed http1.0 http1.1 http2 http2-prior-knowledge http3 http3-only " +
		"ipv4 ipv6 no-buffer remote-name remote-header-name remote-name-all create-dirs path-as-is " +
		"disable progress-bar tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 ssl ssl-reqd no-keepalive keepalive " +
		"no-progress-meter progress-meter raw tr-encoding no-alpn no-sessionid retry-connrefused " +
		"retry-all-errors styled-output no-styled-output tcp-nodelay no-tcp-nodelay parallel parallel-immediate"),
	longArgs: nameSet("user-agent header output dump-header referer cookie cookie-jar user proxy proxy-user " +
		"proxy-header request upload-file max-time connect-timeout retry retry-delay retry-max-time write-out " +
		"cert key cacert capath ciphers tls-max resolve connect-to interface config range continue-at " +
		"speed-time speed-limit time-cond limit-rate max-filesize max-redirs url output-dir proto proto-redir " +
		"oauth2-bearer aws-sigv4 pass netrc-file unix-socket abstract-unix-socket socks4 socks4a socks5 " +
		"socks5-hostname preproxy noproxy dns-servers mail-from mail-rcpt mail-auth login-options " +
		"sasl-authzid service-name hostpubmd5 pubkey crlfile cert-type key-type engine egd-file random-file " +
		"ftp-account ftp-alternative-to-user ftp-method ftp-port quote telnet-option local-port " +
		"happy-eyeballs-timeout-ms keepalive-time"),
	longData: nameSet("data data-ascii data-binary data-raw data-urlencode json url-query form form-string"),
}

var wgetOptions = commandOptionSet{
	shortFlags: byteSet("4 6 b c d F h H k K m n N p q r S v V x"),
	shortArgs:  byteSet("a A B D e i l o O P Q R t T U w X"),
	shortData:  map[byte]bool{},
	longFlags: nameSet("quiet verbose no-verbose recursive mirror page-requisites no-parent " +
		"no-host-directories no-directories convert-links backup-converted continue server-response " +
		"timestamping no-clobber no-check-certificate inet4-only inet6-only spider delete-after " +
		"content-disposition trust-server-names https-only compression no-cache ignore-length " +
		"auth-no-challenge debug show-progress no-iri iri no-cookies keep-session-cookies " +
		"no-http-keep-alive no-dns-cache dns-cache ignore-case no-glob glob no-passive-ftp passive-ftp " +
		"preserve-permissions retr-symlinks unlink force-directories"),
	longArgs: nameSet("user-agent header output-document output-file append-output directory-prefix " +
		"input-file base tries timeout wait waitretry quota level accept reject domains exclude-domains " +
		"include-directories exclude-directories execute referer load-cookies save-cookies ca-certificate " +
		"certificate private-key proxy-user proxy-password http-user http-password ftp-user ftp-password " +
		"method progress limit-rate bind-address dns-timeout connect-timeout read-timeout max-redirect " +
		"user password restrict-file-names secure-protocol ca-directory crl-file random-file egd-file " +
		"warc-file warc-header warc-max-size warc-dedup rejected-log local-encoding remote-encoding " +
		"hsts-file report-speed cut-dirs reject-regex accept-regex regex-type"),
	longData: nameSet("post-data post-file body-data body-file"),
}

// scanCurlOrWget reads one simple curl or wget command and reports whether the
// command was read that way. Only one simple command with literally matched
// program basename is read here; a pipeline, list, expansion or substitution
// falls back to scan. The parser fails closed on unknown options, missing
// values, non-literal words outside a data-value slot, and unmatched programs,
// so the raw scan sees every possible target again.
func (l *targetList) scanCurlOrWget(command string) bool {
	words, err := ParseSimpleCommand(command)
	if err != nil || len(words) == 0 || !words[0].Literal {
		return false
	}
	var opts commandOptionSet
	switch path.Base(words[0].Value) {
	case "curl", "curl.exe":
		opts = curlOptions
	case "wget", "wget.exe":
		opts = wgetOptions
	default:
		return false
	}
	// Blank the skipped data words in a copy of the command line and run the
	// normal command-string scan over what is left. Blanks keep every offset,
	// quote and separator of the other words, so the targets and their order
	// stay the same as a scan of the command without the data values.
	filtered := []byte(command)
	blank := func(w argvWord) {
		for i := w.Start; i < w.End && i < len(filtered); i++ {
			filtered[i] = ' '
		}
	}
	skipData := false   // next word is the value of a data option: blank it
	consumeArg := false // next word is the value of a non-data option: scan it
	optionsDone := false
	for _, w := range words[1:] {
		if skipData {
			blank(w)
			skipData = false
			continue
		}
		if consumeArg {
			if !w.Literal {
				return false
			}
			consumeArg = false
			continue
		}
		if !w.Literal {
			return false
		}
		if optionsDone {
			continue
		}
		if w.Value == "--" {
			optionsDone = true
			continue
		}
		if w.Value == "-" || !strings.HasPrefix(w.Value, "-") {
			continue
		}
		if strings.HasPrefix(w.Value, "--") {
			name, _, hasValue := strings.Cut(w.Value[2:], "=")
			switch {
			case opts.longData[name]:
				blank(w)
				if !hasValue {
					skipData = true
				}
			case opts.longArgs[name]:
				if !hasValue {
					consumeArg = true
				}
			case opts.longFlags[name]:
				if hasValue {
					return false
				}
			default:
				return false
			}
			continue
		}
		// Short option cluster: read left to right. A data option blanks the
		// rest of the word as its attached value, or the next word when it is
		// last in the cluster. A non-data option with a value consumes the rest
		// of the word (scanned) or the next word (scanned). An unknown option
		// falls back to the raw scan.
		cluster := w.Value[1:]
		for i := 0; i < len(cluster); i++ {
			c := cluster[i]
			switch {
			case opts.shortData[c]:
				blank(w)
				if i == len(cluster)-1 {
					skipData = true
				}
				i = len(cluster)
			case opts.shortArgs[c]:
				if i == len(cluster)-1 {
					consumeArg = true
				}
				i = len(cluster)
			case opts.shortFlags[c]:
				// continue with the next character in the cluster
			default:
				return false
			}
		}
	}
	if skipData || consumeArg {
		// An option is missing its required value; let the raw scan handle it.
		return false
	}
	l.scanWithCommandContext(string(filtered))
	return true
}

const (
	// maxProducerExpandBytes bounds the total bytes constructed across all
	// producer and embedded-command expansions for a single target-extraction
	// call (including recursive embedded scans), preventing quadratic printf
	// format*operand allocation blowups.
	maxProducerExpandBytes = 64 * 1024
	// maxProducerExpandSteps bounds the total work units (AST word spans,
	// format specifier steps, loop iterations, and writes) across producer and
	// embedded-command expansion for a single call.
	maxProducerExpandSteps = 128 * 1024

	incompleteBudgetReason = "command target extraction exceeded the expansion budget"
	incompleteDepthReason  = "command target extraction exceeded the embedded command depth limit"
	incompleteScanReason   = "command target extraction exceeded the embedded command scan limit"
	incompleteWrapReason   = "command target extraction exceeded the wrapper inspection depth limit"
)

type producerBudget struct {
	bytesLeft        int
	stepsLeft        int
	exhausted        bool
	incompleteReason string
}

func newProducerBudget() *producerBudget {
	return &producerBudget{
		bytesLeft: maxProducerExpandBytes,
		stepsLeft: maxProducerExpandSteps,
	}
}

func (b *producerBudget) isExhausted() bool {
	return b != nil && b.exhausted
}

func (b *producerBudget) markExhausted() {
	b.markExhaustedWithReason(incompleteBudgetReason)
}

func (b *producerBudget) markExhaustedWithReason(reason string) {
	if b == nil {
		return
	}
	b.exhausted = true
	if b.incompleteReason == "" {
		if reason == "" {
			reason = incompleteBudgetReason
		}
		b.incompleteReason = reason
	}
}

func (b *producerBudget) reason() string {
	if b == nil || !b.exhausted {
		return ""
	}
	if b.incompleteReason != "" {
		return b.incompleteReason
	}
	return incompleteBudgetReason
}

func (b *producerBudget) consumeSteps(n int) bool {
	if b == nil {
		return true
	}
	if b.exhausted {
		return false
	}
	if n <= 0 {
		return true
	}
	if n > b.stepsLeft {
		b.stepsLeft = 0
		b.markExhausted()
		return false
	}
	b.stepsLeft -= n
	return true
}

func writeBounded(sb *strings.Builder, s string, budget *producerBudget) bool {
	if len(s) == 0 {
		return !budget.isExhausted()
	}
	if budget == nil {
		sb.WriteString(s)
		return true
	}
	if budget.exhausted {
		return false
	}
	if !budget.consumeSteps(1) {
		return false
	}
	if len(s) > budget.bytesLeft {
		if budget.bytesLeft > 0 {
			sb.WriteString(s[:budget.bytesLeft])
			budget.bytesLeft = 0
		}
		budget.markExhausted()
		return false
	}
	sb.WriteString(s)
	budget.bytesLeft -= len(s)
	return true
}

func wordSpanLen(w *syntax.Word) int {
	if w == nil {
		return 1
	}
	pos, end := w.Pos(), w.End()
	if pos.IsValid() && end.IsValid() && end.Offset() >= pos.Offset() {
		if n := int(end.Offset() - pos.Offset()); n > 0 {
			return n
		}
	}
	return 1
}

func wordTextBounded(w *syntax.Word, printer *syntax.Printer, budget *producerBudget) (string, bool) {
	if w == nil {
		return "", !budget.isExhausted()
	}
	if !budget.consumeSteps(wordSpanLen(w)) {
		return "", false
	}
	return wordText(w, printer), true
}

type byteSpan struct {
	start int
	end   int
}

type cmdScanContext struct {
	urlClientSpans     []byteSpan
	suppressShortSlash []byteSpan
	suppressZeroPort   []byteSpan
	embeddedCmds       []string
	budget             *producerBudget
	budgetExhausted    bool
}

func (c *cmdScanContext) isBudgetExhausted() bool {
	return c.budgetExhausted || (c.budget != nil && c.budget.exhausted)
}

func (c *cmdScanContext) addEmbedded(s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	if slices.Contains(c.embeddedCmds, s) {
		return
	}
	if len(c.embeddedCmds) >= maxEmbeddedCmdScans {
		c.budget.markExhaustedWithReason(incompleteScanReason)
		c.budgetExhausted = true
		return
	}
	c.embeddedCmds = append(c.embeddedCmds, s)
}

func (c *cmdScanContext) addEmbeddedText(s string) {
	if strings.TrimSpace(s) == "" {
		return
	}
	if c.budget != nil {
		if c.budget.isExhausted() {
			c.budgetExhausted = true
			return
		}
		if !c.budget.consumeSteps(1) {
			c.budgetExhausted = true
			return
		}
		if len(s) > c.budget.bytesLeft {
			if c.budget.bytesLeft > 0 {
				prefix := s[:c.budget.bytesLeft]
				c.budget.bytesLeft = 0
				c.addEmbedded(prefix)
			}
			c.budget.markExhausted()
			c.budgetExhausted = true
			return
		}
		c.budget.bytesLeft -= len(s)
	}
	c.addEmbedded(s)
}

func inByteSpans(spans []byteSpan, start, end int) bool {
	for _, sp := range spans {
		if start >= sp.start && end <= sp.end {
			return true
		}
	}
	return false
}

func (c *cmdScanContext) inURLClient(start, end int) bool {
	return inByteSpans(c.urlClientSpans, start, end)
}

func (c *cmdScanContext) suppressesShortSlash(start, end int) bool {
	if c.isBudgetExhausted() {
		return false
	}
	return inByteSpans(c.suppressShortSlash, start, end)
}

func (c *cmdScanContext) suppressesZeroPort(start, end int) bool {
	if c.isBudgetExhausted() {
		return false
	}
	return inByteSpans(c.suppressZeroPort, start, end)
}

// urlClientCommands are CLI tools that accept scheme-less URLs (including
// shorter IPv4 forms with numeric paths such as "curl 127.1/255").
var urlClientCommands = strSet(
	"curl", "curl.exe", "wget", "wget.exe",
	"http", "https", "xh", "curlie", "httpx",
	"fetch", "lynx", "w3m", "links", "elinks",
	"aria2c", "axel", "lwp-request",
	"ffuf", "nuclei", "sqlmap", "nikto", "gobuster", "feroxbuster",
	"dirsearch", "wfuzz", "dalfox", "katana", "gau", "arjun",
	"ab", "wrk", "hey", "vegeta", "siege",
)

// pureLocalDataCommands are non-network local filesystem, checksum, and
// compression utilities that have no command-execution options and do not emit
// command-line operands verbatim as executable stdout. Execution-capable or
// script-bearing tools (awk/gawk/mawk/nawk, sed, tar, zip, cpio, sort, split,
// install, less, more, vi/vim/nvim/nano, dc, bc, rg/ag/ack, jq/yq, fd,
// ffmpeg/ffprobe) are intentionally excluded; find has dedicated option-aware
// handling below.
var pureLocalDataCommands = strSet(
	"cat", "tac", "head", "tail", "od", "hexdump", "xxd", "strings",
	"ls", "ll", "dir", "vdir", "tree", "file", "wc", "du", "df", "locate",
	"cp", "mv", "rm", "rmdir", "mkdir", "mktemp", "touch", "ln", "readlink", "realpath",
	"chmod", "chown", "chgrp", "umask", "truncate", "shred", "dd",
	"cd", "pwd", "pushd", "popd",
	"cut", "paste", "join", "uniq", "tr", "fold", "fmt", "comm", "cmp", "patch",
	"base64", "base32", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cksum", "sum",
	"tee", "csplit", "rev", "expand", "unexpand",
	"gzip", "gunzip", "zcat", "bzip2", "bunzip2", "bzcat",
	"xz", "unxz", "xzcat", "zstd", "unzstd", "unzip", "7z",
	"cal", "sleep", "uptime", "uname", "id", "whoami", "ps", "kill", "pkill", "pgrep",
	"factor", "true", "false", "test", "[",
)

// stdoutEmittingLocalCommands are non-execution local utilities that can print
// literal command-line arguments or format strings to stdout. Their literal
// operands are suppressed only when stdout is not captured, piped, or part of
// a function body (and for echo/printf, not redirected to a file).
var stdoutEmittingLocalCommands = strSet(
	"echo", "printf", "date", "stat", "basename", "dirname",
	"expr", "seq", "nl", "column", "diff",
	"grep", "egrep", "fgrep", "zgrep",
)

// Docker/Podman/nerdctl CLI option arities so launcher option scanning stops
// cleanly at the IMAGE/container-command boundary and fails closed on unknown
// options.
var (
	dockerGlobalShortFlags = byteSet("D v r")
	dockerGlobalShortArgs  = byteSet("c H l a n")
	dockerGlobalLongFlags  = nameSet("debug tls tlsverify version help remote syslog noout insecure-registry experimental")
	dockerGlobalLongArgs   = nameSet("config context host log-level tlscacert tlscert tlskey " +
		"address cgroup-manager cni-netconfpath cni-path cni-config-dir conmon connection data-root " +
		"events-backend hooks-dir identity imagestore module network-cmd-path network-config-dir " +
		"namespace out root runroot runtime runtime-flag snapshotter ssh storage-driver storage-opt " +
		"tmpdir url volumepath")

	dockerRunShortFlags = byteSet("d i t P q")
	dockerRunShortArgs  = byteSet("a c e h l m p u v w")
	dockerRunLongFlags  = nameSet("detach disable-content-trust env-host help http-proxy init interactive " +
		"no-healthcheck no-hosts oom-kill-disable passwd privileged publish-all quiet read-only " +
		"read-only-tmpfs replace rm rmi rootfs sig-proxy tls-verify tty unsetenv-all use-api-socket")
	dockerRunLongArgs = nameSet("add-host annotation arch attach authfile blkio-weight blkio-weight-device " +
		"cap-add cap-drop cgroup-conf cgroup-parent cgroupns cgroups chrootdirs cidfile conmon-pidfile " +
		"cosign-key cpu-period cpu-quota cpu-rt-period cpu-rt-runtime cpu-shares cpus cpuset-cpus cpuset-mems " +
		"decryption-key detach-keys device device-cgroup-rule device-read-bps device-read-iops " +
		"device-write-bps device-write-iops dns dns-opt dns-option dns-search domainname entrypoint " +
		"env env-file env-merge expose gidmap gpus group-add group-entry " +
		"health-cmd health-interval health-on-failure health-retries health-start-interval health-start-period " +
		"health-startup-cmd health-startup-interval health-startup-retries health-startup-success " +
		"health-startup-timeout health-timeout hostname hostuser image-volume init-ctr init-path ip ip6 ipc " +
		"ipfs-address isolation kernel-memory label label-file link link-local-ip log-driver log-opt " +
		"mac-address memory memory-reservation memory-swap memory-swappiness mount name net net-alias " +
		"network network-alias oom-score-adj os passwd-entry personality pid pidfile pids-limit platform " +
		"pod pod-id-file preserve-fd preserve-fds publish pull rdt-class requires restart retry retry-delay " +
		"runtime sdnotify secret security-opt shm-size shm-size-systemd stop-signal stop-timeout " +
		"storage-opt subgidname subuidname sysctl systemd timeout tmpfs tz uidmap ulimit umask unsetenv " +
		"user userns uts variant verify volume volumes-from workdir")

	dockerExecShortFlags = byteSet("d i t")
	dockerExecShortArgs  = byteSet("e u w")
	dockerExecLongFlags  = nameSet("detach interactive privileged tty help")
	dockerExecLongArgs   = nameSet("cidfile detach-keys env env-file preserve-fd preserve-fds user workdir")
)

var (
	findNoArgPredicates = nameSet("-print -print0 -ls -delete -empty -readable -writable -executable " +
		"-true -false -depth -d -mount -xdev -prune -quit -ignore_readdir_race -noignore_readdir_race " +
		"-noleaf -nowarn -warn -daystart -follow -not -and -a -or -o ( ) ! ,")
	findLocalArgPredicates = nameSet("-name -iname -path -ipath -wholename -iwholename -lname -ilname " +
		"-regex -iregex -regextype -maxdepth -mindepth -type -xtype -size " +
		"-mtime -atime -ctime -mmin -amin -cmin -newer -anewer -cnewer " +
		"-perm -user -group -uid -gid -inum -links -samefile -fstype " +
		"-fprint -fprint0 -fls")
)

func wordSpanOf(w *syntax.Word) byteSpan {
	return byteSpan{start: int(w.Pos().Offset()), end: int(w.End().Offset())}
}

func wordText(w *syntax.Word, printer *syntax.Printer) string {
	if w == nil {
		return ""
	}
	if cw := callWordOf(w); cw.Literal {
		return cw.Value
	}
	return renderWordQuoteFree(w, printer)
}

func hasFileOutputRedir(redirs []*syntax.Redirect) bool {
	for _, r := range redirs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll, syntax.RdrInOut:
			if r.Word == nil {
				continue
			}
			if cw := callWordOf(r.Word); cw.Literal && cw.Value == "/dev/null" {
				continue
			}
			return true
		case syntax.DplOut:
			if r.Word == nil {
				continue
			}
			if cw := callWordOf(r.Word); !cw.Literal || (cw.Value != "1" && cw.Value != "2" && cw.Value != "-") {
				return true
			}
		}
	}
	return false
}

func extractRedirTexts(redirs []*syntax.Redirect, printer *syntax.Printer, budget *producerBudget) []string {
	var out []string
	for _, r := range redirs {
		if !budget.consumeSteps(1) {
			return out
		}
		switch r.Op {
		case syntax.WordHdoc:
			if r.Word != nil {
				s, ok := wordTextBounded(r.Word, printer, budget)
				if strings.TrimSpace(s) != "" {
					var sb strings.Builder
					writeBounded(&sb, s, budget)
					if sb.Len() > 0 {
						out = append(out, sb.String())
					}
				}
				if !ok || budget.isExhausted() {
					return out
				}
			}
		case syntax.Hdoc, syntax.DashHdoc:
			if r.Hdoc != nil {
				s, ok := wordTextBounded(r.Hdoc, printer, budget)
				if r.Op == syntax.DashHdoc && s != "" {
					lines := strings.Split(s, "\n")
					for i, line := range lines {
						lines[i] = strings.TrimLeft(line, "\t")
					}
					s = strings.Join(lines, "\n")
				}
				if strings.TrimSpace(s) != "" {
					var sb strings.Builder
					writeBounded(&sb, s, budget)
					if sb.Len() > 0 {
						out = append(out, sb.String())
					}
				}
				if !ok || budget.isExhausted() {
					return out
				}
			}
		}
	}
	return out
}

func markRedirURLSpans(redirs []*syntax.Redirect, ctx *cmdScanContext) {
	for _, r := range redirs {
		switch r.Op {
		case syntax.WordHdoc:
			if r.Word != nil {
				ctx.urlClientSpans = append(ctx.urlClientSpans, wordSpanOf(r.Word))
			}
		case syntax.Hdoc, syntax.DashHdoc:
			if r.Hdoc != nil {
				ctx.urlClientSpans = append(ctx.urlClientSpans, wordSpanOf(r.Hdoc))
			}
		}
	}
}

func extractProducerText(st *syntax.Stmt, prog string, args []*syntax.Word, printer *syntax.Printer, budget *producerBudget) string {
	if budget.isExhausted() {
		return ""
	}
	switch prog {
	case "echo":
		newline, escapes := true, false
		i := 0
		for i < len(args) {
			if !budget.consumeSteps(1) {
				return ""
			}
			cw := callWordOf(args[i])
			if !cw.Literal || len(cw.Value) <= 1 || cw.Value[0] != '-' || strings.Trim(cw.Value[1:], "neE") != "" {
				break
			}
			for _, c := range cw.Value[1:] {
				switch c {
				case 'n':
					newline = false
				case 'e':
					escapes = true
				case 'E':
					escapes = false
				}
			}
			i++
		}
		var sb strings.Builder
		for idx, a := range args[i:] {
			if !budget.consumeSteps(1) {
				return sb.String()
			}
			if idx > 0 && !writeBounded(&sb, " ", budget) {
				return sb.String()
			}
			part, ok := wordTextBounded(a, printer, budget)
			if escapes {
				part = unescapeANSIC(part)
			}
			if !writeBounded(&sb, part, budget) || !ok {
				return sb.String()
			}
		}
		if newline {
			writeBounded(&sb, "\n", budget)
		}
		return sb.String()
	case "printf":
		if len(args) > 0 && callWordOf(args[0]).Literal && callWordOf(args[0]).Value == "--" {
			args = args[1:]
		}
		if len(args) == 0 || !budget.consumeSteps(1) {
			return ""
		}
		rawFmt, ok := wordTextBounded(args[0], printer, budget)
		if !ok {
			return ""
		}
		format := unescapeANSIC(rawFmt)
		if !strings.Contains(format, "%") {
			var sb strings.Builder
			writeBounded(&sb, format, budget)
			return sb.String()
		}
		operands := args[1:]
		var sb strings.Builder
		valIdx := 0
		maxIters := max(1, len(operands))
		for iter := 0; iter < maxIters; iter++ {
			if !budget.consumeSteps(1) {
				break
			}
			consumed := false
			for j := 0; j < len(format); {
				if format[j] != '%' || j+1 >= len(format) {
					k := j + 1
					for k < len(format) && format[k] != '%' {
						k++
					}
					if !writeBounded(&sb, format[j:k], budget) {
						return sb.String()
					}
					j = k
					continue
				}
				if !budget.consumeSteps(1) {
					return sb.String()
				}
				j++
				switch format[j] {
				case '%':
					if !writeBounded(&sb, "%", budget) {
						return sb.String()
					}
				case 's', 'b':
					consumed = true
					if valIdx < len(operands) {
						v, vok := wordTextBounded(operands[valIdx], printer, budget)
						if !vok {
							return sb.String()
						}
						if format[j] == 'b' {
							v = unescapeANSIC(v)
						}
						if !writeBounded(&sb, v, budget) {
							return sb.String()
						}
						valIdx++
					}
				default:
					// Other format specifier: preserve literal fallback so
					// remaining values stay inspectable.
					if !writeBounded(&sb, format[j-1:j+1], budget) {
						return sb.String()
					}
				}
				j++
			}
			if !consumed || valIdx >= len(operands) {
				break
			}
		}
		return sb.String()
	case "cat":
		if len(args) == 0 || (len(args) == 1 && callWordOf(args[0]).Literal && callWordOf(args[0]).Value == "-") {
			if texts := extractRedirTexts(st.Redirs, printer, budget); len(texts) > 0 {
				if len(texts) == 1 {
					return texts[0]
				}
				var sb strings.Builder
				for idx, t := range texts {
					if idx > 0 && !writeBounded(&sb, "\n", budget) {
						return sb.String()
					}
					sb.WriteString(t)
				}
				return sb.String()
			}
		}
	}
	return ""
}

func extractShellFlagPayload(args []*syntax.Word, printer *syntax.Printer, budget *producerBudget) (string, bool) {
	hasC := false
	i := 0
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal {
			// Check non-literal --command="..." form.
			if raw, ok := wordTextBounded(args[i], printer, budget); ok && strings.HasPrefix(raw, "--command=") {
				return raw[len("--command="):], true
			}
			break
		}
		tok := cw.Value
		if tok == "--" || tok == "-" {
			i++
			break
		}
		if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name := tok[2:]
			if flagName, val, ok := strings.Cut(name, "="); ok {
				if flagName == "command" {
					return val, true
				}
				i++
				continue
			}
			if name == "command" {
				if i+1 < len(args) {
					return wordTextBounded(args[i+1], printer, budget)
				}
				return "", false
			}
			if shellLongArg[name] {
				i += 2
				continue
			}
			if shellLongNoArg[name] {
				i++
				continue
			}
			break
		}
		sign := tok[0]
		flags := tok[1:]
		consumedNext := false
		unknown := false
		for j := 0; j < len(flags); j++ {
			ch := flags[j]
			switch {
			case ch == 'c' && sign == '-':
				hasC = true
			case ch == 'o' || ch == 'O':
				if j+1 < len(flags) {
					j = len(flags)
				} else {
					consumedNext = true
				}
			case strings.IndexByte(shellShortNoArg, ch) >= 0:
				continue
			default:
				unknown = true
			}
		}
		if unknown {
			break
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if hasC && i < len(args) {
		return wordTextBounded(args[i], printer, budget)
	}
	return "", false
}

func extractRunnerFlagPayload(prog string, args []*syntax.Word, printer *syntax.Printer, budget *producerBudget) (string, bool) {
	for i := 0; i < len(args); i++ {
		cw := callWordOf(args[i])
		if !cw.Literal {
			if raw, ok := wordTextBounded(args[i], printer, budget); ok && strings.HasPrefix(raw, "--command=") {
				return raw[len("--command="):], true
			}
			continue
		}
		tok := cw.Value
		if tok == "--" {
			if prog == "sg" && i+2 < len(args) {
				return wordTextBounded(args[i+2], printer, budget)
			}
			break
		}
		if tok == "-c" || tok == "--command" || tok == "--session-command" {
			if i+1 < len(args) {
				return wordTextBounded(args[i+1], printer, budget)
			}
			return "", false
		}
		if after, ok := strings.CutPrefix(tok, "--command="); ok {
			return after, true
		}
		if after, ok := strings.CutPrefix(tok, "--session-command="); ok {
			return after, true
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
			if idx := strings.IndexByte(tok[1:], 'c'); idx >= 0 {
				rest := tok[1+idx+1:]
				if rest != "" {
					return rest, true
				}
				if i+1 < len(args) {
					return wordTextBounded(args[i+1], printer, budget)
				}
				return "", false
			}
		}
	}
	if prog == "sg" {
		// "sg [-] group command" runs command via /bin/sh -c.
		pos := 0
		for i := 0; i < len(args); i++ {
			cw := callWordOf(args[i])
			if i == 0 && cw.Literal && cw.Value == "-" {
				continue
			}
			if cw.Literal && strings.HasPrefix(cw.Value, "-") {
				continue
			}
			pos++
			if pos == 2 {
				return wordTextBounded(args[i], printer, budget)
			}
		}
	}
	return "", false
}

func findExecClauses(args []*syntax.Word) [][]*syntax.Word {
	var clauses [][]*syntax.Word
	for i := 0; i < len(args); i++ {
		cw := callWordOf(args[i])
		if !cw.Literal {
			continue
		}
		switch cw.Value {
		case "-exec", "-execdir", "-ok", "-okdir":
			start := i + 1
			end := start
			terminated := false
			for end < len(args) {
				if ew := callWordOf(args[end]); ew.Literal && (ew.Value == ";" || ew.Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if terminated && end > start {
				clauses = append(clauses, args[start:end])
				i = end
			}
		}
	}
	return clauses
}

func suppressFindLocalArgs(args []*syntax.Word, ctx *cmdScanContext) {
	suppressWord := func(w *syntax.Word) {
		sp := wordSpanOf(w)
		ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
		ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
	}
	i := 0
	// Leading find options: -H, -L, -P, -O<level>, -D <debugopts>.
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal {
			return
		}
		tok := cw.Value
		switch {
		case tok == "-H" || tok == "-L" || tok == "-P" || strings.HasPrefix(tok, "-O"):
			i++
		case tok == "-D":
			if i+1 >= len(args) || !callWordOf(args[i+1]).Literal {
				return
			}
			i += 2
		default:
			goto startingPoints
		}
	}
startingPoints:
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal {
			return
		}
		tok := cw.Value
		if tok == "(" || tok == ")" || tok == "!" || tok == "," || strings.HasPrefix(tok, "-") {
			break
		}
		suppressWord(args[i])
		i++
	}
	// Expression predicates: suppress only proven local-data operands and never
	// touch -exec/-execdir/-ok/-okdir command clauses or -printf/-fprintf.
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal {
			return
		}
		tok := cw.Value
		switch {
		case tok == "-exec" || tok == "-execdir" || tok == "-ok" || tok == "-okdir":
			end := i + 1
			terminated := false
			for end < len(args) {
				if ew := callWordOf(args[end]); ew.Literal && (ew.Value == ";" || ew.Value == "+") {
					terminated = true
					break
				}
				end++
			}
			if !terminated {
				return
			}
			i = end + 1
		case tok == "-printf":
			if i+1 >= len(args) {
				return
			}
			i += 2
		case tok == "-fprintf":
			if i+2 >= len(args) {
				return
			}
			i += 3
		case findNoArgPredicates[tok]:
			i++
		case findLocalArgPredicates[tok] || (strings.HasPrefix(tok, "-newer") && len(tok) == 8):
			if i+1 >= len(args) || !callWordOf(args[i+1]).Literal {
				return
			}
			suppressWord(args[i+1])
			i += 2
		default:
			// Unknown predicate: fail closed and stop suppressing later words.
			return
		}
	}
}

// parseContainerLauncher parses docker, podman, and nerdctl invocations with
// exact global and subcommand option arities. When allowSuppress is true, only
// proven publish (-p/--publish) and volume (-v/--volume) operands before the
// IMAGE operand of run/create are suppressed; option scanning stops strictly at
// the container-command boundary (or fails closed on any non-literal word or
// unknown option without '='). Returns the container command words and any
// literal --entrypoint value for URL-client / embedded-shell inspection.
func parseContainerLauncher(args []*syntax.Word, ctx *cmdScanContext, allowSuppress bool) (containerArgs []*syntax.Word, entrypointVal string) {
	i := 0
	// Stage 1: global options before the subcommand.
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal {
			return nil, ""
		}
		tok := cw.Value
		if tok == "--" {
			i++
			break
		}
		if tok == "-" || !strings.HasPrefix(tok, "-") {
			break
		}
		if strings.HasPrefix(tok, "--") {
			name, _, hasEq := strings.Cut(tok[2:], "=")
			switch {
			case hasEq:
				i++
			case dockerGlobalLongFlags[name]:
				i++
			case dockerGlobalLongArgs[name]:
				if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
					return nil, ""
				}
				i += 2
			default:
				return nil, ""
			}
			continue
		}
		cluster := tok[1:]
		consumedNext := false
		for j := 0; j < len(cluster); j++ {
			c := cluster[j]
			switch {
			case dockerGlobalShortFlags[c]:
				continue
			case dockerGlobalShortArgs[c]:
				if j == len(cluster)-1 {
					if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
						return nil, ""
					}
					consumedNext = true
				}
				j = len(cluster)
			default:
				return nil, ""
			}
		}
		if consumedNext {
			i += 2
		} else {
			i++
		}
	}
	if i >= len(args) {
		return nil, ""
	}
	sub := callWordOf(args[i])
	if !sub.Literal {
		return nil, ""
	}
	subName := sub.Value
	i++
	if subName == "container" {
		if i >= len(args) {
			return nil, ""
		}
		sub2 := callWordOf(args[i])
		if !sub2.Literal {
			return nil, ""
		}
		subName = sub2.Value
		i++
	}
	switch subName {
	case "run", "create":
		for i < len(args) {
			cw := callWordOf(args[i])
			if !cw.Literal {
				return nil, ""
			}
			tok := cw.Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" || !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name, val, hasEq := strings.Cut(tok[2:], "=")
				switch {
				case name == "publish":
					if hasEq {
						if allowSuppress {
							sp := wordSpanOf(args[i])
							ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
						}
						i++
					} else {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						if allowSuppress {
							sp := wordSpanOf(args[i+1])
							ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
						}
						i += 2
					}
				case name == "volume":
					if hasEq {
						if allowSuppress {
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, wordSpanOf(args[i]))
						}
						i++
					} else {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						if allowSuppress {
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, wordSpanOf(args[i+1]))
						}
						i += 2
					}
				case name == "entrypoint":
					if hasEq {
						entrypointVal = val
						i++
					} else {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						if ep := callWordOf(args[i+1]); ep.Literal {
							entrypointVal = ep.Value
						}
						i += 2
					}
				case hasEq:
					i++
				case dockerRunLongFlags[name]:
					i++
				case dockerRunLongArgs[name]:
					if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
						return nil, ""
					}
					i += 2
				default:
					return nil, ""
				}
				continue
			}
			cluster := tok[1:]
			consumedNext := false
			for j := 0; j < len(cluster); j++ {
				c := cluster[j]
				attached := j < len(cluster)-1
				switch {
				case c == 'p':
					if attached {
						if allowSuppress {
							sp := wordSpanOf(args[i])
							ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
						}
					} else {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						if allowSuppress {
							sp := wordSpanOf(args[i+1])
							ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
						}
						consumedNext = true
					}
					j = len(cluster)
				case c == 'v':
					if attached {
						if allowSuppress {
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, wordSpanOf(args[i]))
						}
					} else {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						if allowSuppress {
							ctx.suppressShortSlash = append(ctx.suppressShortSlash, wordSpanOf(args[i+1]))
						}
						consumedNext = true
					}
					j = len(cluster)
				case dockerRunShortFlags[c]:
					continue
				case dockerRunShortArgs[c]:
					if !attached {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						consumedNext = true
					}
					j = len(cluster)
				default:
					return nil, ""
				}
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}
		if i < len(args) && i+1 < len(args) {
			return args[i+1:], entrypointVal
		}
		return nil, entrypointVal
	case "exec":
		for i < len(args) {
			cw := callWordOf(args[i])
			if !cw.Literal {
				return nil, ""
			}
			tok := cw.Value
			if tok == "--" {
				i++
				break
			}
			if tok == "-" || !strings.HasPrefix(tok, "-") {
				break
			}
			if strings.HasPrefix(tok, "--") {
				name, _, hasEq := strings.Cut(tok[2:], "=")
				switch {
				case hasEq, dockerExecLongFlags[name]:
					i++
				case dockerExecLongArgs[name]:
					if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
						return nil, ""
					}
					i += 2
				default:
					return nil, ""
				}
				continue
			}
			cluster := tok[1:]
			consumedNext := false
			for j := 0; j < len(cluster); j++ {
				c := cluster[j]
				attached := j < len(cluster)-1
				switch {
				case dockerExecShortFlags[c]:
					continue
				case dockerExecShortArgs[c]:
					if !attached {
						if i+1 >= len(args) || (allowSuppress && !callWordOf(args[i+1]).Literal) {
							return nil, ""
						}
						consumedNext = true
					}
					j = len(cluster)
				default:
					return nil, ""
				}
			}
			if consumedNext {
				i += 2
			} else {
				i++
			}
		}
		if i < len(args) && i+1 < len(args) {
			return args[i+1:], ""
		}
	}
	return nil, ""
}

func argsConsumeURLsFromStdin(args []*syntax.Word, depth int) bool {
	if len(args) == 0 || depth > 4 {
		return false
	}
	cw0 := callWordOf(args[0])
	if !cw0.Literal || cw0.Value == "" {
		return false
	}
	prog := canonicalWrapperProg(path.Base(cw0.Value))
	if urlClientCommands[prog] {
		return true
	}
	if _, ok := wrapperSpecs[prog]; ok {
		rest := make([]callWord, len(args)-1)
		for i, a := range args[1:] {
			rest[i] = callWordOf(a)
			rest[i].word = a
		}
		cands, _ := stripOneWrapperCandidates(prog, rest)
		for _, cand := range cands {
			if len(cand) == 0 {
				continue
			}
			candWords := make([]*syntax.Word, 0, len(cand))
			for _, w := range cand {
				if w.word != nil {
					candWords = append(candWords, w.word)
				}
			}
			if argsConsumeURLsFromStdin(candWords, depth+1) {
				return true
			}
		}
	}
	return false
}

func stmtConsumesURLsFromStdin(st *syntax.Stmt) bool {
	if st == nil {
		return false
	}
	found := false
	syntax.Walk(st, func(n syntax.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			if argsConsumeURLsFromStdin(call.Args, 0) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

// buildCommandScanContext parses command as Bash and records byte spans for
// ambiguous shorthand IPv4/path and 0:port disambiguation, plus embedded shell
// command views. On partial/syntax-error parses, URL-client and embedded-view
// detection still runs on recovered statements while all suppressions are
// disabled so the scanner fails closed. Producer and embedded-command
// expansion enforces a shared byte and work budget and marks the context
// budget-exhausted (disabling suppressions and numeric-denominator skipping)
// when exceeded.
func buildCommandScanContext(command string) *cmdScanContext {
	return buildCommandScanContextWithBudget(command, newProducerBudget())
}

func buildCommandScanContextWithBudget(command string, budget *producerBudget) *cmdScanContext {
	if budget == nil {
		budget = newProducerBudget()
	}
	if budget.isExhausted() {
		return &cmdScanContext{budget: budget, budgetExhausted: true}
	}
	f, hasCmd, parseErr := parseBashString(command)
	if !hasCmd || f == nil {
		return nil
	}
	execOutput := map[*syntax.Stmt]bool{}
	fileOutput := map[*syntax.Stmt]bool{}
	var execRoots []*syntax.Stmt
	markStmtTree := func(target map[*syntax.Stmt]bool, root *syntax.Stmt, recordRoot bool) {
		if root == nil {
			return
		}
		if recordRoot && !target[root] {
			execRoots = append(execRoots, root)
		}
		syntax.Walk(root, func(inner syntax.Node) bool {
			if s, ok := inner.(*syntax.Stmt); ok {
				if target[s] {
					return false
				}
				target[s] = true
			}
			return true
		})
	}
	ctx := &cmdScanContext{budget: budget}
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.BinaryCmd:
			if (x.Op == syntax.Pipe || x.Op == syntax.PipeAll) && x.X != nil {
				markStmtTree(execOutput, x.X, true)
				if stmtConsumesURLsFromStdin(x.Y) {
					ctx.urlClientSpans = append(ctx.urlClientSpans, byteSpan{
						start: int(x.X.Pos().Offset()),
						end:   int(x.X.End().Offset()),
					})
				}
			}
		case *syntax.CmdSubst:
			for _, s := range x.Stmts {
				markStmtTree(execOutput, s, true)
			}
		case *syntax.ProcSubst:
			for _, s := range x.Stmts {
				markStmtTree(execOutput, s, true)
			}
		case *syntax.FuncDecl:
			if x.Body != nil {
				markStmtTree(execOutput, x.Body, true)
			}
		case *syntax.CoprocClause:
			if x.Stmt != nil {
				markStmtTree(execOutput, x.Stmt, true)
			}
		case *syntax.Stmt:
			if hasFileOutputRedir(x.Redirs) {
				markStmtTree(fileOutput, x, false)
			}
		}
		return true
	})

	printer := syntax.NewPrinter()
	producerOutputs := map[*syntax.Stmt]string{}
	var inspectDetect func(st *syntax.Stmt, args []*syntax.Word, redirs []*syntax.Redirect, inExec, inFile bool, wrapDepth int)
	inspectDetect = func(st *syntax.Stmt, args []*syntax.Word, redirs []*syntax.Redirect, inExec, inFile bool, wrapDepth int) {
		if len(args) == 0 {
			return
		}
		if wrapDepth > 4 {
			budget.markExhaustedWithReason(incompleteWrapReason)
			ctx.budgetExhausted = true
			return
		}
		if budget.isExhausted() {
			ctx.budgetExhausted = true
			return
		}
		cw0 := callWordOf(args[0])
		if !cw0.Literal || cw0.Value == "" {
			return
		}
		prog := path.Base(cw0.Value)
		rest := args[1:]
		if urlClientCommands[prog] {
			if len(rest) > 0 {
				ctx.urlClientSpans = append(ctx.urlClientSpans, byteSpan{
					start: int(rest[0].Pos().Offset()),
					end:   int(rest[len(rest)-1].End().Offset()),
				})
			}
			markRedirURLSpans(redirs, ctx)
			return
		}
		switch {
		case prog == "eval":
			evalArgs := rest
			if len(evalArgs) > 0 && callWordOf(evalArgs[0]).Literal && callWordOf(evalArgs[0]).Value == "--" {
				evalArgs = evalArgs[1:]
			}
			var sb strings.Builder
			for idx, a := range evalArgs {
				if !budget.consumeSteps(1) {
					break
				}
				if idx > 0 && !writeBounded(&sb, " ", budget) {
					break
				}
				part, ok := wordTextBounded(a, printer, budget)
				if !writeBounded(&sb, part, budget) || !ok {
					break
				}
			}
			ctx.addEmbedded(sb.String())
		case isShellWrapper(prog):
			if payload, ok := extractShellFlagPayload(rest, printer, budget); ok {
				ctx.addEmbeddedText(payload)
			}
			for _, t := range extractRedirTexts(redirs, printer, budget) {
				ctx.addEmbedded(t)
			}
		case prog == "su" || prog == "runuser" || prog == "script" || prog == "sg":
			if payload, ok := extractRunnerFlagPayload(prog, rest, printer, budget); ok {
				ctx.addEmbeddedText(payload)
			}
			if prog == "su" || prog == "sg" {
				for _, t := range extractRedirTexts(redirs, printer, budget) {
					ctx.addEmbedded(t)
				}
			}
		case prog == "env":
			for i := 0; i < len(rest); i++ {
				if budget.isExhausted() {
					break
				}
				cw := callWordOf(rest[i])
				if !cw.Literal {
					if raw, ok := wordTextBounded(rest[i], printer, budget); ok && strings.HasPrefix(raw, "--split-string=") {
						ctx.addEmbeddedText(raw[len("--split-string="):])
						break
					}
					continue
				}
				tok := cw.Value
				if tok == "--" {
					break
				}
				if tok == "-S" || tok == "--split-string" {
					if i+1 < len(rest) {
						if s, ok := wordTextBounded(rest[i+1], printer, budget); ok {
							ctx.addEmbeddedText(s)
						}
					}
					break
				}
				if after, ok := strings.CutPrefix(tok, "--split-string="); ok {
					ctx.addEmbeddedText(after)
					break
				}
				if strings.HasPrefix(tok, "-S") && len(tok) > 2 {
					ctx.addEmbeddedText(tok[2:])
					break
				}
			}
		case prog == "flock":
			for i := 0; i < len(rest); i++ {
				if budget.isExhausted() {
					break
				}
				cw := callWordOf(rest[i])
				if !cw.Literal {
					continue
				}
				tok := cw.Value
				if tok == "--" {
					break
				}
				if tok == "-c" || tok == "--command" {
					if i+1 < len(rest) {
						if s, ok := wordTextBounded(rest[i+1], printer, budget); ok {
							ctx.addEmbeddedText(s)
						}
					}
					break
				}
				if after, ok := strings.CutPrefix(tok, "--command="); ok {
					ctx.addEmbeddedText(after)
					break
				}
			}
		case prog == "trap":
			tArgs := rest
			for len(tArgs) > 0 {
				cw := callWordOf(tArgs[0])
				if !cw.Literal {
					break
				}
				if cw.Value == "--" {
					tArgs = tArgs[1:]
					break
				}
				if cw.Value == "-p" || cw.Value == "-l" {
					tArgs = nil
					break
				}
				if strings.HasPrefix(cw.Value, "-") && len(cw.Value) > 1 {
					tArgs = tArgs[1:]
					continue
				}
				break
			}
			if len(tArgs) >= 2 {
				if action, ok := wordTextBounded(tArgs[0], printer, budget); ok && action != "-" && action != "" {
					ctx.addEmbeddedText(action)
				}
			}
		case prog == "alias":
			for _, a := range rest {
				if !budget.consumeSteps(1) {
					break
				}
				s, ok := wordTextBounded(a, printer, budget)
				if !ok {
					break
				}
				if s == "--" || s == "-p" {
					continue
				}
				if _, val, ok := strings.Cut(s, "="); ok {
					ctx.addEmbeddedText(val)
				}
			}
		case prog == "find":
			for _, clause := range findExecClauses(rest) {
				if budget.isExhausted() {
					break
				}
				inspectDetect(nil, clause, nil, false, false, wrapDepth+1)
			}
			if inExec || inFile {
				for i := 0; i < len(rest); i++ {
					if !budget.consumeSteps(1) {
						break
					}
					if cw := callWordOf(rest[i]); cw.Literal && cw.Value == "-printf" && i+1 < len(rest) {
						if raw, ok := wordTextBounded(rest[i+1], printer, budget); ok {
							var sb strings.Builder
							writeBounded(&sb, unescapeANSIC(raw), budget)
							ctx.addEmbedded(sb.String())
						}
						i++
					}
				}
			}
		case prog == "docker" || prog == "podman" || prog == "nerdctl":
			cArgs, epVal := parseContainerLauncher(rest, ctx, false)
			if epVal != "" {
				epBase := path.Base(epVal)
				if urlClientCommands[epBase] && len(cArgs) > 0 {
					ctx.urlClientSpans = append(ctx.urlClientSpans, byteSpan{
						start: int(cArgs[0].Pos().Offset()),
						end:   int(cArgs[len(cArgs)-1].End().Offset()),
					})
				} else if isShellWrapper(epBase) {
					if payload, ok := extractShellFlagPayload(cArgs, printer, budget); ok {
						ctx.addEmbeddedText(payload)
					}
				}
			}
			if len(cArgs) > 0 {
				inspectDetect(nil, cArgs, nil, false, false, wrapDepth+1)
			}
		case prog == "echo" || prog == "printf" || prog == "cat":
			if inExec || ((prog == "echo" || prog == "printf") && inFile) {
				if st != nil {
					out := extractProducerText(st, prog, rest, printer, budget)
					if _, exists := producerOutputs[st]; !exists {
						producerOutputs[st] = out
					}
					ctx.addEmbedded(out)
				}
			}
		case prog == "time":
			j := 0
			for j < len(rest) && callWordOf(rest[j]).Literal {
				tok := callWordOf(rest[j]).Value
				if tok == "--" {
					j++
					break
				}
				if tok == "-p" {
					j++
					continue
				}
				break
			}
			if j < len(rest) {
				inspectDetect(st, rest[j:], redirs, inExec, inFile, wrapDepth+1)
			}
		}
		if budget.isExhausted() {
			return
		}
		if _, ok := wrapperSpecs[prog]; ok {
			callRest := make([]callWord, len(rest))
			for i, a := range rest {
				callRest[i] = callWordOf(a)
				callRest[i].word = a
			}
			cands, _ := stripOneWrapperCandidates(prog, callRest)
			for _, cand := range cands {
				if budget.isExhausted() {
					break
				}
				if len(cand) == 0 {
					continue
				}
				candWords := make([]*syntax.Word, 0, len(cand))
				for _, w := range cand {
					if w.word != nil {
						candWords = append(candWords, w.word)
					}
				}
				if prog == "xargs" && argsConsumeURLsFromStdin(candWords, 0) {
					markRedirURLSpans(redirs, ctx)
				}
				inspectDetect(st, candWords, redirs, inExec, inFile, wrapDepth+1)
			}
		}
	}

	syntax.Walk(f, func(n syntax.Node) bool {
		if budget.isExhausted() {
			return false
		}
		st, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		if !parseErr {
			for _, r := range st.Redirs {
				switch r.Op {
				case syntax.RdrIn, syntax.RdrOut, syntax.AppOut, syntax.RdrInOut, syntax.ClbOut, syntax.RdrAll, syntax.AppAll:
					if r.Word != nil && callWordOf(r.Word).Literal {
						sp := wordSpanOf(r.Word)
						ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
						ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
					}
				}
			}
		}
		call, ok := st.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		inspectDetect(st, call.Args, st.Redirs, execOutput[st], fileOutput[st], 0)
		if parseErr || budget.isExhausted() {
			return !budget.isExhausted()
		}
		prog, argIdx, ok := unwrapSimpleLocalCall(call.Args)
		if !ok || argIdx >= len(call.Args) {
			return true
		}
		args := call.Args[argIdx:]
		if urlClientCommands[prog] {
			return true
		}
		switch prog {
		case "docker", "podman", "nerdctl":
			parseContainerLauncher(args, ctx, true)
			return true
		case "kubectl":
			subIdx := -1
			for i := 0; i < len(args); i++ {
				cw := callWordOf(args[i])
				if !cw.Literal {
					return true
				}
				tok := cw.Value
				if tok == "-n" || tok == "--namespace" || tok == "--context" || tok == "--kubeconfig" || tok == "--cluster" || tok == "--user" || tok == "-s" || tok == "--server" {
					i++
					continue
				}
				if strings.HasPrefix(tok, "-") {
					continue
				}
				if tok == "port-forward" {
					subIdx = i
				}
				break
			}
			if subIdx >= 0 {
				for _, a := range args[subIdx+1:] {
					if callWordOf(a).Literal {
						ctx.suppressZeroPort = append(ctx.suppressZeroPort, wordSpanOf(a))
					}
				}
			}
			return true
		case "find":
			suppressFindLocalArgs(args, ctx)
			return true
		}
		if stdoutEmittingLocalCommands[prog] {
			if execOutput[st] || ((prog == "echo" || prog == "printf") && fileOutput[st]) {
				return true
			}
			for _, a := range args {
				if callWordOf(a).Literal {
					sp := wordSpanOf(a)
					ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
					ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
				}
			}
			return true
		}
		if pureLocalDataCommands[prog] {
			for _, a := range args {
				if callWordOf(a).Literal {
					sp := wordSpanOf(a)
					ctx.suppressShortSlash = append(ctx.suppressShortSlash, sp)
					ctx.suppressZeroPort = append(ctx.suppressZeroPort, sp)
				}
			}
		}
		return true
	})

	// Concatenate multi-statement producer output within each compound
	// execOutput root (e.g. `{ echo -n 'curl '; echo '127.1/255'; } | sh`).
	for _, root := range execRoots {
		if budget.isExhausted() {
			break
		}
		type producerStmt struct {
			st    *syntax.Stmt
			prog  string
			pArgs []*syntax.Word
		}
		var producers []producerStmt
		syntax.Walk(root, func(n syntax.Node) bool {
			if n != root {
				switch n.(type) {
				case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.FuncDecl:
					return false
				}
			}
			st, ok := n.(*syntax.Stmt)
			if !ok {
				return true
			}
			call, ok := st.Cmd.(*syntax.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			prog, argIdx, ok := unwrapSimpleLocalCall(call.Args)
			if !ok {
				return true
			}
			if prog == "echo" || prog == "printf" || prog == "cat" {
				var pArgs []*syntax.Word
				if argIdx < len(call.Args) {
					pArgs = call.Args[argIdx:]
				}
				producers = append(producers, producerStmt{st: st, prog: prog, pArgs: pArgs})
			}
			return true
		})
		if len(producers) < 2 {
			continue
		}
		var combined strings.Builder
		count := 0
		for _, p := range producers {
			if !budget.consumeSteps(1) {
				break
			}
			out, cached := producerOutputs[p.st]
			if !cached {
				out = extractProducerText(p.st, p.prog, p.pArgs, printer, budget)
			}
			if out != "" {
				if !writeBounded(&combined, out, budget) {
					break
				}
				count++
			}
			if budget.isExhausted() {
				break
			}
		}
		if count >= 2 {
			ctx.addEmbedded(combined.String())
		}
	}
	ctx.budgetExhausted = ctx.isBudgetExhausted()
	return ctx
}

// unwrapSimpleLocalCall resolves the basename of the executed program after
// simple transparent prefixes (sudo, env, command, exec, nohup, time).
// Returns ok=false if any prefix word is non-literal or uses an unknown option.
func unwrapSimpleLocalCall(args []*syntax.Word) (prog string, argIdx int, ok bool) {
	i := 0
	for i < len(args) {
		cw := callWordOf(args[i])
		if !cw.Literal || cw.Value == "" {
			return "", 0, false
		}
		base := path.Base(cw.Value)
		switch base {
		case "command":
			i++
			for i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
					break
				}
				if next.Value == "-p" {
					i++
					continue
				}
				if strings.HasPrefix(next.Value, "-") && next.Value != "-" {
					return "", 0, false
				}
				break
			}
		case "exec":
			i++
			for i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
					break
				}
				if next.Value == "-c" || next.Value == "-l" {
					i++
					continue
				}
				if next.Value == "-a" {
					if i+1 >= len(args) || !callWordOf(args[i+1]).Literal {
						return "", 0, false
					}
					i += 2
					continue
				}
				if strings.HasPrefix(next.Value, "-") && next.Value != "-" {
					return "", 0, false
				}
				break
			}
		case "nohup":
			i++
			if i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
				} else if strings.HasPrefix(next.Value, "-") && next.Value != "-" {
					return "", 0, false
				}
			}
		case "time":
			i++
			for i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
					break
				}
				if next.Value == "-p" {
					i++
					continue
				}
				if strings.HasPrefix(next.Value, "-") && next.Value != "-" {
					return "", 0, false
				}
				break
			}
		case "env":
			i++
			for i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
					break
				}
				if next.Value == "-S" || strings.HasPrefix(next.Value, "-S") || next.Value == "--split-string" || strings.HasPrefix(next.Value, "--split-string=") {
					return "", 0, false
				}
				if next.Value == "-u" || next.Value == "--unset" || next.Value == "-C" || next.Value == "--chdir" || next.Value == "-a" || next.Value == "--argv0" {
					if i+1 >= len(args) || !callWordOf(args[i+1]).Literal {
						return "", 0, false
					}
					i += 2
					continue
				}
				if next.Value == "-" || next.Value == "-i" || next.Value == "-0" || next.Value == "-v" ||
					next.Value == "--ignore-environment" || next.Value == "--null" || next.Value == "--debug" ||
					strings.HasPrefix(next.Value, "--unset=") || strings.HasPrefix(next.Value, "--chdir=") || strings.HasPrefix(next.Value, "--argv0=") ||
					next.AssignLike {
					i++
					continue
				}
				if strings.HasPrefix(next.Value, "-") {
					return "", 0, false
				}
				break
			}
		case "sudo":
			i++
			for i < len(args) {
				next := callWordOf(args[i])
				if !next.Literal {
					return "", 0, false
				}
				if next.Value == "--" {
					i++
					break
				}
				if next.Value == "-u" || next.Value == "-g" || next.Value == "-C" || next.Value == "-D" || next.Value == "-h" || next.Value == "-p" || next.Value == "-R" || next.Value == "-r" || next.Value == "-t" || next.Value == "-U" ||
					next.Value == "--user" || next.Value == "--group" || next.Value == "--close-from" || next.Value == "--chdir" || next.Value == "--host" || next.Value == "--prompt" || next.Value == "--chroot" || next.Value == "--role" || next.Value == "--type" || next.Value == "--other-user" || next.Value == "--command-timeout" {
					if i+1 >= len(args) || !callWordOf(args[i+1]).Literal {
						return "", 0, false
					}
					i += 2
					continue
				}
				if strings.HasPrefix(next.Value, "--") && strings.Contains(next.Value, "=") {
					i++
					continue
				}
				if next.Value == "-A" || next.Value == "-b" || next.Value == "-B" || next.Value == "-E" || next.Value == "-H" || next.Value == "-k" || next.Value == "-K" || next.Value == "-n" || next.Value == "-P" || next.Value == "-S" ||
					next.Value == "--askpass" || next.Value == "--background" || next.Value == "--bell" || next.Value == "--preserve-env" || next.Value == "--set-home" || next.Value == "--reset-timestamp" || next.Value == "--remove-timestamp" || next.Value == "--non-interactive" || next.Value == "--preserve-groups" || next.Value == "--stdin" ||
					next.AssignLike {
					i++
					continue
				}
				if strings.HasPrefix(next.Value, "-") {
					return "", 0, false
				}
				break
			}
		default:
			return base, i + 1, true
		}
	}
	return "", 0, false
}
