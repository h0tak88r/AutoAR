package intercept

import (
	"path"
	"strings"
)

// scanCommand reads the targets a command line declares. A simple curl or wget
// command skips the values of options that carry request body data: those words
// are sent to the target and do not name a connection. Any other command line,
// and every word not proven to be such a value, keeps the conservative
// command-string scan.
func (l *targetList) scanCommand(command string) {
	if l.scanCurlOrWget(command) {
		return
	}
	l.scan(command)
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
	l.scan(string(filtered))
	return true
}
