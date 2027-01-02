package dockerhunt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/utils"
)

// imageSlots are the images that TruffleHog reads at once, for all scans together. Each
// needs up to a gigabyte of memory.
var imageSlots = make(chan struct{}, 3)

// imageTimeout bounds one TruffleHog run over one image.
const imageTimeout = 20 * time.Minute

type deepPick struct {
	registry string
	ref      string // image ref with tag (no registry for Docker Hub)
	repoRef  string // namespace/repo
	size     int64
	flagged  bool
	conf     string
	updated  time.Time
	reason   string
}

// pickDeepImages chooses what TruffleHog scans: every tag with a flagged
// build step, and the newest tag of each repo in a linked namespace. Flagged
// and high-confidence images go first.
func pickDeepImages(res *Result, strict bool) []deepPick {
	flagged := map[string]bool{}
	for _, h := range res.HistoryHits {
		flagged[h.Image] = true
	}
	seen := map[string]bool{}
	var picks []deepPick
	for _, ns := range res.Namespaces {
		if ns.Confidence == ConfLow || strict && ns.Confidence != ConfHigh {
			continue
		}
		for _, r := range ns.Repos {
			for i, tg := range r.Tags {
				ref := r.Ref() + ":" + tg.Name
				isFlagged := flagged[ref]
				if (i == 0 || isFlagged) && !seen[ref] {
					seen[ref] = true
					reason := "newest tag"
					if isFlagged {
						reason = "build history flagged"
					}
					picks = append(picks, deepPick{registry: ns.Registry, ref: ref, repoRef: r.Namespace + "/" + r.Name, size: tg.FullSize,
						flagged: isFlagged, conf: ns.Confidence, updated: parseTime(tg.LastUpdated), reason: reason})
				}
			}
		}
	}
	sort.SliceStable(picks, func(i, j int) bool {
		a, b := picks[i], picks[j]
		if a.flagged != b.flagged {
			return a.flagged
		}
		if confRank(a.conf) != confRank(b.conf) {
			return confRank(a.conf) > confRank(b.conf)
		}
		return a.updated.After(b.updated)
	})
	return picks
}

// deepScan runs TruffleHog over the chosen images, one at a time, and stops
// before the registry pull limit runs out.
func deepScan(ctx context.Context, hub *hubClient, res *Result, opts Options) {
	if _, err := exec.LookPath("trufflehog"); err != nil {
		warnf("[DOCKER] trufflehog is not installed; layer secrets were not scanned")
		return
	}
	picks := pickDeepImages(res, opts.Strict)
	if len(picks) == 0 {
		return
	}
	logf("[DOCKER] Scanning layers of up to %d of %d image(s) with TruffleHog", min(opts.MaxDeep, len(picks)), len(picks))
	for i, p := range picks {
		if ctx.Err() != nil {
			return
		}
		if len(res.DeepScanned) >= opts.MaxDeep {
			res.DeepSkipped = append(res.DeepSkipped, p.ref+" (image cap reached)")
			continue
		}
		if p.size > opts.MaxImageBytes {
			res.DeepSkipped = append(res.DeepSkipped, fmt.Sprintf("%s (%d MB, over the size cap)", p.ref, p.size>>20))
			continue
		}
		// GHCR and Quay pulls are anonymous, done by TruffleHog itself; only
		// Docker Hub has a pull limit to watch.
		image, token := p.ref, ""
		if p.registry != RegGHCR && p.registry != RegQuay {
			image = "docker.io/" + p.ref
			var err error
			if token, err = hub.registryToken(ctx, p.repoRef); err != nil {
				warnf("[DOCKER] Registry token for %s failed: %v", p.repoRef, err)
				continue
			}
		}
		if token != "" {
			if budget := hub.pullBudget(ctx, p.repoRef, token); budget.Known {
				res.PullBudget = budget
				// One image costs one or two manifest pulls (index + platform).
				if budget.Remaining < 2 {
					warnf("[DOCKER] Docker Hub pull limit reached (%d of %d left for %s); %d image(s) not scanned. Add a Docker Hub token in Settings or run again later",
						budget.Remaining, budget.Limit, firstNonEmpty(budget.Source, "this IP"), len(picks)-i)
					for _, rest := range picks[i:] {
						res.DeepSkipped = append(res.DeepSkipped, rest.ref+" (pull limit)")
					}
					return
				}
			}
		}
		// Verify keys only where the image is clearly the target's: a
		// name-guess namespace may belong to someone else.
		verify := !opts.NoVerify && p.conf == ConfHigh
		select {
		case imageSlots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		lines, err := runTruffleHog(ctx, image, token, verify)
		<-imageSlots
		res.DeepScanned = append(res.DeepScanned, p.ref)
		if err != nil {
			warnf("[DOCKER] TruffleHog on %s: %v", p.ref, err)
		}
		mode := "keys verified"
		if !verify {
			mode = "keys not verified"
		}
		all := len(lines)
		lines = slices.DeleteFunc(lines, packageNoise)
		logf("[DOCKER] %s (%s, %s confidence, %s): %d possible key(s), %d more in files of installed packages left out", p.ref, p.reason, p.conf, mode, len(lines), all-len(lines))
		res.Secrets = append(res.Secrets, lines...)
	}
}

// packageFileRE are the folders that package managers fill: checksums, test keys and
// examples of other people's software, which look like keys by the hundred.
var packageFileRE = regexp.MustCompile(`^/(?:\./)?(?:` +
	`(?:usr/)?(?:lib|lib32|lib64|libexec|bin|sbin|include)/|usr/share/|usr/local/(?:lib|lib64|share|include|go|aws-cli)/|` +
	`var/(?:lib/(?:dpkg|apt|rpm|apk|yum|dnf|pacman)|cache)/|opt/yarn[^/]*/)|` +
	`/(?:node_modules|site-packages|dist-packages|\.npm|\.yarn|\.cache|\.bundle|\.nuget/packages|\.cargo/registry|\.m2/repository|pkg/mod|vendor/bundle)/`)

// packageNoise: an unconfirmed key in a file of an installed package.
func packageNoise(line string) bool {
	verified, inPackage := keyPlace(line)
	return inPackage && !verified
}

// keyPlace says whether a key works, and whether it is in a file of an installed package.
// What a web server shows from /usr/share is the image's own.
func keyPlace(line string) (verified, inPackage bool) {
	var m struct {
		Verified       bool
		SourceMetadata struct {
			Data struct {
				Docker struct {
					File string `json:"file"`
				}
			}
		}
	}
	if json.Unmarshal([]byte(line), &m) != nil {
		return false, false
	}
	file := m.SourceMetadata.Data.Docker.File
	if !strings.HasPrefix(file, "/") {
		file = "/" + file
	}
	return m.Verified, packageFileRE.MatchString(file) && !strings.HasPrefix(file, "/usr/share/nginx/")
}

// runTruffleHog scans one image's layers (every layer on its own, so files a
// later layer deleted are still seen). With verify off TruffleHog never calls
// a provider with a found key. The plaintext secret is stripped before
// anything is kept.
func runTruffleHog(ctx context.Context, image, token string, verify bool) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, imageTimeout)
	defer cancel()
	args := []string{"docker", "--image", image, "--json", "--no-update"}
	if !verify {
		args = append(args, "--no-verification")
	}
	cmd := exec.CommandContext(ctx, "trufflehog", args...)
	cmd.Env = append(os.Environ(), "TRUFFLEHOG_NO_UPDATE=true", "TRUFFLEHOG_AUTOUPDATE=false")
	if token != "" {
		// Passed through the environment, not argv, so it stays out of ps.
		cmd.Env = append(cmd.Env, "DOCKER_TOKEN="+token)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Start()
	if runErr == nil {
		// When memory runs out the kernel takes this process, not AutoAR. Only Linux has the file.
		_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("1000"), 0o644)
		runErr = cmd.Wait()
	}
	var findings, logs []string
	for _, raw := range strings.Split(out.String(), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, `"level":`) || strings.Contains(line, `"logger":`) || !strings.HasPrefix(line, "{") {
			logs = append(logs, line)
			continue
		}
		if clean, ok := sanitizeFinding(line); ok {
			findings = append(findings, clean)
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return findings, fmt.Errorf("stopped at the %s limit; %d finding(s) kept", imageTimeout, len(findings))
	}
	if runErr != nil {
		return findings, fmt.Errorf("%v: %s", runErr, lastLog(logs))
	}
	return findings, nil
}

// sanitizeFinding drops TruffleHog's plaintext secret fields, keeping a masked
// stand-in so the finding still says which credential it is.
func sanitizeFinding(line string) (string, bool) {
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		return "", false
	}
	if _, ok := m["DetectorName"]; !ok {
		return "", false
	}
	if red, _ := m["Redacted"].(string); strings.TrimSpace(red) == "" {
		if raw, _ := m["Raw"].(string); raw != "" {
			m["Redacted"] = utils.MaskSecret(raw)
		}
	}
	if raw := firstNonEmpty(textOf(m["Raw"]), textOf(m["RawV2"])); raw != "" {
		sum := sha256.Sum256([]byte(raw)) // tells the same key from another one, and no more
		m[keyID] = hex.EncodeToString(sum[:8])
	}
	delete(m, "Raw")
	delete(m, "RawV2")
	delete(m, "SecretParts") // the key again, in its parts
	b, err := json.Marshal(m)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// keyID is the field of a row that is the same for every place with the same key.
const keyID = "key_id"

func textOf(v any) string {
	s, _ := v.(string)
	return s
}

func lastLog(lines []string) string {
	if len(lines) == 0 {
		return "no output"
	}
	l := lines[len(lines)-1]
	var m map[string]any
	if json.Unmarshal([]byte(l), &m) == nil {
		if msg, _ := m["msg"].(string); msg != "" {
			if e, _ := m["error"].(string); e != "" {
				return msg + ": " + e
			}
			return msg
		}
	}
	if len(l) > 300 {
		l = l[:300]
	}
	return l
}
