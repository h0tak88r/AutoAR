package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"golang.org/x/crypto/ssh"
)

var safePathRe = regexp.MustCompile(`^[a-zA-Z0-9_./-]+$`)

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizePath(path string) (string, error) {
	clean := filepath.Clean(path)
	if strings.Contains(clean, "..") {
		return "", fmt.Errorf("path contains traversal: %q", path)
	}
	return clean, nil
}

func hostKeyCallback(node *db.ScanNode) ssh.HostKeyCallback {
	if node.HostKey == "" {
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			encoded := key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
			_ = db.SetScanNodeHostKey(node.ID, encoded)
			node.HostKey = encoded
			return nil
		}
	}
	parts := strings.SplitN(node.HostKey, " ", 2)
	if len(parts) != 2 {
		return func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return fmt.Errorf("malformed stored host key")
		}
	}
	raw, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return fmt.Errorf("corrupted stored host key: %w", err)
		}
	}
	storedKey, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return func(_ string, _ net.Addr, _ ssh.PublicKey) error {
			return fmt.Errorf("invalid stored host key: %w", err)
		}
	}
	return ssh.FixedHostKey(storedKey)
}

func sshClient(node *db.ScanNode) (*ssh.Client, error) {
	keys, err := huntengine.Keys()
	if err != nil {
		return nil, fmt.Errorf("no encryption keys: %w", err)
	}
	raw, err := keys.Open("scan_node:"+node.Label, node.SSHKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid SSH key: %w", err)
	}
	config := &ssh.ClientConfig{
		User:            node.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeyCallback(node),
		Timeout:         30 * time.Second,
	}
	addr := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	return ssh.Dial("tcp", addr, config)
}

func sshMkdir(client *ssh.Client, path string) error {
	if !safePathRe.MatchString(path) {
		return fmt.Errorf("unsafe remote path: %q", path)
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	return sess.Run("mkdir -p " + shellQuote(path))
}

func sshRm(client *ssh.Client, path string) {
	if !safePathRe.MatchString(path) {
		return
	}
	sess, err := client.NewSession()
	if err != nil {
		return
	}
	defer sess.Close()
	_ = sess.Run("rm -rf " + shellQuote(path))
}

func sshLs(client *ssh.Client, path string) string {
	if !safePathRe.MatchString(path) {
		return ""
	}
	sess, err := client.NewSession()
	if err != nil {
		return ""
	}
	defer sess.Close()
	out, _ := sess.CombinedOutput("ls -la " + shellQuote(path) + " 2>&1")
	return string(out)
}

func uploadViaCat(client *ssh.Client, data []byte, remotePath string) error {
	if !safePathRe.MatchString(remotePath) {
		return fmt.Errorf("unsafe remote path: %q", remotePath)
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	return sess.Run("cat > " + shellQuote(remotePath))
}

func downloadViaCat(client *ssh.Client, remotePath, localPath string) error {
	if !safePathRe.MatchString(remotePath) {
		return fmt.Errorf("unsafe remote path: %q", remotePath)
	}
	var err error
	localPath, err = sanitizePath(localPath)
	if err != nil {
		return err
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start("cat " + shellQuote(remotePath)); err != nil {
		return err
	}
	fh, err := os.Create(localPath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(fh, stdout); err != nil {
		fh.Close()
		return err
	}
	fh.Close()
	return sess.Wait()
}

func RunNuclei(ctx context.Context, targetFile, templatePath string, threads int, outputFile string) (bool, error) {
	var err error
	targetFile, err = sanitizePath(targetFile)
	if err != nil {
		return false, fmt.Errorf("target file: %w", err)
	}
	templatePath, err = sanitizePath(templatePath)
	if err != nil {
		return false, fmt.Errorf("template path: %w", err)
	}
	outputFile, err = sanitizePath(outputFile)
	if err != nil {
		return false, fmt.Errorf("output file: %w", err)
	}

	nodes, err := db.HealthyScanNodes()
	if err != nil || len(nodes) == 0 {
		return false, nil
	}

	node := nodes[rand.IntN(len(nodes))]
	log := logger.GetLogger()
	log.Infof("[REMOTE] Dispatching nuclei to node %q (%s:%d)", node.Label, node.Host, node.Port)

	client, err := sshClient(&node)
	if err != nil {
		log.Infof("[REMOTE] SSH connect to %q failed: %v — falling back to local", node.Label, err)
		_ = db.SetScanNodeHealth(node.ID, false, node.NucleiVersion, "SSH connect failed: "+err.Error())
		return false, nil
	}
	defer client.Close()

	jobID := fmt.Sprintf("autoar-%d", time.Now().UnixMilli())
	remoteDir := "/tmp/" + jobID
	if err := sshMkdir(client, remoteDir); err != nil {
		log.Infof("[REMOTE] mkdir failed on %q: %v — falling back to local", node.Label, err)
		return false, nil
	}
	defer sshRm(client, remoteDir)

	targetData, err := os.ReadFile(targetFile)
	if err != nil {
		return true, fmt.Errorf("read targets: %w", err)
	}
	remoteTargets := remoteDir + "/targets.txt"
	if err := uploadViaCat(client, targetData, remoteTargets); err != nil {
		log.Infof("[REMOTE] upload targets to %q failed: %v — falling back to local", node.Label, err)
		return false, nil
	}

	remoteOut := remoteDir + "/results.jsonl"

	var templateFlag string
	fi, statErr := os.Stat(templatePath)
	if statErr == nil && fi.IsDir() {
		base := filepath.Base(templatePath)
		if base == "cves" || base == "vulnerabilities" || base == "network" ||
			base == "exposed-panels" || base == "default-logins" || base == "misconfiguration" ||
			base == "technologies" || base == "file" {
			templateFlag = "-t " + shellQuote("~/nuclei-templates/"+base+"/")
		} else {
			remoteTmplDir := remoteDir + "/templates"
			if err := sshMkdir(client, remoteTmplDir); err != nil {
				return false, nil
			}
			if err := uploadTemplateDir(client, templatePath, remoteTmplDir); err != nil {
				log.Infof("[REMOTE] upload templates to %q failed: %v — falling back to local", node.Label, err)
				return false, nil
			}
			templateFlag = "-t " + shellQuote(remoteTmplDir)
		}
	} else {
		remoteTmpl := remoteDir + "/" + filepath.Base(templatePath)
		tmplData, err := os.ReadFile(templatePath)
		if err != nil {
			return true, fmt.Errorf("read template: %w", err)
		}
		if err := uploadViaCat(client, tmplData, remoteTmpl); err != nil {
			log.Infof("[REMOTE] upload template to %q failed: %v — falling back to local", node.Label, err)
			return false, nil
		}
		templateFlag = "-t " + shellQuote(remoteTmpl)
	}

	if !safePathRe.MatchString(remoteTargets) || !safePathRe.MatchString(remoteOut) {
		return true, fmt.Errorf("unsafe remote paths")
	}
	cmd := fmt.Sprintf("nuclei %s -l %s -jsonl -o %s -c %d -bs %d -hbs %d -duc -silent 2>/dev/null; echo EXIT:$?",
		templateFlag, shellQuote(remoteTargets), shellQuote(remoteOut),
		max(1, threads), max(1, min(threads, 25)), max(1, min(threads, 10)))

	log.Infof("[REMOTE] Running on %q: %s", node.Label, cmd)

	done := make(chan error, 1)
	go func() {
		sess, err := client.NewSession()
		if err != nil {
			done <- err
			return
		}
		defer sess.Close()
		_, err = sess.CombinedOutput(cmd)
		done <- err
	}()

	select {
	case <-ctx.Done():
		client.Close()
		return true, ctx.Err()
	case err := <-done:
		if err != nil {
			log.Infof("[REMOTE] nuclei on %q returned error: %v", node.Label, err)
		}
	}

	if err := os.MkdirAll(filepath.Dir(outputFile), 0o755); err != nil {
		return true, fmt.Errorf("local output dir: %w", err)
	}
	if err := downloadViaCat(client, remoteOut, outputFile); err != nil {
		checkOut := sshLs(client, remoteOut)
		log.Infof("[REMOTE] download results from %q failed: %v (ls: %s)", node.Label, err, strings.TrimSpace(checkOut))
		if strings.Contains(checkOut, "No such file") {
			if err := os.WriteFile(outputFile, nil, 0o644); err != nil {
				return true, err
			}
			return true, nil
		}
		return true, fmt.Errorf("download results: %w", err)
	}

	n := countLines(outputFile)
	log.Infof("[REMOTE] Node %q finished: %d results", node.Label, n)
	return true, nil
}

func uploadTemplateDir(client *ssh.Client, localDir, remoteDir string) error {
	var err error
	localDir, err = sanitizePath(localDir)
	if err != nil {
		return err
	}
	return filepath.WalkDir(localDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		path, pathErr := sanitizePath(path)
		if pathErr != nil {
			return pathErr
		}
		rel, _ := filepath.Rel(localDir, path)
		remotePath := remoteDir + "/" + rel
		if !safePathRe.MatchString(remotePath) {
			return fmt.Errorf("unsafe remote path: %q", remotePath)
		}
		if d.IsDir() {
			return sshMkdir(client, remotePath)
		}
		if !strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return uploadViaCat(client, data, remotePath)
	})
}

func countLines(path string) int {
	safe, err := sanitizePath(path)
	if err != nil {
		return 0
	}
	data, err := os.ReadFile(safe)
	if err != nil || len(data) == 0 {
		return 0
	}
	return bytes.Count(data, []byte{'\n'})
}
