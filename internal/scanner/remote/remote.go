package remote

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"golang.org/x/crypto/ssh"
)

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
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         30 * time.Second,
	}
	addr := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	return ssh.Dial("tcp", addr, config)
}

func sshRun(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(cmd)
	return string(out), err
}

func scpUpload(client *ssh.Client, localPath, remotePath string) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(append([]byte(fmt.Sprintf("C0644 %d %s\n", len(data), filepath.Base(remotePath))), append(data, 0)...))
	return sess.Run(fmt.Sprintf("scp -t %s", remotePath))
}

func scpDownload(client *ssh.Client, remotePath, localPath string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	var buf bytes.Buffer
	sess.Stdout = &buf
	if err := sess.Run("cat " + remotePath); err != nil {
		return err
	}
	return os.WriteFile(localPath, buf.Bytes(), 0o644)
}

// uploadViaCat is a simpler file transfer that doesn't rely on scp binary.
func uploadViaCat(client *ssh.Client, data []byte, remotePath string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(data)
	return sess.Run(fmt.Sprintf("cat > %s", remotePath))
}

// RunNuclei runs nuclei on a remote scan node. Returns:
//   - (true, nil): ran on remote successfully, results in outputFile
//   - (false, nil): no healthy nodes, caller should run locally
//   - (true, err): attempted remote but failed
func RunNuclei(ctx context.Context, targetFile, templatePath string, threads int, outputFile string) (bool, error) {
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
	if _, err := sshRun(client, "mkdir -p "+remoteDir); err != nil {
		log.Infof("[REMOTE] mkdir failed on %q: %v — falling back to local", node.Label, err)
		return false, nil
	}
	defer func() {
		_, _ = sshRun(client, "rm -rf "+remoteDir)
	}()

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

	// Build the nuclei command. For custom templates: upload them; for
	// built-in template directories, use the nuclei-templates on the node.
	var templateFlag string
	fi, statErr := os.Stat(templatePath)
	if statErr == nil && fi.IsDir() {
		base := filepath.Base(templatePath)
		if base == "cves" || base == "vulnerabilities" || base == "network" ||
			base == "exposed-panels" || base == "default-logins" || base == "misconfiguration" ||
			base == "technologies" || base == "file" {
			templateFlag = fmt.Sprintf("-t ~/nuclei-templates/%s/", base)
		} else {
			remoteTmplDir := remoteDir + "/templates"
			if _, err := sshRun(client, "mkdir -p "+remoteTmplDir); err != nil {
				return false, nil
			}
			if err := uploadTemplateDir(client, templatePath, remoteTmplDir); err != nil {
				log.Infof("[REMOTE] upload templates to %q failed: %v — falling back to local", node.Label, err)
				return false, nil
			}
			templateFlag = "-t " + remoteTmplDir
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
		templateFlag = "-t " + remoteTmpl
	}

	cmd := fmt.Sprintf("nuclei %s -l %s -jsonl -o %s -c %d -bs %d -hbs %d -duc -silent 2>/dev/null; echo EXIT:$?",
		templateFlag, remoteTargets, remoteOut, max(1, threads), max(1, min(threads, 25)), max(1, min(threads, 10)))

	log.Infof("[REMOTE] Running on %q: %s", node.Label, cmd)

	done := make(chan error, 1)
	go func() {
		_, err := sshRun(client, cmd)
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
		checkOut, _ := sshRun(client, "ls -la "+remoteOut+" 2>&1")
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

func downloadViaCat(client *ssh.Client, remotePath, localPath string) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	if err := sess.Start("cat " + remotePath); err != nil {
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

func uploadTemplateDir(client *ssh.Client, localDir, remoteDir string) error {
	return filepath.WalkDir(localDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(localDir, path)
		remotePath := remoteDir + "/" + rel
		if d.IsDir() {
			_, err := sshRun(client, "mkdir -p "+remotePath)
			return err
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
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return 0
	}
	return bytes.Count(data, []byte{'\n'})
}
