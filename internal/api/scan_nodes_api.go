package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/ssh"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/scannode"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/version"
)

// Settings ▸ Scan Nodes and the MCP tool scan_nodes. How they are used is in node_scan.go.

type scanNodeRow struct {
	ID             int64  `json:"id"`
	Label          string `json:"label"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	Enabled        bool   `json:"enabled"`
	Healthy        bool   `json:"healthy"`
	Version        string `json:"version,omitempty"` // of AutoAR, at the last check
	Outdated       bool   `json:"outdated,omitempty"`
	Now            string `json:"now,omitempty"` // checking, downloading …
	Running        int    `json:"running"`       // scans and batches at the moment
	LastCheckAt    string `json:"last_check_at,omitempty"`
	LastCheckError string `json:"last_check_error,omitempty"`
	CreatedAt      string `json:"created_at"`
}

func scanNodeRows() ([]scanNodeRow, error) {
	nodes, err := db.ListScanNodes()
	if err != nil {
		return nil, err
	}
	out := make([]scanNodeRow, 0, len(nodes))
	for _, n := range nodes {
		r := scanNodeRow{ID: n.ID, Label: n.Label, Host: n.Host, Port: n.Port, User: n.User, Enabled: n.Enabled,
			Healthy: n.Healthy, Version: n.Version, Outdated: n.Healthy && n.Version != version.Version,
			Now: nodeActivity(n.ID), LastCheckError: n.LastCheckError, CreatedAt: n.CreatedAt.UTC().Format(time.RFC3339)}
		nodeLoadMu.Lock()
		r.Running = nodeLoad[n.ID]
		nodeLoadMu.Unlock()
		if n.LastCheckAt != nil {
			r.LastCheckAt = n.LastCheckAt.UTC().Format(time.RFC3339)
		}
		out = append(out, r)
	}
	return out, nil
}

var (
	nodeHostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}$`)
	nodeUserRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)
)

// addScanNode stores a node and starts its first check, which also downloads the image.
func addScanNode(actor, label, host string, port int, user, key string) (int64, error) {
	label, host, user, key = strings.TrimSpace(label), strings.TrimSpace(host), strings.TrimSpace(user), strings.TrimSpace(key)
	if port == 0 {
		port = 22
	}
	if user == "" {
		user = "root"
	}
	switch {
	case label == "" || host == "" || key == "":
		return 0, errors.New("label, host and ssh_key are required")
	case len(label) > 60:
		return 0, errors.New("the label is too long")
	case !nodeHostRe.MatchString(host):
		return 0, errors.New("host is an IP address or a host name, without a port")
	case port < 1 || port > 65535:
		return 0, errors.New("the port must be between 1 and 65535")
	case !nodeUserRe.MatchString(user):
		return 0, errors.New("that is no SSH user name")
	}
	if _, err := ssh.ParsePrivateKey([]byte(key + "\n")); err != nil {
		var locked *ssh.PassphraseMissingError
		if errors.As(err, &locked) {
			return 0, errors.New("the SSH key has a passphrase: use a key without one, made for this node only")
		}
		return 0, errors.New("that is no SSH private key")
	}
	keys, err := huntengine.Keys()
	if err != nil {
		return 0, fmt.Errorf("SSH keys are stored encrypted, and that needs %s with at least 32 characters", huntengine.SecretEnv)
	}
	sealed, err := keys.Seal(scannode.SealLabel(label), key+"\n")
	if err != nil {
		return 0, err
	}
	node := db.ScanNode{Label: label, Host: host, Port: port, User: user, SSHKey: sealed, Enabled: true}
	if node.ID, err = db.InsertScanNode(node); err != nil {
		if strings.Contains(err.Error(), "duplicate key") {
			return 0, fmt.Errorf("a node called %q already exists", label)
		}
		return 0, err
	}
	auditActor(actor, "scan_node.add", label, "")
	utils.SafeGo("scan-nodes:check", func() { checkScanNode(&node) })
	return node.ID, nil
}

func apiListScanNodes(c *gin.Context) {
	rows, err := scanNodeRows()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": rows})
}

func apiAddScanNode(c *gin.Context) {
	var body struct {
		Label  string `json:"label"`
		Host   string `json:"host"`
		Port   int    `json:"port"`
		User   string `json:"user"`
		SSHKey string `json:"ssh_key"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
		return
	}
	id, err := addScanNode(currentUsername(c), body.Label, body.Host, body.Port, body.User, body.SSHKey)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "message": "scan node added"})
}

// scanNodeOf reads the node of a request; nil when the answer is already given.
func scanNodeOf(c *gin.Context) *db.ScanNode {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return nil
	}
	node, err := db.GetScanNode(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return nil
	}
	return node
}

func apiToggleScanNode(c *gin.Context) {
	node := scanNodeOf(c)
	if node == nil {
		return
	}
	if err := setScanNodeEnabled(currentUsername(c), node, !node.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": node.Enabled})
}

func setScanNodeEnabled(actor string, node *db.ScanNode, on bool) error {
	if err := db.SetScanNodeEnabled(node.ID, on); err != nil {
		return err
	}
	node.Enabled = on
	if on {
		auditActor(actor, "scan_node.enable", node.Label, "")
		utils.SafeGo("scan-nodes:check", func() { checkScanNode(node) })
	} else {
		auditActor(actor, "scan_node.disable", node.Label, "")
	}
	return nil
}

func removeScanNode(actor string, node *db.ScanNode) error {
	if err := db.DeleteScanNode(node.ID); err != nil {
		return err
	}
	auditActor(actor, "scan_node.remove", node.Label, "")
	return nil
}

func apiDeleteScanNode(c *gin.Context) {
	node := scanNodeOf(c)
	if node == nil {
		return
	}
	if err := removeScanNode(currentUsername(c), node); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "deleted"})
}

func apiCheckScanNode(c *gin.Context) {
	node := scanNodeOf(c)
	if node == nil {
		return
	}
	utils.SafeGo("scan-nodes:check", func() { checkScanNode(node) })
	c.JSON(http.StatusOK, gin.H{"message": "check started"})
}
