package api

import (
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"golang.org/x/crypto/ssh"
)

func nodeHostKeyCallback(node *db.ScanNode) ssh.HostKeyCallback {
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

func apiListScanNodes(c *gin.Context) {
	nodes, err := db.ListScanNodes()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	type row struct {
		ID             int64   `json:"id"`
		Label          string  `json:"label"`
		Host           string  `json:"host"`
		Port           int     `json:"port"`
		User           string  `json:"user"`
		Enabled        bool    `json:"enabled"`
		Healthy        bool    `json:"healthy"`
		NucleiVersion  string  `json:"nuclei_version,omitempty"`
		LastCheckAt    *string `json:"last_check_at,omitempty"`
		LastCheckError string  `json:"last_check_error,omitempty"`
		CreatedAt      string  `json:"created_at"`
	}
	out := make([]row, 0, len(nodes))
	for _, n := range nodes {
		r := row{
			ID: n.ID, Label: n.Label, Host: n.Host, Port: n.Port, User: n.User,
			Enabled: n.Enabled, Healthy: n.Healthy, NucleiVersion: n.NucleiVersion,
			LastCheckError: n.LastCheckError,
			CreatedAt:      n.CreatedAt.Format("2006-01-02T15:04:05Z"),
		}
		if n.LastCheckAt != nil {
			s := n.LastCheckAt.Format("2006-01-02T15:04:05Z")
			r.LastCheckAt = &s
		}
		out = append(out, r)
	}
	c.JSON(http.StatusOK, gin.H{"nodes": out})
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
	body.Label = strings.TrimSpace(body.Label)
	body.Host = strings.TrimSpace(body.Host)
	body.User = strings.TrimSpace(body.User)
	body.SSHKey = strings.TrimSpace(body.SSHKey)
	if body.Label == "" || body.Host == "" || body.SSHKey == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "label, host and ssh_key are required"})
		return
	}
	if body.Port <= 0 {
		body.Port = 22
	}
	if body.User == "" {
		body.User = "root"
	}
	keys, err := huntengine.Keys()
	if err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "scan node SSH keys are stored encrypted, and that needs " + huntengine.SecretEnv + " with at least 32 characters."})
		return
	}
	sealed, err := keys.Seal("scan_node:"+body.Label, body.SSHKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	id, err := db.InsertScanNode(db.ScanNode{
		Label: body.Label, Host: body.Host, Port: body.Port, User: body.User,
		SSHKey: sealed, Enabled: true,
	})
	if err != nil {
		if strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "unique") {
			c.JSON(http.StatusConflict, gin.H{"error": "a node called " + body.Label + " already exists"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "message": "scan node added"})
}

func apiToggleScanNode(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	node, err := db.GetScanNode(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	if err := db.SetScanNodeEnabled(id, !node.Enabled); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	status := "enabled"
	if node.Enabled {
		status = "disabled"
	}
	c.JSON(http.StatusOK, gin.H{"message": "node " + status, "enabled": !node.Enabled})
}

func apiDeleteScanNode(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	if err := db.DeleteScanNode(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "deleted"})
}

func apiCheckScanNode(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid id"})
		return
	}
	node, err := db.GetScanNode(id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
		return
	}
	go checkScanNodeHealth(node)
	c.JSON(http.StatusOK, gin.H{"message": "health check started"})
}

func checkScanNodeHealth(node *db.ScanNode) {
	keys, err := huntengine.Keys()
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "no encryption keys")
		return
	}
	raw, err := keys.Open("scan_node:"+node.Label, node.SSHKey)
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "failed to decrypt SSH key")
		return
	}
	signer, err := ssh.ParsePrivateKey([]byte(raw))
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "invalid SSH key: "+err.Error())
		return
	}
	config := &ssh.ClientConfig{
		User:            node.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: nodeHostKeyCallback(node),
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "SSH connect failed: "+err.Error())
		return
	}
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "SSH session failed: "+err.Error())
		return
	}
	defer session.Close()

	out, err := session.CombinedOutput("nuclei -version 2>&1 | head -1")
	if err != nil {
		_ = db.SetScanNodeHealth(node.ID, false, "", "nuclei not found: "+err.Error())
		return
	}
	version := strings.TrimSpace(string(out))
	if version == "" {
		version = "unknown"
	}
	_ = db.SetScanNodeHealth(node.ID, true, version, "")
	log.Printf("[scan-nodes] node %q (%s) healthy: %s", node.Label, addr, version)
}

func ScanNodeSSHClient(node *db.ScanNode) (*ssh.Client, error) {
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
		HostKeyCallback: nodeHostKeyCallback(node),
		Timeout:         30 * time.Second,
	}
	addr := net.JoinHostPort(node.Host, strconv.Itoa(node.Port))
	return ssh.Dial("tcp", addr, config)
}
