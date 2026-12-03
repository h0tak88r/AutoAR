package main

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// TenantInfo is one row of the tenantctl registry (no secrets).
type TenantInfo struct {
	Subdomain string `json:"subdomain"`
	Email     string `json:"email"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
	Image     string `json:"image"`
}

// TenantManager runs the tenant lifecycle. The real impl shells tenantctl.sh
// and reads its registry; tests use a fake.
type TenantManager interface {
	List() ([]TenantInfo, error)
	Provision(sub, email string) (string, error) // returns tenantctl output (incl. first-login creds)
	Suspend(sub string) error
	Resume(sub string) error
	Deprovision(sub string, purge bool) error
	ContainerState(sub string) string // docker state, or "unknown"
}

// ExecManager shells tenantctl.sh and reads $CloudDir/tenants.tsv.
type ExecManager struct {
	Tenantctl string // path to tenantctl.sh
	CloudDir  string // AUTOAR_CLOUD_DIR (holds tenants.tsv, tenants.d/)
	Timeout   time.Duration
}

func (m *ExecManager) registryPath() string { return filepath.Join(m.CloudDir, "tenants.tsv") }

func (m *ExecManager) List() ([]TenantInfo, error) {
	f, err := os.Open(m.registryPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []TenantInfo
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first { // header
			first = false
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		if len(c) < 5 {
			continue
		}
		out = append(out, TenantInfo{Subdomain: c[0], Email: c[1], Status: c[2], CreatedAt: c[3], Image: c[4]})
	}
	return out, sc.Err()
}

func (m *ExecManager) run(args ...string) (string, error) {
	to := m.Timeout
	if to == 0 {
		to = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	out, err := exec.CommandContext(ctx, m.Tenantctl, args...).CombinedOutput()
	return string(out), err
}

func (m *ExecManager) Provision(sub, email string) (string, error) {
	return m.run("provision", sub, email)
}
func (m *ExecManager) Suspend(sub string) error { _, err := m.run("suspend", sub); return err }
func (m *ExecManager) Resume(sub string) error  { _, err := m.run("resume", sub); return err }

func (m *ExecManager) Deprovision(sub string, purge bool) error {
	args := []string{"deprovision", sub}
	if purge {
		args = append(args, "--purge")
	}
	_, err := m.run(args...)
	return err
}

func (m *ExecManager) ContainerState(sub string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Status}}", "tenant-"+sub).Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}
