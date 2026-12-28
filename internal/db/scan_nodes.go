package db

import "time"

// ScanNode is a remote VPS that runs nuclei and other heavy scans.
type ScanNode struct {
	ID             int64
	Label          string
	Host           string // hostname or IP
	Port           int    // SSH port
	User           string // SSH username
	SSHKey         string // sealed with AUTOAR_HUNT_SECRET
	HostKey        string // TOFU SSH host key (base64 public key)
	Enabled        bool
	Healthy        bool
	NucleiVersion  string
	LastCheckAt    *time.Time
	LastCheckError string
	CreatedAt      time.Time
}

func ListScanNodes() ([]ScanNode, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListScanNodes()
}

func InsertScanNode(n ScanNode) (int64, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.InsertScanNode(n)
}

func UpdateScanNode(n ScanNode) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.UpdateScanNode(n)
}

func SetScanNodeEnabled(id int64, enabled bool) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeEnabled(id, enabled)
}

func SetScanNodeHealth(id int64, healthy bool, nucleiVersion, checkError string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeHealth(id, healthy, nucleiVersion, checkError)
}

func SetScanNodeHostKey(id int64, hostKey string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeHostKey(id, hostKey)
}

func DeleteScanNode(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.DeleteScanNode(id)
}

func GetScanNode(id int64) (*ScanNode, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetScanNode(id)
}

func HealthyScanNodes() ([]ScanNode, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.HealthyScanNodes()
}
