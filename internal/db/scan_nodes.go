package db

import "time"

// ScanNode is another server that runs scans (internal/scannode).
type ScanNode struct {
	ID             int64
	Label          string
	Host           string // host name or IP
	Port           int    // SSH port
	User           string // SSH user
	SSHKey         string // sealed with AUTOAR_HUNT_SECRET
	HostKey        string // the node's SSH host key as it was at the first connection
	Enabled        bool
	FullScans      int    // nuclei sweeps over all hosts it runs at once
	Healthy        bool   // the last check passed
	Version        string // of AutoAR, at the last check that passed
	PulledImage    string // the image AutoAR downloaded there, and may remove again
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

func SetScanNodeEnabled(id int64, enabled bool) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeEnabled(id, enabled)
}

func SetScanNodeFullScans(id int64, n int) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeFullScans(id, n)
}

// SetScanNodeHealth saves a check. An empty version keeps the one of the last good check.
func SetScanNodeHealth(id int64, healthy bool, version, checkError string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeHealth(id, healthy, version, checkError)
}

func SetScanNodeImage(id int64, image string) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetScanNodeImage(id, image)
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
