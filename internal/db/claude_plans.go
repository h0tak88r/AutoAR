package db

import "time"

// ClaudePlan is a Claude subscription account that hunts can use.
type ClaudePlan struct {
	ID          int64
	Label       string
	Token       string // sealed with AUTOAR_HUNT_SECRET
	Owner       string // username of the person who added it
	Enabled     bool
	LastUsedAt  *time.Time
	CreatedAt   time.Time
}

func ListClaudePlans() ([]ClaudePlan, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListClaudePlans()
}

func ListClaudePlansOf(owner string) ([]ClaudePlan, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.ListClaudePlansOf(owner)
}

func InsertClaudePlan(p ClaudePlan) (int64, error) {
	if err := Init(); err != nil {
		return 0, err
	}
	return dbInstance.InsertClaudePlan(p)
}

func SetClaudePlanEnabled(id int64, enabled bool) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.SetClaudePlanEnabled(id, enabled)
}

func TouchClaudePlan(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.TouchClaudePlan(id)
}

func DeleteClaudePlan(id int64) error {
	if err := Init(); err != nil {
		return err
	}
	return dbInstance.DeleteClaudePlan(id)
}

func GetClaudePlan(id int64) (*ClaudePlan, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.GetClaudePlan(id)
}

func EnabledClaudePlanTokens() ([]ClaudePlanToken, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	return dbInstance.EnabledClaudePlanTokens()
}

// ClaudePlanToken is what the engine needs: an id and the sealed token.
type ClaudePlanToken struct {
	ID    int64
	Token string
}
