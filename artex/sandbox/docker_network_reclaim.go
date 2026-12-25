package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// reclaimTimeout bounds one reclaimTaskNetworks: a task's command waits for it.
const reclaimTimeout = 30 * time.Second

var errAddressPoolsFull = errors.New("docker has no free network address range left")

// addressPoolsFull recognises Docker's error for default address pools without
// a free subnet. The second wording is that of older engines.
func addressPoolsFull(msg string) bool {
	return strings.Contains(msg, "all predefined address pools have been fully subnetted") ||
		strings.Contains(msg, "could not find an available, non-overlapping IPv4 address pool")
}

// reclaimTaskNetworks removes the networks of tracked tasks that no container
// is attached to, and returns how many. Such a network is left when its
// containers were removed behind the runner's back, or by a delete that failed
// halfway. The task's next command creates it again.
//
// A task whose lifecycle lock is taken is being set up or cleaned up and is
// skipped without waiting, so a caller may hold the lock of its own task.
func (b *DockerBackend) reclaimTaskNetworks(ctx context.Context) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, reclaimTimeout)
	defer cancel()
	select {
	case b.reclaiming <- struct{}{}:
		defer func() { <-b.reclaiming }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}

	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner, LabelTask},
	})
	var networks []struct {
		ID     string `json:"Id"`
		Name   string
		Labels map[string]string
	}
	if err := b.dockerList(ctx, "/networks?filters="+url.QueryEscape(string(filters)), &networks); err != nil {
		return 0, fmt.Errorf("list task networks: %w", err)
	}
	// Sort out the networks in use before taking any lock, so that a slow Docker
	// does not hold up the stop of a running task. A task that got a worker since
	// then has another generation and is skipped.
	_, generations, _ := b.taskInventory()
	containers, err := b.listNetworkUsers(ctx)
	if err != nil {
		return 0, err
	}
	removed := 0
	var errs []error
	for _, n := range networks {
		// Do not rely on the engine's filter for what may be deleted.
		taskID := n.Labels[LabelTask]
		if n.ID == "" || n.Labels[LabelManagedBy] != ManagedByRunner || n.Name != b.cfg.TaskNetPrefix+taskID ||
			networkInUse(containers, n.ID, n.Name) {
			continue
		}
		ok, err := b.reclaimTaskNetwork(ctx, taskID, generations[taskID], n.ID, n.Name)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			removed++
			log.Printf("[runner] removed unused network %s", n.Name)
		}
	}
	return removed, errors.Join(errs...)
}

// reclaimTaskNetwork holds the task's lifecycle lock from a new container check
// to the removal, so no container of the task can be attached in between. It
// removes by ID, never a newer network of the same name.
func (b *DockerBackend) reclaimTaskNetwork(ctx context.Context, taskID, generation, id, name string) (bool, error) {
	b.mu.Lock()
	tc := b.tasks[taskID]
	b.mu.Unlock()
	if tc == nil || !tc.cleanupMu.TryLock() {
		return false, nil
	}
	defer tc.cleanupMu.Unlock()
	b.mu.Lock()
	current := b.tasks[taskID] == tc && tc.generation == generation
	b.mu.Unlock()
	if !current {
		return false, nil
	}
	containers, err := b.listNetworkUsers(ctx)
	if err != nil || networkInUse(containers, id, name) {
		return false, err
	}
	if err := b.removeNetwork(ctx, id); err != nil {
		return false, err
	}
	return true, nil
}

// networkUser is what the container list tells about a container's networks.
type networkUser struct {
	HostConfig      struct{ NetworkMode string }
	NetworkSettings struct {
		Networks map[string]struct{ NetworkID string }
	}
}

// listNetworkUsers lists every container, running or stopped and whoever created
// it. A network inspect lists only running ones, and a stopped container cannot
// start again without its network.
func (b *DockerBackend) listNetworkUsers(ctx context.Context) ([]networkUser, error) {
	var list []networkUser
	if err := b.dockerList(ctx, "/containers/json?all=true", &list); err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}
	return list, nil
}

// networkInUse reports whether a container is on the network. One that never
// started may carry the network's name but not its ID.
func networkInUse(containers []networkUser, id, name string) bool {
	for _, c := range containers {
		if c.HostConfig.NetworkMode == name || c.HostConfig.NetworkMode == id {
			return true
		}
		for key, ep := range c.NetworkSettings.Networks {
			if key == name || key == id || ep.NetworkID == id {
				return true
			}
		}
	}
	return false
}

func (b *DockerBackend) dockerList(ctx context.Context, path string, out any) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
