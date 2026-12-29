package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	memoryInventoryTTL     = 5 * time.Second
	memoryInventoryTimeout = 10 * time.Second
	memoryMaxListBytes     = 8 << 20
	memoryMaxInspectBytes  = 2 << 20
	memoryMaxJSONDepth     = 64
)

// DockerMemorySnapshot is the aggregate configured-memory view of managed
// Docker containers. It reports configured limits, not measured RSS/peak
// usage. Stopped containers are included in ConfiguredLimitMiB; only running
// containers are included in RunningLimitMiB.
type DockerMemorySnapshot struct {
	InventoryReady      bool   `json:"inventory_ready"`
	ConfiguredLimitMiB  int64  `json:"configured_limit_mib"`
	RunningLimitMiB     int64  `json:"running_limit_mib"`
	UnknownComponents   int    `json:"unknown_components"`
	InventoryAgeSeconds int64  `json:"inventory_age_seconds"`
	InventoryError      string `json:"inventory_error,omitempty"`
	observedAt          time.Time
}

// StartMemoryObservation runs one read-only sampler for the lifetime of the
// runner. Refresh independently of health requests: Compose probes every five
// seconds, so refreshing only on cache misses would always serve stale data.
func (b *DockerBackend) StartMemoryObservation(ctx context.Context) {
	if !b.cfg.ObserveDockerMemory || ctx.Err() != nil {
		return
	}
	b.memoryOnce.Do(func() {
		go b.observeMemory(ctx)
	})
}

func (b *DockerBackend) observeMemory(ctx context.Context) {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		snap := &DockerMemorySnapshot{observedAt: time.Now()}
		fetchCtx, cancel := context.WithTimeout(ctx, memoryInventoryTimeout)
		b.collectDockerMemoryInventory(fetchCtx, snap)
		cancel()
		if ctx.Err() != nil {
			return
		}
		b.memory.Store(snap)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// MemorySnapshot reads a copy so a health request never waits on list/inspect.
func (b *DockerBackend) MemorySnapshot() *DockerMemorySnapshot {
	if !b.cfg.ObserveDockerMemory {
		return nil
	}
	cached := b.memory.Load()
	if cached == nil {
		return &DockerMemorySnapshot{InventoryError: "inventory pending"}
	}
	snap := *cached
	age := time.Since(snap.observedAt)
	snap.InventoryAgeSeconds = int64(age / time.Second)
	if age >= memoryInventoryTTL {
		snap.InventoryReady = false
		if snap.InventoryError == "" {
			snap.InventoryError = "inventory refresh pending"
		}
	}
	return &snap
}

func decodeDockerMemoryJSON(r io.Reader, maxBytes int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > maxBytes {
		return errors.New("response exceeds byte limit")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// Only the fields we decode into structs use encoding/json's case folding.
// Docker map keys (labels, volume paths, network names) are case sensitive.
type memoryFields map[string]memoryFields

var memoryResponseFields = memoryFields{
	"Id": nil, "Labels": nil,
	"Config": {"Labels": nil}, "HostConfig": {"Memory": nil, "MemorySwap": nil}, "State": {"Running": nil},
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var walk func(memoryFields, int) error
	walk = func(fields memoryFields, depth int) error {
		if depth > memoryMaxJSONDepth {
			return errors.New("docker response exceeds JSON nesting limit")
		}
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				tok, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := tok.(string)
				if !ok {
					return errors.New("invalid object key")
				}
				for field := range fields {
					if strings.EqualFold(key, field) {
						key = field
						break
					}
				}
				if seen[key] {
					return errors.New("duplicate JSON key")
				}
				seen[key] = true
				if err := walk(fields[key], depth+1); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for dec.More() {
				if err := walk(fields, depth+1); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = dec.Token()
		return err
	}
	return walk(memoryResponseFields, 0)
}

// A redirect could drop the managed-label filter or change the inspected ID.
// Use the Docker socket transport for exactly one GET without following it.
func (b *DockerBackend) memoryGET(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := b.http.Transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errors.New("unexpected Docker status")
	}
	return resp.Body, nil
}

func (b *DockerBackend) collectDockerMemoryInventory(ctx context.Context, snap *DockerMemorySnapshot) {
	filters, _ := json.Marshal(map[string][]string{
		"label": {LabelManagedBy + "=" + ManagedByRunner},
	})
	body, err := b.memoryGET(ctx, "/containers/json?all=true&filters="+url.QueryEscape(string(filters)))
	if err != nil {
		snap.InventoryError = "list containers failed"
		return
	}
	var list []struct {
		ID     string            `json:"Id"`
		Labels map[string]string `json:"Labels"`
	}
	err = decodeDockerMemoryJSON(body, memoryMaxListBytes, &list)
	body.Close()
	if err != nil || list == nil {
		snap.InventoryError = "decode container list failed"
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	for i, listed := range list {
		// Reject the whole group, regardless of which owner was listed first.
		if i > 0 && listed.ID != "" && list[i-1].ID == listed.ID {
			continue
		}
		if i+1 < len(list) && listed.ID != "" && list[i+1].ID == listed.ID {
			snap.recordUnknown("duplicate container list entry")
			continue
		}
		owner := listed.Labels[LabelManagedBy]
		if owner != "" && owner != ManagedByRunner {
			continue
		}
		if owner == "" || len(listed.ID) != 64 || !isValidHexToken(listed.ID) {
			snap.recordUnknown("malformed container list entry")
			continue
		}
		if ctx.Err() != nil {
			snap.recordUnknown("inventory timed out")
			continue
		}
		b.inspectMemoryComponent(ctx, listed.ID, snap)
	}
	snap.InventoryReady = snap.InventoryError == "" && snap.UnknownComponents == 0
}

func (s *DockerMemorySnapshot) recordUnknown(category string) {
	s.UnknownComponents++
	if s.InventoryError == "" {
		s.InventoryError = category
	}
	s.InventoryReady = false
}

func (b *DockerBackend) inspectMemoryComponent(ctx context.Context, id string, snap *DockerMemorySnapshot) {
	body, err := b.memoryGET(ctx, "/containers/"+id+"/json")
	if err != nil {
		snap.recordUnknown("inspect container failed")
		return
	}
	defer body.Close()
	var info struct {
		ID     string `json:"Id"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		HostConfig struct {
			Memory int64 `json:"Memory"`
		} `json:"HostConfig"`
		State struct {
			Running *bool `json:"Running"`
		} `json:"State"`
	}
	if err := decodeDockerMemoryJSON(body, memoryMaxInspectBytes, &info); err != nil {
		snap.recordUnknown("decode container inspect failed")
		return
	}
	if info.ID == "" || info.ID != id {
		snap.recordUnknown("container identity mismatch")
		return
	}
	if info.Config.Labels[LabelManagedBy] != ManagedByRunner {
		snap.recordUnknown("container ownership changed during inspection")
		return
	}
	if info.HostConfig.Memory <= 0 || info.State.Running == nil {
		snap.recordUnknown("unparseable container limits")
		return
	}
	// Round each positive byte limit up without overflowing on addition.
	mib := 1 + (info.HostConfig.Memory-1)/(1<<20)
	if snap.ConfiguredLimitMiB > math.MaxInt64-mib {
		snap.recordUnknown("unparseable container limits")
		return
	}
	snap.ConfiguredLimitMiB += mib
	if *info.State.Running {
		snap.RunningLimitMiB += mib
	}
}
