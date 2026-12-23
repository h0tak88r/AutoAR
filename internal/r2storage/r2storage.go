package r2storage

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/h0tak88r/AutoAR/internal/logger"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

var (
	// mu guards the package-level state below. Reload() (dashboard Settings
	// save) mutates it while scan goroutines concurrently call the exported
	// functions — without the lock a caller can pass IsEnabled() on stale state
	// and then deref a nil client.
	mu        sync.RWMutex
	r2Client  *s3.Client
	r2Config  *R2Config
	isEnabled bool
)

// r2Snapshot returns a consistent (client, config) pair captured under one read
// lock, so a caller never sees a config from one Reload generation paired with
// a client (or nil) from another.
func r2Snapshot() (*s3.Client, *R2Config) {
	mu.RLock()
	defer mu.RUnlock()
	return r2Client, r2Config
}

// r2ctxBg returns a background context with a 10-minute timeout for R2 I/O.
func r2ctxBg() context.Context {
	return context.Background()
}

// R2Config holds Cloudflare R2 configuration
type R2Config struct {
	Enabled     bool
	AccountID   string
	AccessKeyID string
	SecretKey   string
	Endpoint    string
}

// LoadConfig loads R2 configuration from environment variables
func LoadConfig() *R2Config {
	useR2 := os.Getenv("USE_R2_STORAGE")
	if useR2 != "true" && useR2 != "1" {
		return &R2Config{Enabled: false}
	}

	config := &R2Config{
		Enabled:     true,
		AccountID:   os.Getenv("R2_ACCOUNT_ID"),
		AccessKeyID: os.Getenv("R2_ACCESS_KEY_ID"),
		SecretKey:   os.Getenv("R2_SECRET_KEY"),
	}

	// Build R2 endpoint URL
	if config.AccountID != "" {
		config.Endpoint = fmt.Sprintf("https://%s.r2.cloudflarestorage.com", config.AccountID)
	}

	// Validate required fields
	if config.AccountID == "" || config.AccessKeyID == "" || config.SecretKey == "" {
		logger.GetLogger().Infof("[R2]   R2 storage enabled but missing required configuration")
		config.Enabled = false
		return config
	}

	// Build the client BEFORE publishing the new state, so readers either see
	// the old (working) generation or the fully-built new one — never
	// enabled-with-nil-client.
	client := buildR2Client(config)
	if client == nil {
		logger.GetLogger().Infof("[R2]   Failed to initialize R2 client (missing config or AWS config load failed)")
		config.Enabled = false
		mu.Lock()
		isEnabled = false
		mu.Unlock()
		return config
	}

	mu.Lock()
	isEnabled = true
	r2Config = config
	r2Client = client
	mu.Unlock()

	logger.GetLogger().Infof("[R2] [ + ]R2 storage initialized")
	return config
}

// buildR2Client constructs the S3-compatible R2 client for a config.
func buildR2Client(r2cfg *R2Config) *s3.Client {
	if r2cfg == nil || !r2cfg.Enabled {
		return nil
	}

	// Create custom resolver for R2 endpoint
	customResolver := aws.EndpointResolverWithOptionsFunc(func(service, region string, options ...interface{}) (aws.Endpoint, error) {
		if service == s3.ServiceID {
			return aws.Endpoint{
				URL:           r2cfg.Endpoint,
				SigningRegion: "auto",
			}, nil
		}
		return aws.Endpoint{}, fmt.Errorf("unknown endpoint requested")
	})

	// Load AWS config with R2 credentials
	cfg, err := config.LoadDefaultConfig(r2ctxBg(),
		config.WithEndpointResolverWithOptions(customResolver),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			r2cfg.AccessKeyID,
			r2cfg.SecretKey,
			"",
		)),
		config.WithRegion("auto"),
	)
	if err != nil {
		return nil
	}

	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.UsePathStyle = true
	})
}

// IsEnabled returns whether R2 storage is enabled
func IsEnabled() bool {
	client, cfg := r2Snapshot()
	if cfg == nil {
		// Lazy first-use init (mainly CLI runs); API mode calls LoadConfig at boot.
		LoadConfig()
		client, cfg = r2Snapshot()
	}
	mu.RLock()
	enabled := isEnabled
	mu.RUnlock()
	return enabled && cfg != nil && cfg.Enabled && client != nil
}

// Reload re-reads the R2 configuration from the environment and rebuilds the
// client, so changes made from the dashboard Settings page (R2_* / USE_R2_STORAGE)
// take effect immediately instead of only after a restart. The config and client
// are otherwise cached after first use (see LoadConfig/IsEnabled). Safe to call
// when R2 is being turned off — it resets to the disabled state.
func Reload() {
	mu.Lock()
	isEnabled = false
	r2Client = nil
	r2Config = nil
	mu.Unlock()
	LoadConfig() // repopulates the published state from current env under its own lock
}
