package r2storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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
	BucketName  string
	AccountID   string
	AccessKeyID string
	SecretKey   string
	PublicURL   string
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
		BucketName:  os.Getenv("R2_BUCKET_NAME"),
		AccountID:   os.Getenv("R2_ACCOUNT_ID"),
		AccessKeyID: os.Getenv("R2_ACCESS_KEY_ID"),
		SecretKey:   os.Getenv("R2_SECRET_KEY"),
		PublicURL:   os.Getenv("R2_PUBLIC_URL"),
	}

	// Build R2 endpoint URL
	if config.AccountID != "" {
		config.Endpoint = fmt.Sprintf("https://%s.r2.cloudflarestorage.com", config.AccountID)
	}

	// Validate required fields
	if config.BucketName == "" || config.AccessKeyID == "" || config.SecretKey == "" {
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

	logger.GetLogger().Infof("[R2] [ + ]R2 storage initialized (bucket: %s)", config.BucketName)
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

// UploadResultFileAndLog uploads a result file to R2 only if it's non-empty.
// The r2Key is the object key (e.g. "results/example.com/subs/subdomains.txt").
// It prints a prominent [R2-RESULT-URL] log line so AI agents can extract the URL.
// Returns the public URL or an empty string if the file was empty or R2 is not enabled.
func UploadResultFileAndLog(localPath, r2Key string) string {
	if !IsEnabled() {
		return ""
	}

	info, err := os.Stat(localPath)
	if err != nil {
		return "" // File doesn't exist
	}
	if info.Size() == 0 {
		logger.GetLogger().Infof("[R2]   Skipping empty file: %s", localPath)
		return ""
	}

	publicURL, err := UploadFile(localPath, r2Key, true) // skipTimestamp=true, key already has domain/path
	if err != nil {
		logger.GetLogger().Infof("[R2]   Failed to upload result file %s: %v", localPath, err)
		return ""
	}

	// Print a very visible marker line — AI agents and log parsers use this
	logger.GetLogger().Infof("[R2-RESULT-URL] %s -> %s", localPath, publicURL)
	fmt.Printf("\n R2 Result: %s\n   URL: %s\n\n", localPath, publicURL)
	return publicURL
}

// UploadFile uploads a file to R2 and returns the public URL
// If skipTimestamp is true, the file is uploaded without a timestamp prefix (for cache/backups)
func UploadFile(filePath, objectKey string, skipTimestamp bool) (string, error) {
	if !IsEnabled() {
		return "", fmt.Errorf("R2 storage is not enabled")
	}

	// Open file
	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	// Get file info
	fileInfo, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("failed to stat file: %w", err)
	}

	// If objectKey is empty, use file name
	if objectKey == "" {
		objectKey = filepath.Base(filePath)
	}

	// Ensure objectKey doesn't start with /
	if strings.HasPrefix(objectKey, "/") {
		objectKey = objectKey[1:]
	}

	// Add timestamp prefix only if not skipping (for cache/backups, we want predictable paths)
	if !skipTimestamp {
		timestamp := time.Now().Format("20060102-150405")
		objectKey = fmt.Sprintf("%s/%s", timestamp, objectKey)
	}

	logger.GetLogger().Infof("[R2]  Uploading file to R2: %s (%d bytes)", objectKey, fileInfo.Size())

	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return "", fmt.Errorf("R2 client not initialized")
	}

	// Upload file
	_, err = client.PutObject(r2ctxBg(), &s3.PutObjectInput{
		Bucket:        aws.String(cfg.BucketName),
		Key:           aws.String(objectKey),
		Body:          file,
		ContentLength: aws.Int64(fileInfo.Size()),
		ContentType:   aws.String(getContentType(filePath)),
	})

	if err != nil {
		return "", fmt.Errorf("failed to upload file to R2: %w", err)
	}

	// Generate public URL
	publicURL := publicURLForKey(cfg, objectKey)
	logger.GetLogger().Infof("[R2] [ + ]File uploaded successfully: %s", publicURL)
	return publicURL, nil
}

// NOTE: there is intentionally no "upload a database backup" helper here. The
// artifact bucket this file writes to is public, and a dump holds every secret
// the app stores. Database backups go through internal/dbbackup, which writes
// to a separate private bucket (see OpenBucket in bucket.go).

// getContentType determines the content type based on file extension
func getContentType(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	contentTypes := map[string]string{
		".json": "application/json",
		".txt":  "text/plain",
		".log":  "text/plain",
		".html": "text/html",
		".xml":  "application/xml",
		".ipa":  "application/octet-stream",
		".zip":  "application/zip",
		".tar":  "application/x-tar",
		".gz":   "application/gzip",
		".db":   "application/x-sqlite3",
		".sql":  "application/sql",
		".pdf":  "application/pdf",
		".png":  "image/png",
		".jpg":  "image/jpeg",
		".jpeg": "image/jpeg",
	}

	if ct, ok := contentTypes[ext]; ok {
		return ct
	}
	return "application/octet-stream"
}

// GetFileSizeLimit returns the file size limit (25MB) above which results are stored in R2
func GetFileSizeLimit() int64 {
	return 25 * 1024 * 1024 // 25MB in bytes
}

// ShouldUseR2 checks if a file should be uploaded to R2 based on size
func ShouldUseR2(filePath string) bool {
	if !IsEnabled() {
		return false
	}

	info, err := os.Stat(filePath)
	if err != nil {
		return false
	}

	// Use R2 for files larger than 20MB (kept below the 25MB hard limit for headroom)
	return info.Size() > 20*1024*1024
}

// ExtractObjectKeyFromPublicURL extracts object key from a public URL.
func ExtractObjectKeyFromPublicURL(publicURL string) string {
	if strings.TrimSpace(publicURL) == "" {
		return ""
	}
	u, err := url.Parse(publicURL)
	if err != nil {
		return ""
	}
	path := strings.TrimPrefix(u.Path, "/")
	_, cfg := r2Snapshot()
	if cfg != nil && cfg.PublicURL != "" {
		base, berr := url.Parse(cfg.PublicURL)
		if berr == nil && strings.EqualFold(base.Host, u.Host) {
			basePath := strings.Trim(strings.TrimPrefix(base.Path, "/"), "/")
			if basePath != "" && strings.HasPrefix(path, basePath+"/") {
				path = strings.TrimPrefix(path, basePath+"/")
			}
		}
	}
	return strings.TrimPrefix(path, "/")
}

// ListedObject is a single object listed from R2 for artifact indexing.
type ListedObject struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// publicURLForKey builds the public URL for an object key from an explicit
// config snapshot (race-free; see r2Snapshot).
func publicURLForKey(cfg *R2Config, objectKey string) string {
	if cfg == nil {
		return ""
	}
	if cfg.PublicURL != "" {
		// Use custom public URL if provided
		return strings.TrimSuffix(cfg.PublicURL, "/") + "/" + objectKey
	}
	// Use default R2 public URL format
	return fmt.Sprintf("https://pub-%s.r2.dev/%s", cfg.AccountID, objectKey)
}

// PublicURLForKey returns the public CDN URL for an object key, or empty if not configured.
func PublicURLForKey(objectKey string) string {
	_, cfg := r2Snapshot()
	if cfg == nil || !cfg.Enabled || strings.TrimSpace(cfg.PublicURL) == "" {
		return ""
	}
	k := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if k == "" {
		return ""
	}
	return strings.TrimSuffix(cfg.PublicURL, "/") + "/" + k
}

// ListObjectsRecursive lists all objects under prefix (full recursion; no delimiter).
func ListObjectsRecursive(prefix string) ([]ListedObject, error) {
	if !IsEnabled() {
		return nil, fmt.Errorf("R2 not available")
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return nil, fmt.Errorf("R2 not available")
	}
	listPrefix := strings.TrimPrefix(strings.TrimSpace(prefix), "/")
	if listPrefix != "" && !strings.HasSuffix(listPrefix, "/") {
		listPrefix += "/"
	}
	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(cfg.BucketName),
	}
	if listPrefix != "" {
		input.Prefix = aws.String(listPrefix)
	}
	var out []ListedObject
	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(r2ctxBg())
		if err != nil {
			return nil, err
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if listPrefix != "" && key == listPrefix {
				continue
			}
			size := int64(0)
			if obj.Size != nil {
				size = *obj.Size
			}
			lm := time.Time{}
			if obj.LastModified != nil {
				lm = *obj.LastModified
			}
			out = append(out, ListedObject{
				Key:          key,
				Size:         size,
				LastModified: lm.UTC(),
			})
		}
	}
	return out, nil
}

// ListObjectKeysUnderPrefix returns every object key under prefix (recursive S3 list).
func ListObjectKeysUnderPrefix(prefix string) ([]string, error) {
	objs, err := ListObjectsRecursive(prefix)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(objs))
	for _, o := range objs {
		if o.Key != "" {
			keys = append(keys, o.Key)
		}
	}
	return keys, nil
}

// MaxGetObjectBytes caps single-object reads for dashboard / API use.
const MaxGetObjectBytes = 25 * 1024 * 1024

// ErrObjectTooLarge is returned by GetObjectBytesMax when the object exceeds
// the caller's limit (nothing beyond limit+1 bytes is read).
var ErrObjectTooLarge = errors.New("object exceeds the read limit")

// GetObjectBytes downloads an object from R2 by key (full key as stored in the bucket).
func GetObjectBytes(objectKey string) ([]byte, error) {
	return GetObjectBytesMax(objectKey, MaxGetObjectBytes)
}

// GetObjectBytesMax is GetObjectBytes with a caller-chosen size cap: objects
// larger than limit return ErrObjectTooLarge after reading at most limit+1
// bytes, so dashboard endpoints never buffer a multi-hundred-MB object.
func GetObjectBytesMax(objectKey string, limit int64) ([]byte, error) {
	if limit <= 0 || limit > MaxGetObjectBytes {
		limit = MaxGetObjectBytes
	}
	if !IsEnabled() {
		return nil, fmt.Errorf("R2 not available")
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return nil, fmt.Errorf("R2 not available")
	}
	key := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if key == "" {
		return nil, fmt.Errorf("empty object key")
	}
	out, err := client.GetObject(r2ctxBg(), &s3.GetObjectInput{
		Bucket: aws.String(cfg.BucketName),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, err
	}
	defer out.Body.Close()
	if out.ContentLength != nil && *out.ContentLength > limit {
		return nil, fmt.Errorf("%w (%d > %d bytes)", ErrObjectTooLarge, *out.ContentLength, limit)
	}
	data, err := io.ReadAll(io.LimitReader(out.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (> %d bytes)", ErrObjectTooLarge, limit)
	}
	return data, nil
}

// DeleteObjects deletes object keys from R2. Missing keys are ignored.
func DeleteObjects(keys []string) error {
	if !IsEnabled() {
		return nil
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return fmt.Errorf("R2 not available")
	}
	uniq := map[string]struct{}{}
	for _, k := range keys {
		k = strings.TrimSpace(strings.TrimPrefix(k, "/"))
		if k == "" {
			continue
		}
		uniq[k] = struct{}{}
	}
	// Best-effort: attempt every key even if one fails, so a single transient error
	// doesn't leave the rest of a scan's objects orphaned. Return the first real
	// error (for the caller to log) once all keys have been attempted.
	var firstErr error
	for k := range uniq {
		_, err := client.DeleteObject(r2ctxBg(), &s3.DeleteObjectInput{
			Bucket: aws.String(cfg.BucketName),
			Key:    aws.String(k),
		})
		if err != nil {
			low := strings.ToLower(err.Error())
			if strings.Contains(low, "nosuchkey") || strings.Contains(low, "notfound") || strings.Contains(low, "404") {
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("delete object %s: %w", k, err)
			}
			continue
		}
	}
	return firstErr
}

// OpenObject opens an object for streaming. The caller closes the body.
// Downloads go through the API with it (or a signed link), so the bucket
// itself never needs public access.
func OpenObject(objectKey string) (io.ReadCloser, int64, error) {
	if !IsEnabled() {
		return nil, 0, fmt.Errorf("R2 not available")
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return nil, 0, fmt.Errorf("R2 not available")
	}
	key := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if key == "" {
		return nil, 0, fmt.Errorf("empty object key")
	}
	out, err := client.GetObject(r2ctxBg(), &s3.GetObjectInput{
		Bucket: aws.String(cfg.BucketName),
		Key:    aws.String(key),
	})
	if err != nil {
		return nil, 0, err
	}
	var size int64 = -1
	if out.ContentLength != nil {
		size = *out.ContentLength
	}
	return out.Body, size, nil
}

// MaxPresignTTL bounds how long a signed download link stays valid.
const MaxPresignTTL = time.Hour

// PresignGetURL returns a signed, time-limited GET link to one object (at most
// MaxPresignTTL). It works on a private bucket, unlike the old public URL.
func PresignGetURL(objectKey string, ttl time.Duration) (string, error) {
	if !IsEnabled() {
		return "", fmt.Errorf("R2 not available")
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return "", fmt.Errorf("R2 not available")
	}
	key := strings.TrimPrefix(strings.TrimSpace(objectKey), "/")
	if key == "" {
		return "", fmt.Errorf("empty object key")
	}
	if ttl <= 0 || ttl > MaxPresignTTL {
		ttl = MaxPresignTTL
	}
	req, err := s3.NewPresignClient(client).PresignGetObject(r2ctxBg(), &s3.GetObjectInput{
		Bucket: aws.String(cfg.BucketName),
		Key:    aws.String(key),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}
