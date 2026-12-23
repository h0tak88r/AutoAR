package r2storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// Bucket is a handle to one named bucket of the configured R2 account.
type Bucket struct {
	client *s3.Client
	name   string
}

// OpenBucket returns a handle for the named bucket on the configured R2 account.
func OpenBucket(name string) (*Bucket, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("bucket name is empty")
	}
	if !IsEnabled() {
		return nil, errors.New("R2 storage is not enabled (set USE_R2_STORAGE and the R2_* credentials)")
	}
	client, cfg := r2Snapshot()
	if client == nil || cfg == nil {
		return nil, errors.New("R2 client not initialized")
	}
	return &Bucket{client: client, name: name}, nil
}

// Name returns the bucket name.
func (b *Bucket) Name() string { return b.name }

// Put uploads body under key. size must be the exact byte length of body.
func (b *Bucket) Put(ctx context.Context, key string, body io.Reader, size int64, contentType string) error {
	key = cleanKey(key)
	if key == "" {
		return errors.New("empty object key")
	}
	in := &s3.PutObjectInput{
		Bucket:        aws.String(b.name),
		Key:           aws.String(key),
		Body:          body,
		ContentLength: aws.Int64(size),
	}
	if contentType != "" {
		in.ContentType = aws.String(contentType)
	}
	if _, err := b.client.PutObject(ctx, in); err != nil {
		return fmt.Errorf("put %s/%s: %w", b.name, key, err)
	}
	return nil
}

// Get opens an object for streaming. The caller must Close the result. The error
// is an os.ErrNotExist when the bucket has no such object, and only then.
func (b *Bucket) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	key = cleanKey(key)
	if key == "" {
		return nil, errors.New("empty object key")
	}
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(b.name),
		Key:    aws.String(key),
	})
	var absent *types.NoSuchKey
	if errors.As(err, &absent) {
		return nil, fmt.Errorf("get %s/%s: %w", b.name, key, os.ErrNotExist)
	}
	if err != nil {
		return nil, fmt.Errorf("get %s/%s: %w", b.name, key, err)
	}
	return out.Body, nil
}

// ListedObject is one object of a bucket.
type ListedObject struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// List returns every object under prefix, following pagination.
func (b *Bucket) List(ctx context.Context, prefix string) ([]ListedObject, error) {
	in := &s3.ListObjectsV2Input{Bucket: aws.String(b.name)}
	if p := cleanKey(prefix); p != "" {
		in.Prefix = aws.String(p)
	}
	var out []ListedObject
	pager := s3.NewListObjectsV2Paginator(b.client, in)
	for pager.HasMorePages() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list %s/%s: %w", b.name, prefix, err)
		}
		for _, o := range page.Contents {
			lo := ListedObject{Key: aws.ToString(o.Key)}
			if o.Size != nil {
				lo.Size = *o.Size
			}
			if o.LastModified != nil {
				lo.LastModified = o.LastModified.UTC()
			} else {
				lo.LastModified = time.Time{}
			}
			out = append(out, lo)
		}
	}
	return out, nil
}

// Delete removes the given keys. Keys that no longer exist are not an error.
func (b *Bucket) Delete(ctx context.Context, keys []string) error {
	var first error
	for _, k := range keys {
		k = cleanKey(k)
		if k == "" {
			continue
		}
		if _, err := b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(b.name),
			Key:    aws.String(k),
		}); err != nil && first == nil {
			first = fmt.Errorf("delete %s/%s: %w", b.name, k, err)
		}
	}
	return first
}

func cleanKey(k string) string {
	return strings.TrimPrefix(strings.TrimSpace(k), "/")
}
