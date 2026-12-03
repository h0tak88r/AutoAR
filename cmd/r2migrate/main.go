// Command r2migrate copies every object from one Cloudflare R2 bucket to
// another in the same account, server side.
//
// Same-account CopyObject never moves bytes through this machine, so there is
// no egress charge and no local disk use. Credentials come from the
// environment only, never a flag, so they do not land in a shell history or a
// process listing.
//
//	R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_KEY   source (and destination,
//	                                                 unless overridden)
//	R2_DST_ACCESS_KEY_ID, R2_DST_SECRET_KEY          destination, when the
//	                                                 buckets need separate keys
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func clientFor(account, keyID, secret string) *s3.Client {
	return s3.New(s3.Options{
		Region:       "auto",
		BaseEndpoint: aws.String(fmt.Sprintf("https://%s.r2.cloudflarestorage.com", account)),
		Credentials:  credentials.NewStaticCredentialsProvider(keyID, secret, ""),
		UsePathStyle: true,
	})
}

type objInfo struct {
	key      string
	size     int64
	etag     string
	modified time.Time
}

// listAll pages through a bucket. R2 returns at most 1000 keys per call.
func listAll(ctx context.Context, c *s3.Client, bucket string) ([]objInfo, error) {
	var out []objInfo
	var token *string
	for {
		page, err := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(bucket),
			ContinuationToken: token,
		})
		if err != nil {
			return out, err
		}
		for _, o := range page.Contents {
			out = append(out, objInfo{
				key:      aws.ToString(o.Key),
				size:     aws.ToInt64(o.Size),
				etag:     strings.Trim(aws.ToString(o.ETag), `"`),
				modified: aws.ToTime(o.LastModified),
			})
		}
		if page.IsTruncated == nil || !*page.IsTruncated {
			break
		}
		token = page.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

func human(n int64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	v, units := float64(n), []string{"KB", "MB", "GB", "TB"}
	for _, s := range units {
		v /= u
		if v < u {
			return fmt.Sprintf("%.1f %s", v, s)
		}
	}
	return fmt.Sprintf("%.1f PB", v/u)
}

// describe reports what a credential can actually do with a bucket, which is
// the thing worth knowing before a migration: a token scoped to one bucket
// lists it happily and refuses the other.
func describe(ctx context.Context, c *s3.Client, bucket, label string) ([]objInfo, bool) {
	objs, err := listAll(ctx, c, bucket)
	if err != nil {
		var ae interface{ ErrorCode() string }
		code := ""
		if errors.As(err, &ae) {
			code = ae.ErrorCode()
		}
		fmt.Printf("%-12s %-10s UNREACHABLE  %s\n", label, bucket, firstLine(err.Error()))
		if code != "" {
			fmt.Printf("%-12s %-10s error code: %s\n", "", "", code)
		}
		return nil, false
	}
	var total int64
	for _, o := range objs {
		total += o.size
	}
	fmt.Printf("%-12s %-10s OK  %d objects, %s\n", label, bucket, len(objs), human(total))
	return objs, true
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// hashObject streams an object through sha256 without holding it in memory or
// writing it to disk.
func hashObject(ctx context.Context, c *s3.Client, bucket, key string) (string, error) {
	out, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		return "", err
	}
	defer out.Body.Close()
	h := sha256.New()
	if _, err := io.Copy(h, out.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	var (
		src     = flag.String("src", "", "source bucket")
		dst     = flag.String("dst", "", "destination bucket")
		mode    = flag.String("mode", "probe", "probe | copy | verify")
		prefix  = flag.String("prefix", "", "only keys under this prefix")
		dryRun  = flag.Bool("dry-run", false, "with -mode copy, report what would be copied")
		workers = flag.Int("workers", 8, "parallel copies")
	)
	flag.Parse()

	account := os.Getenv("R2_ACCOUNT_ID")
	keyID, secret := os.Getenv("R2_ACCESS_KEY_ID"), os.Getenv("R2_SECRET_KEY")
	if account == "" || keyID == "" || secret == "" {
		fmt.Fprintln(os.Stderr, "set R2_ACCOUNT_ID, R2_ACCESS_KEY_ID and R2_SECRET_KEY")
		os.Exit(2)
	}
	if *src == "" || *dst == "" {
		fmt.Fprintln(os.Stderr, "-src and -dst are required")
		os.Exit(2)
	}
	srcC := clientFor(account, keyID, secret)
	dstC := srcC
	if dk, ds := os.Getenv("R2_DST_ACCESS_KEY_ID"), os.Getenv("R2_DST_SECRET_KEY"); dk != "" && ds != "" {
		dstC = clientFor(account, dk, ds)
		fmt.Println("destination uses its own credentials")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()

	fmt.Printf("account %s\n\n", account)
	srcObjs, srcOK := describe(ctx, srcC, *src, "source")
	dstObjs, dstOK := describe(ctx, dstC, *dst, "destination")
	fmt.Println()

	switch *mode {
	case "probe":
		if !srcOK || !dstOK {
			fmt.Println("this credential cannot see both buckets; a copy needs read on the source and write on the destination")
			os.Exit(1)
		}
		// Writability is the half listing cannot prove.
		probeKey := ".r2migrate-write-probe"
		if _, err := dstC.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(*dst), Key: aws.String(probeKey),
			Body: strings.NewReader("probe"),
		}); err != nil {
			fmt.Printf("destination %s is NOT writable: %s\n", *dst, firstLine(err.Error()))
			os.Exit(1)
		}
		_, _ = dstC.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(*dst), Key: aws.String(probeKey)})
		fmt.Printf("destination %s is writable\n", *dst)

	case "copy":
		if !srcOK || !dstOK {
			fmt.Println("refusing to copy: both buckets must be reachable first")
			os.Exit(1)
		}
		have := map[string]int64{}
		for _, o := range dstObjs {
			have[o.key] = o.size
		}
		var todo []objInfo
		for _, o := range srcObjs {
			if *prefix != "" && !strings.HasPrefix(o.key, *prefix) {
				continue
			}
			// Already there at the same size: skip, so the run is resumable.
			if sz, ok := have[o.key]; ok && sz == o.size {
				continue
			}
			todo = append(todo, o)
		}
		fmt.Printf("%d object(s) to copy, %d already present\n", len(todo), len(srcObjs)-len(todo))
		if *dryRun {
			for i, o := range todo {
				if i == 20 {
					fmt.Printf("  … and %d more\n", len(todo)-20)
					break
				}
				fmt.Printf("  %s  (%s)\n", o.key, human(o.size))
			}
			return
		}
		type result struct {
			key string
			err error
		}
		jobs := make(chan objInfo)
		results := make(chan result)
		for w := 0; w < *workers; w++ {
			go func() {
				for o := range jobs {
					// CopyObject is server side: the bytes never leave R2.
					_, err := dstC.CopyObject(ctx, &s3.CopyObjectInput{
						Bucket:     aws.String(*dst),
						Key:        aws.String(o.key),
						CopySource: aws.String(*src + "/" + o.key),
					})
					results <- result{o.key, err}
				}
			}()
		}
		go func() {
			for _, o := range todo {
				jobs <- o
			}
			close(jobs)
		}()
		var failed []result
		for i := 0; i < len(todo); i++ {
			r := <-results
			if r.err != nil {
				failed = append(failed, r)
			}
			if (i+1)%100 == 0 || i+1 == len(todo) {
				fmt.Printf("  %d/%d copied, %d failed\n", i+1, len(todo), len(failed))
			}
		}
		if len(failed) > 0 {
			fmt.Printf("\n%d object(s) failed:\n", len(failed))
			for i, f := range failed {
				if i == 20 {
					fmt.Printf("  … and %d more\n", len(failed)-20)
					break
				}
				fmt.Printf("  %s: %s\n", f.key, firstLine(f.err.Error()))
			}
			os.Exit(1)
		}
		fmt.Println("copy complete; run -mode verify")

	case "verify":
		if !srcOK || !dstOK {
			os.Exit(1)
		}
		dstHave := map[string]objInfo{}
		for _, o := range dstObjs {
			dstHave[o.key] = o
		}
		var missing, sizeMismatch, etagMismatch []string
		for _, o := range srcObjs {
			if *prefix != "" && !strings.HasPrefix(o.key, *prefix) {
				continue
			}
			d, ok := dstHave[o.key]
			switch {
			case !ok:
				missing = append(missing, o.key)
			case d.size != o.size:
				sizeMismatch = append(sizeMismatch, fmt.Sprintf("%s (%d vs %d)", o.key, o.size, d.size))
			case d.etag != o.etag:
				// A multipart object's ETag is not a plain MD5, so a mismatch
				// here is worth reporting but is not proof of corruption.
				etagMismatch = append(etagMismatch, o.key)
			}
		}
		report := func(label string, items []string) {
			if len(items) == 0 {
				fmt.Printf("%-18s none\n", label)
				return
			}
			fmt.Printf("%-18s %d\n", label, len(items))
			for i, it := range items {
				if i == 10 {
					fmt.Printf("  … and %d more\n", len(items)-10)
					break
				}
				fmt.Printf("  %s\n", it)
			}
		}
		report("missing:", missing)
		report("size mismatch:", sizeMismatch)
		report("etag differs:", etagMismatch)
		if len(missing) > 0 || len(sizeMismatch) > 0 {
			os.Exit(1)
		}
		fmt.Println("\nevery source object is present at the same size")

	case "checksum":
		// A multipart object's ETag is a hash of its part hashes, so a
		// server-side copy that re-chunks it changes the ETag while the bytes
		// are identical. The only way to tell that apart from real corruption
		// is to hash both copies.
		if !srcOK || !dstOK {
			os.Exit(1)
		}
		dstHave := map[string]objInfo{}
		for _, o := range dstObjs {
			dstHave[o.key] = o
		}
		bad := 0
		for _, o := range srcObjs {
			if *prefix != "" && !strings.HasPrefix(o.key, *prefix) {
				continue
			}
			d, ok := dstHave[o.key]
			if !ok {
				fmt.Printf("MISSING  %s\n", o.key)
				bad++
				continue
			}
			if d.etag == o.etag {
				continue // plain MD5 match already proves it
			}
			sh, err := hashObject(ctx, srcC, *src, o.key)
			if err != nil {
				fmt.Printf("ERROR    %s: source: %s\n", o.key, firstLine(err.Error()))
				bad++
				continue
			}
			dh, err := hashObject(ctx, dstC, *dst, o.key)
			if err != nil {
				fmt.Printf("ERROR    %s: destination: %s\n", o.key, firstLine(err.Error()))
				bad++
				continue
			}
			if sh == dh {
				fmt.Printf("IDENTICAL %s  (%s, sha256 %s…)\n", o.key, human(o.size), sh[:16])
			} else {
				fmt.Printf("DIFFERENT %s  (%s)\n    source      sha256 %s\n    destination sha256 %s\n",
					o.key, human(o.size), sh, dh)
				bad++
			}
		}
		if bad > 0 {
			fmt.Printf("\n%d object(s) did not check out\n", bad)
			os.Exit(1)
		}
		fmt.Println("\nevery re-chunked object hashes identically on both sides")

	case "prefixes":
		// Which top-level prefixes exist and when each last saw a write —
		// what you need before retiring a bucket, since a prefix still being
		// written to belongs to a job nobody remembered.
		for _, pair := range []struct {
			label string
			objs  []objInfo
			ok    bool
		}{{*src, srcObjs, srcOK}, {*dst, dstObjs, dstOK}} {
			if !pair.ok {
				continue
			}
			type agg struct {
				n      int
				bytes  int64
				newest time.Time
			}
			byPrefix := map[string]*agg{}
			for _, o := range pair.objs {
				head := o.key
				if i := strings.IndexByte(head, '/'); i >= 0 {
					head = head[:i]
				} else {
					head = "(root)"
				}
				a := byPrefix[head]
				if a == nil {
					a = &agg{}
					byPrefix[head] = a
				}
				a.n++
				a.bytes += o.size
				if o.modified.After(a.newest) {
					a.newest = o.modified
				}
			}
			keys := make([]string, 0, len(byPrefix))
			for k := range byPrefix {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				return byPrefix[keys[i]].newest.After(byPrefix[keys[j]].newest)
			})
			fmt.Printf("bucket %s — %d prefix(es), newest write first\n", pair.label, len(keys))
			for _, k := range keys {
				a := byPrefix[k]
				fmt.Printf("  %-46s %6d obj  %10s  last write %s (%d days ago)\n",
					k, a.n, human(a.bytes), a.newest.UTC().Format("2006-01-02 15:04"),
					int(time.Since(a.newest).Hours()/24))
			}
			fmt.Println()
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown -mode %q\n", *mode)
		os.Exit(2)
	}
}
