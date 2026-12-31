package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/codegraph"
	"github.com/Autumn-27/artex/codegraph/gitobj"
	"github.com/Autumn-27/artex/sourceintel"
	actool "github.com/Autumn-27/norma/tool"
)

const maxCodePatchBytes = 8 << 20

func gitDiffSurface(t *ToolSet) actool.CoreTool {
	return codeTool(t, "git_diff_surface",
		"What a change means for the attack surface: compares two commits of a git repository in your working directory, or reads a patch, and lists changed functions, checks that were removed, changed, moved or opened, risky calls, configuration, and the routes that reach the change. "+
			"Checks are recognised by their name, so read guard_changes yourself; a route that is not listed can still be affected. It reads .git directly: no checkout, no git command. With target_host, the routes and risky calls of the change are ingested as by ingest_source_surface.",
		obj(map[string]any{
			"repo_dir":    str("directory with .git, or for patch_file the source with the patch applied; relative to your working directory, or ../shared/..."),
			"base_ref":    str("older commit: branch, tag or id; the comparison starts at the common commit"),
			"head_ref":    str("newer commit, default HEAD"),
			"patch_file":  str("unified diff in place of base_ref and head_ref; relative like repo_dir"),
			"max_depth":   intp("calls between a route and the change, 1 to 6, default 4"),
			"target_host": codeTargetField("to ingest the change for"),
		}, "repo_dir"), false,
		func(ctx context.Context, dir string, in codeDiffInput) (codeAnswer, error) {
			backend, err := t.codeBackend()
			if err != nil {
				return codeAnswer{}, err
			}
			return t.runCodeDiff(ctx, dir, in, backend)
		})
}

type codeDiffInput struct {
	RepoDir    string `json:"repo_dir"`
	BaseRef    string `json:"base_ref"`
	HeadRef    string `json:"head_ref"`
	PatchFile  string `json:"patch_file"`
	MaxDepth   int    `json:"max_depth"`
	TargetHost string `json:"target_host"`
}

func (t *ToolSet) runCodeDiff(ctx context.Context, dir string, in codeDiffInput, backend sourceIngestBackend) (codeAnswer, error) {
	if (strings.TrimSpace(in.PatchFile) == "") == (strings.TrimSpace(in.BaseRef) == "") {
		return codeAnswer{}, errors.New("give either base_ref or patch_file")
	}
	if in.PatchFile != "" && in.HeadRef != "" {
		return codeAnswer{}, errors.New("head_ref goes with base_ref, not with patch_file")
	}
	base, host, err := t.codeTarget(in.TargetHost, backend)
	if err != nil {
		return codeAnswer{}, err
	}
	res, from, absRepo, err := t.codeDiff(ctx, dir, in)
	if err != nil {
		return codeAnswer{}, err
	}

	type counts struct {
		Routes int `json:"routes"`
		Sinks  int `json:"sinks"`
	}
	// surface is the document for ingest_source_surface, and too long to show.
	out := struct {
		*codegraph.DiffResult
		Surface  counts          `json:"surface"`
		Ingested json.RawMessage `json:"ingested,omitempty"`
		Error    string          `json:"ingest_error,omitempty"`
	}{DiffResult: res, Surface: counts{len(res.Surface.Routes), len(res.Surface.Sinks)}}
	repo := filepath.ToSlash(filepath.Clean(in.RepoDir))
	placeSurface(res.Surface, repo)
	switch {
	case host == "":
	case timeOver(ctx):
		out.Error = "the time was over before all callers were followed, so nothing is ingested"
	case len(res.Surface.Routes)+len(res.Surface.Sinks) == 0:
		// The leads of an earlier change of this source are gone with it.
		sourceExposures.keepLeads(t.taskID, leadSource{key: surfaceKey(base, absRepo, res.Surface)})
	default:
		// The fact keeps this name, which tells that it is about a change only.
		res.Surface.RepoName = clipRunes(repo, 100) + " " + from
		surface, _ := json.Marshal(res.Surface)
		call, _ := json.Marshal(map[string]string{"target_host": in.TargetHost, "surface_json": redactJSONStrings(string(surface))})
		r, err := t.runIngestSourceSurfaceWithBackend(ctx, call, &actool.ToolContext{WorkingDir: absRepo}, backend)
		switch {
		case err != nil:
			out.Error = err.Error()
		case r.IsError:
			out.Error = r.Flatten()
		default:
			out.Ingested = json.RawMessage(r.Flatten())
		}
	}
	return codeAnswer{data: &out, less: "Compare commits that are closer to each other, or ask with a smaller max_depth.",
		lists: []codeList{listOf("guard_changes", &res.GuardChanges), listOf("entry_points", &res.EntryPoints), listOf("functions", &res.Functions), listOf("sinks", &res.Sinks),
			listOf("files", &res.Files), listOf("config", &res.Config), listOf("unmapped", &res.Unmapped), listOf("middleware", &res.Middleware), listOf("truncated", &res.Truncated)}}, nil
}

// placeSurface names the files of a surface as they are seen from the working directory.
// Its leads must not take the place of those of the whole source, see surfaceKey.
func placeSurface(s *sourceintel.Surface, dir string) {
	s.RootHint = sourceintel.RedactSecrets(strings.TrimSpace("change of " + dir))
	for i := range s.Routes {
		s.Routes[i].File = path.Join(dir, s.Routes[i].File)
	}
	for i := range s.Sinks {
		s.Sinks[i].File = path.Join(dir, s.Sinks[i].File)
	}
	for i := range s.Entrypoints {
		s.Entrypoints[i].File = path.Join(dir, s.Entrypoints[i].File)
	}
}

// codeDiff compares two commits or reads a patch. from says which, and absRepo is the
// resolved directory of repo_dir.
func (t *ToolSet) codeDiff(ctx context.Context, dir string, in codeDiffInput) (res *codegraph.DiffResult, from, absRepo string, err error) {
	var patch []byte
	if in.PatchFile != "" { // before the wait: nobody else has to wait for this file
		if patch, err = t.readCodePatch(ctx, dir, in.PatchFile); err != nil {
			return nil, "", "", err
		}
	}
	release, err := codeIndexes.hold(ctx)
	if err != nil {
		return nil, "", "", err
	}
	defer release()
	deadline, _ := ctx.Deadline()
	lim, q := codegraph.Limits{Deadline: deadline}, codegraph.DiffQuery{Base: in.BaseRef, Head: in.HeadRef, MaxDepth: in.MaxDepth}
	if in.PatchFile == "" {
		var finish func() *codegraph.DiffResult
		absRepo, err = t.inCodeDir(ctx, dir, "repo_dir", in.RepoDir, func(root *os.Root) error {
			repo, err := gitobj.Open(root, gitobj.Limits{Deadline: deadline})
			if err != nil {
				return fmt.Errorf("repo_dir: %w", err)
			}
			defer repo.Close()
			finish, err = codegraph.DiffSurface(ctx, repo, q, lim)
			return err
		})
		if err != nil {
			return nil, "", "", err
		}
		res = finish()
		return res, fmt.Sprintf("diff %s..%s", cmp.Or(res.MergeBase, res.Base), res.Head), absRepo, nil
	}

	var src *codegraph.Source
	if absRepo, err = t.inCodeDir(ctx, dir, "repo_dir", in.RepoDir, func(root *os.Root) (err error) {
		src, err = codegraph.Load(ctx, root, lim)
		return err
	}); err != nil {
		return nil, "", "", err
	}
	if res, err = codegraph.PatchSurface(ctx, src, patch, q, lim); err != nil {
		return nil, "", "", err
	}
	res.Truncated = append(res.Truncated, skippedFiles(src)...)
	return res, fmt.Sprintf("patch sha256:%x", sha256.Sum256(patch))[:len("patch sha256:")+12], absRepo, nil
}

func (t *ToolSet) readCodePatch(ctx context.Context, workingDir, path string) ([]byte, error) {
	dir, rel, err := t.codePlace(workingDir, "patch_file", path)
	if err != nil {
		return nil, err
	}
	f, err := openScanOutputFor(ctx, t.workBase, dir, rel)
	if err != nil {
		return nil, fmt.Errorf("patch_file: %w", err)
	}
	defer f.Close()
	patch, err := io.ReadAll(io.LimitReader(f, maxCodePatchBytes+1))
	if err != nil {
		return nil, errors.New("patch_file could not be read")
	}
	if len(patch) > maxCodePatchBytes {
		return nil, fmt.Errorf("patch_file is over %d bytes", maxCodePatchBytes)
	}
	return patch, nil
}
