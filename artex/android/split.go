package android

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	maxSplitMembers     = 64
	maxSplitMemberBytes = 256 << 20
	// maxSplitMemberName bounds the member name that prefixes every path taken
	// from that member.
	maxSplitMemberName = 256
)

// SplitMember is one APK of a split archive.
type SplitMember struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Split   string `json:"split,omitempty"`
	Base    bool   `json:"base,omitempty"`
	Feature bool   `json:"feature,omitempty"`
}

// SplitSet describes how the package is split. For a single APK it carries the
// split attributes of its manifest. For an archive of split APKs (the .apks,
// .xapk and .apkm containers) Members lists the APKs that were merged into the
// surface and MembersSkipped counts the ones that were not: unreadable, too
// large, of another package, or beyond the member limit.
type SplitSet struct {
	Split          string        `json:"split,omitempty"`
	FeatureSplit   *bool         `json:"feature_split,omitempty"`
	SplitRequired  *bool         `json:"split_required,omitempty"`
	Members        []SplitMember `json:"members,omitempty"`
	MembersSkipped int           `json:"members_skipped,omitempty"`
}

// nestedAPKNames returns the sorted names of the .apk entries of an archive.
func nestedAPKNames(files map[string]*zip.File) []string {
	var out []string
	for name, zf := range files {
		if zf.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(name), ".apk") {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// parseSplitArchive handles an archive that holds split APKs instead of a
// manifest. Each member is copied to a temporary file and parsed as a single
// APK, without looking for archives inside it. The base APK supplies the app
// attributes and the signing facts; the other members of the same package add
// their components, native libraries, hosts and secrets. Every path that comes
// from a member is prefixed with "<member>!/".
func parseSplitArchive(apkPath string, size int64, sum string, files map[string]*zip.File, members []string) (*Surface, error) {
	set := &SplitSet{}
	type parsed struct {
		name    string
		surface *Surface
	}
	var all []parsed
	for i, name := range members {
		if i >= maxSplitMembers {
			set.MembersSkipped += len(members) - i
			break
		}
		zf := files[name]
		if len(name) > maxSplitMemberName || zf.UncompressedSize64 > maxSplitMemberBytes {
			set.MembersSkipped++
			continue
		}
		ms, err := parseNestedAPK(zf)
		if err != nil {
			set.MembersSkipped++
			continue
		}
		all = append(all, parsed{name: name, surface: ms})
	}
	splitCounts := map[string]int{}
	for _, p := range all {
		if p.surface.Splits != nil && p.surface.Splits.Split != "" && p.surface.App.Package != "" {
			splitCounts[p.surface.App.Package]++
		}
	}
	baseIdx := -1
	bestScore := -1
	for i, p := range all {
		if p.surface.Splits != nil && p.surface.Splits.Split != "" {
			continue
		}
		score := 0
		if p.surface.App.Package != "" {
			score = 1 + splitCounts[p.surface.App.Package]
		}
		if baseIdx < 0 || score > bestScore {
			baseIdx = i
			bestScore = score
		}
	}
	if baseIdx < 0 {
		return nil, fmt.Errorf("split archive has no base APK")
	}
	base := all[baseIdx]
	out := *base.surface
	out.APK = APKInfo{Path: apkPath, SHA256: sum, Size: size}
	if base.surface.Splits != nil {
		set.SplitRequired = base.surface.Splits.SplitRequired
	}
	out.Splits = set
	out.Permissions, out.Components, out.NetworkSecurity = nil, nil, nil
	out.URLs, out.Hosts, out.Secrets, out.NativeLibs, out.Assets = nil, nil, nil, nil, nil
	out.CustomPerms, out.ProviderPaths, out.BackupRules, out.Frameworks = nil, nil, nil, nil
	out.MetaData, out.Truncated, out.CodeAnchors = nil, nil, nil

	acc := newSplitMerge()
	for i, p := range all {
		ms := p.surface
		if i != baseIdx && (base.surface.App.Package == "" || ms.App.Package != base.surface.App.Package) {
			set.MembersSkipped++
			continue
		}
		member := SplitMember{Path: p.name, SHA256: ms.APK.SHA256, Size: ms.APK.Size, Base: i == baseIdx}
		if ms.Splits != nil {
			member.Split = ms.Splits.Split
			member.Feature = ms.Splits.FeatureSplit != nil && *ms.Splits.FeatureSplit
		}
		set.Members = append(set.Members, member)
		acc.add(ms, p.name+"!/")
	}
	acc.finish(&out)
	return &out, nil
}

// parseNestedAPK copies one archive member to a temporary file, bounded, and
// parses it as a single APK.
func parseNestedAPK(zf *zip.File) (*Surface, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp("", "artex-split-*.apk")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(rc, maxSplitMemberBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if n > maxSplitMemberBytes {
		return nil, fmt.Errorf("split member is over the size limit")
	}
	return parseAPKFile(tmp.Name(), false)
}

// splitAnchorAcc accumulates one risky API's code anchors across split members.
type splitAnchorAcc struct {
	riskArea      string
	api           string
	callSites     int
	callerMethods int
	callers       []CodeCaller
	callersCut    bool
	args          map[string]int
	argsCut       bool
}

// splitMerge accumulates the surfaces of the members of one split archive.
type splitMerge struct {
	perms          map[string]struct{}
	components     map[string]struct{}
	customPerm     map[string]struct{}
	urls           map[string]struct{}
	hosts          map[string]map[string]struct{}
	secrets        map[string]*SecretRef
	frameworks     map[string]*Framework
	metaData       map[MetaData]struct{}
	truncated      map[string]struct{}
	hasAnchors     bool
	dexFiles       int
	dexSkipped     []string
	classesScanned int
	methodsScanned int
	classesUnread  int
	methodsUnread  int
	anchorsCut     bool
	anchors        map[string]*splitAnchorAcc
	out            Surface
}

func newSplitMerge() *splitMerge {
	return &splitMerge{
		perms:      map[string]struct{}{},
		components: map[string]struct{}{},
		customPerm: map[string]struct{}{},
		urls:       map[string]struct{}{},
		hosts:      map[string]map[string]struct{}{},
		secrets:    map[string]*SecretRef{},
		frameworks: map[string]*Framework{},
		metaData:   map[MetaData]struct{}{},
		truncated:  map[string]struct{}{},
		anchors:    map[string]*splitAnchorAcc{},
	}
}

func (m *splitMerge) add(s *Surface, prefix string) {
	for _, p := range s.Permissions {
		m.perms[p] = struct{}{}
	}
	for _, c := range s.Components {
		key := c.Type + "\x00" + c.Name
		if _, dup := m.components[key]; dup {
			continue
		}
		m.components[key] = struct{}{}
		m.out.Components = append(m.out.Components, c)
	}
	for _, p := range s.CustomPerms {
		if _, dup := m.customPerm[p.Name]; dup {
			continue
		}
		m.customPerm[p.Name] = struct{}{}
		m.out.CustomPerms = append(m.out.CustomPerms, p)
	}
	for _, nsc := range s.NetworkSecurity {
		nsc.File = prefix + nsc.File
		m.out.NetworkSecurity = append(m.out.NetworkSecurity, nsc)
	}
	for _, pp := range s.ProviderPaths {
		pp.File = prefix + pp.File
		m.out.ProviderPaths = append(m.out.ProviderPaths, pp)
	}
	for _, br := range s.BackupRules {
		br.File = prefix + br.File
		m.out.BackupRules = append(m.out.BackupRules, br)
	}
	for _, u := range s.URLs {
		m.urls[u] = struct{}{}
	}
	for _, h := range s.Hosts {
		if m.hosts[h.Host] == nil {
			m.hosts[h.Host] = map[string]struct{}{}
		}
		for _, src := range h.Sources {
			m.hosts[h.Host][prefix+src] = struct{}{}
		}
	}
	for _, sec := range s.Secrets {
		key := sec.Kind + "\x00" + sec.SHA256
		cur := m.secrets[key]
		if cur == nil {
			cur = &SecretRef{Kind: sec.Kind, Preview: sec.Preview, SHA256: sec.SHA256}
			m.secrets[key] = cur
		}
		for _, src := range sec.Sources {
			cur.Sources = append(cur.Sources, prefix+src)
		}
	}
	for _, lib := range s.NativeLibs {
		lib.Path = prefix + lib.Path
		m.out.NativeLibs = append(m.out.NativeLibs, lib)
	}
	for _, a := range s.Assets {
		m.out.Assets = append(m.out.Assets, prefix+a)
	}
	for _, md := range s.MetaData {
		m.metaData[md] = struct{}{}
	}
	for _, list := range s.Truncated {
		m.truncated[list] = struct{}{}
	}
	for _, fw := range s.Frameworks {
		cur := m.frameworks[fw.Name]
		if cur == nil {
			cur = &Framework{Name: fw.Name}
			m.frameworks[fw.Name] = cur
		}
		for _, ev := range fw.Evidence {
			if len(cur.Evidence) < maxFrameworkEvidence {
				cur.Evidence = append(cur.Evidence, prefix+ev)
			}
		}
		if fw.HermesBytecode != nil && (cur.HermesBytecode == nil || (!*cur.HermesBytecode && *fw.HermesBytecode)) {
			v := *fw.HermesBytecode
			cur.HermesBytecode = &v
		}
	}
	if s.CodeAnchors != nil {
		m.addCodeAnchors(s.CodeAnchors, prefix)
	}
}

func (m *splitMerge) addCodeAnchors(ca *CodeAnchors, prefix string) {
	m.hasAnchors = true
	m.dexFiles += ca.DexFiles
	m.classesScanned += ca.ClassesScanned
	m.methodsScanned += ca.MethodsScanned
	m.classesUnread += ca.ClassesUnread
	m.methodsUnread += ca.MethodsUnread
	if ca.Truncated {
		m.anchorsCut = true
	}
	for _, entry := range ca.DexSkipped {
		if len(m.dexSkipped) >= maxAnchorSkipListed {
			m.anchorsCut = true
			break
		}
		m.dexSkipped = append(m.dexSkipped, prefix+entry)
	}
	for _, a := range ca.Anchors {
		key := a.RiskArea + "\x00" + a.API
		cur := m.anchors[key]
		if cur == nil {
			cur = &splitAnchorAcc{riskArea: a.RiskArea, api: a.API}
			m.anchors[key] = cur
		}
		cur.callSites += a.CallSites
		cur.callerMethods += a.CallerMethods
		if a.CallersTruncated {
			cur.callersCut = true
		}
		if a.StringArgsTruncated {
			cur.argsCut = true
		}
		for _, c := range a.Callers {
			c.Dex = prefix + c.Dex
			pos := sort.Search(len(cur.callers), func(i int) bool { return !callerLess(cur.callers[i], c) })
			if pos < len(cur.callers) && cur.callers[pos] == c {
				continue
			}
			if pos >= maxAnchorCallers {
				cur.callersCut = true
				continue
			}
			cur.callers = append(cur.callers, CodeCaller{})
			copy(cur.callers[pos+1:], cur.callers[pos:])
			cur.callers[pos] = c
			if len(cur.callers) > maxAnchorCallers {
				cur.callers = cur.callers[:maxAnchorCallers]
				cur.callersCut = true
			}
		}
		for _, sc := range a.StringArgs {
			if cur.args == nil {
				cur.args = map[string]int{}
			}
			if _, known := cur.args[sc.Value]; !known && len(cur.args) >= maxAnchorArgsTracked {
				cur.argsCut = true
				continue
			}
			cur.args[sc.Value] += sc.Count
		}
	}
}

// finish writes the merged lists into dst, sorted and capped like the lists of
// a single APK.
func (m *splitMerge) finish(dst *Surface) {
	dst.Permissions = sortedKeys(m.perms)
	dst.Components = m.out.Components
	sort.Slice(dst.Components, func(i, j int) bool {
		if dst.Components[i].Type != dst.Components[j].Type {
			return dst.Components[i].Type < dst.Components[j].Type
		}
		return dst.Components[i].Name < dst.Components[j].Name
	})
	m.applyComponentCaps(dst)
	dst.NetworkSecurity = m.out.NetworkSecurity
	sort.Slice(dst.NetworkSecurity, func(i, j int) bool { return dst.NetworkSecurity[i].File < dst.NetworkSecurity[j].File })
	dst.CustomPerms = m.out.CustomPerms
	dst.ProviderPaths = m.out.ProviderPaths
	dst.BackupRules = m.out.BackupRules
	dst.sortStaticFacts()
	if len(dst.CustomPerms) > maxCustomPermissions {
		dst.CustomPerms = dst.CustomPerms[:maxCustomPermissions]
		m.truncated["custom_permissions"] = struct{}{}
	}
	if len(dst.ProviderPaths) > maxProviderPathFiles {
		dst.ProviderPaths = dst.ProviderPaths[:maxProviderPathFiles]
		m.truncated["provider_paths"] = struct{}{}
	}
	if len(dst.BackupRules) > maxBackupRuleFiles {
		dst.BackupRules = dst.BackupRules[:maxBackupRuleFiles]
		m.truncated["backup_rules"] = struct{}{}
	}
	for md := range m.metaData {
		dst.MetaData = append(dst.MetaData, md)
	}
	sortMetaData(dst.MetaData)
	if len(dst.MetaData) > maxMetaDataListed {
		dst.MetaData = dst.MetaData[:maxMetaDataListed]
		m.truncated["meta_data"] = struct{}{}
	}

	dst.URLs = sortedKeys(m.urls)
	if len(dst.URLs) > maxScanEntry {
		dst.URLs = dst.URLs[:maxScanEntry]
		m.truncated["urls"] = struct{}{}
	}
	dst.Hosts = make([]HostRef, 0, len(m.hosts))
	for host, srcs := range m.hosts {
		dst.Hosts = append(dst.Hosts, HostRef{Host: host, ThirdParty: isThirdPartySDKHost(host), Sources: sortedKeys(srcs)})
	}
	sort.Slice(dst.Hosts, func(i, j int) bool { return dst.Hosts[i].Host < dst.Hosts[j].Host })
	dst.Secrets = make([]SecretRef, 0, len(m.secrets))
	for _, sec := range m.secrets {
		sec.Sources = uniqueSorted(sec.Sources)
		dst.Secrets = append(dst.Secrets, *sec)
	}
	sort.Slice(dst.Secrets, func(i, j int) bool {
		if dst.Secrets[i].Kind != dst.Secrets[j].Kind {
			return dst.Secrets[i].Kind < dst.Secrets[j].Kind
		}
		return dst.Secrets[i].SHA256 < dst.Secrets[j].SHA256
	})
	dst.NativeLibs = m.out.NativeLibs
	if dst.NativeLibs == nil {
		dst.NativeLibs = []FileRef{}
	}
	sort.Slice(dst.NativeLibs, func(i, j int) bool { return dst.NativeLibs[i].Path < dst.NativeLibs[j].Path })
	dst.Assets = m.out.Assets
	sort.Strings(dst.Assets)
	if len(dst.Assets) > maxAssetsListed {
		dst.Assets = dst.Assets[:maxAssetsListed]
		m.truncated["assets"] = struct{}{}
	}
	names := make([]string, 0, len(m.frameworks))
	for name := range m.frameworks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		dst.Frameworks = append(dst.Frameworks, *m.frameworks[name])
	}
	if dst.Components == nil {
		dst.Components = []Component{}
	}
	if m.hasAnchors {
		ca := &CodeAnchors{
			DexFiles:       m.dexFiles,
			DexSkipped:     m.dexSkipped,
			ClassesScanned: m.classesScanned,
			MethodsScanned: m.methodsScanned,
			ClassesUnread:  m.classesUnread,
			MethodsUnread:  m.methodsUnread,
			Truncated:      m.anchorsCut,
			Anchors:        []CodeAnchor{},
		}
		for _, cur := range m.anchors {
			anchor := CodeAnchor{
				RiskArea:            cur.riskArea,
				API:                 cur.api,
				CallSites:           cur.callSites,
				CallerMethods:       cur.callerMethods,
				Callers:             cur.callers,
				CallersTruncated:    cur.callersCut,
				StringArgsTruncated: cur.argsCut,
			}
			for v, n := range cur.args {
				anchor.StringArgs = append(anchor.StringArgs, StringCount{Value: v, Count: n})
			}
			sort.Slice(anchor.StringArgs, func(x, y int) bool {
				if anchor.StringArgs[x].Count != anchor.StringArgs[y].Count {
					return anchor.StringArgs[x].Count > anchor.StringArgs[y].Count
				}
				return anchor.StringArgs[x].Value < anchor.StringArgs[y].Value
			})
			if len(anchor.StringArgs) > maxAnchorStringArgs {
				anchor.StringArgs = anchor.StringArgs[:maxAnchorStringArgs]
				anchor.StringArgsTruncated = true
			}
			ca.Anchors = append(ca.Anchors, anchor)
		}
		sort.Slice(ca.Anchors, func(x, y int) bool {
			if ca.Anchors[x].RiskArea != ca.Anchors[y].RiskArea {
				return ca.Anchors[x].RiskArea < ca.Anchors[y].RiskArea
			}
			return ca.Anchors[x].API < ca.Anchors[y].API
		})
		dst.CodeAnchors = ca
	}
	// Last, once every list of the merged document has been cut to its cap.
	if len(m.truncated) > 0 {
		dst.Truncated = sortedKeys(m.truncated)
	}
}

// applyComponentCaps enforces the single-document limits on the merged
// components: each provider list keeps its own cap and the specs and meta-data
// shared by all components keep theirs. An entry left out marks the component
// and, when the shared cap cut it, the document as truncated.
func (m *splitMerge) applyComponentCaps(dst *Surface) {
	pathSpecs, metaData := 0, 0
	for i := range dst.Components {
		c := &dst.Components[i]
		keepSpec := func(n int) int {
			if n > maxComponentPathSpecs {
				n = maxComponentPathSpecs
				c.FactsTruncated = true
			}
			if left := maxComponentPathSpecsAll - pathSpecs; n > left {
				if left < 0 {
					left = 0
				}
				n = left
				c.FactsTruncated = true
				m.truncated["component_facts"] = struct{}{}
			}
			pathSpecs += n
			return n
		}
		keepMetaData := func(n int) int {
			if n > maxComponentMetaData {
				n = maxComponentMetaData
				c.FactsTruncated = true
			}
			if left := maxComponentMetaDataAll - metaData; n > left {
				if left < 0 {
					left = 0
				}
				n = left
				c.FactsTruncated = true
				m.truncated["component_facts"] = struct{}{}
			}
			metaData += n
			return n
		}
		c.URIGrantPaths = c.URIGrantPaths[:keepSpec(len(c.URIGrantPaths))]
		c.PathPermissions = c.PathPermissions[:keepSpec(len(c.PathPermissions))]
		c.MetaData = c.MetaData[:keepMetaData(len(c.MetaData))]
	}
}
