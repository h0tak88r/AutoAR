package api

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/logger"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// assetFillMark says how far the worker came. It is kept in the settings.
type assetFillMark struct {
	Lists   map[string]assetListMark `json:"lists"`   // by path below the results folder
	Scripts int64                    `json:"scripts"` // last id in js_endpoints
	Traffic int64                    `json:"traffic"` // last id in captured_traffic
	Again   int64                    `json:"again"`   // up to this one it was read before
	Private map[string]bool          `json:"private"` // the scans whose traffic is private
	Hid     bool                     `json:"hid"`     // traffic was hidden that others may have too
}

const assetFillSetting = "ASSET_FILL_MARK"

// assetProgramsOf is the version of the scopes and domains that asset_programs was made of.
var assetProgramsOf string

// StartAssetFill starts the worker that collects what the Assets page shows. It looks for
// something new once a minute.
func StartAssetFill() {
	utils.SafeGo("asset-fill", func() {
		for {
			time.Sleep(time.Minute)
			utils.GuardedRun("asset-fill:round", func() { fillAssets(restAsLong()) })
		}
	})
}

// fillAssets collects what is new since the last time.
func fillAssets(rest func()) {
	warn := func(what string, err error) bool {
		if err != nil {
			logger.GetLogger().Warnf("[ASSETS] %s: %v", what, err)
		}
		return err != nil
	}
	mark := assetFillMark{}
	raw, err := db.GetSetting(assetFillSetting)
	if warn("settings", err) {
		return
	}
	_ = json.Unmarshal([]byte(raw), &mark)
	if mark.Lists == nil {
		mark.Lists = map[string]assetListMark{}
	}
	if mark.Private == nil {
		mark.Private = map[string]bool{}
	}
	save := func() error {
		b, _ := json.Marshal(mark)
		return db.SetSetting(assetFillSetting, string(b))
	}

	if v, err := db.AssetProgramsVersion(); !warn("scopes", err) && v != assetProgramsOf && !warn("programs", db.RefreshAssetPrograms()) {
		assetProgramsOf = v
	}
	private, err := db.PrivateScanIDs()
	if warn("private scans", err) {
		return
	}
	for _, scans := range []map[string]bool{private, mark.Private} {
		for scan := range scans { // was made private, or shared again, after its traffic was read
			if private[scan] == mark.Private[scan] {
				continue
			}
			found, err := db.CollectScanTraffic(scan, private[scan], mark.Traffic)
			if warn("captured_traffic", err) {
				continue
			}
			if private[scan] {
				mark.Private[scan], mark.Hid = true, mark.Hid || found
			} else {
				delete(mark.Private, scan)
			}
			if warn("settings", save()) {
				return
			}
		}
	}
	for _, from := range []struct {
		table   string
		last    *int64
		collect func(after int64) (last int64, err error)
	}{
		{"js_endpoints", &mark.Scripts, db.CollectJSEndpoints},
		{"captured_traffic", &mark.Traffic, func(after int64) (int64, error) { return db.CollectTraffic(after, mark.Again) }},
	} {
		for {
			last, err := from.collect(*from.last)
			if warn(from.table, err) || last == *from.last {
				break
			}
			*from.last = last
			if warn("settings", save()) {
				return
			}
			rest()
		}
	}
	results := utils.GetResultsDir()
	known := len(mark.Lists)
	lists, err := assetLists(results, mark.Lists)
	warn("lists of the scans", err)
	if len(mark.Lists) != known && warn("settings", save()) {
		return
	}
	for _, l := range lists {
		warn(l.name, readAssetList(filepath.Join(results, filepath.FromSlash(l.name)), l, mark.Lists[l.name], rest, func(m assetListMark) error {
			mark.Lists[l.name] = m
			return save()
		}))
	}
	hid, done := mark.Hid, true
	for _, m := range mark.Lists {
		if m.Hide {
			hid, done = true, done && m.Read >= m.Size
		}
	}
	if hid && done { // what others found too is no secret: they are read again
		for name, m := range mark.Lists {
			if m.Hide = false; m.Private {
				mark.Lists[name] = m
			} else {
				delete(mark.Lists, name)
			}
		}
		mark.Again = max(mark.Again, mark.Traffic)
		mark.Scripts, mark.Traffic, mark.Hid = 0, 0, false
		warn("settings", save())
	}
}
