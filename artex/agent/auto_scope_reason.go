package agent

import (
	"fmt"
	"strings"
)

// An auto task_scope row is derived from an asset. insert_assets writes one for
// an asset it registers, whether the model passed the asset or an ingest tool
// such as ingest_scan_output parsed it from scanner output, and a worker launch
// writes one for an asset its intent targets. source='auto' marks these write
// paths and says nothing about how the asset was found, so it alone cannot tell
// an operator where a pending row came from. The reasons below name the asset
// and the worker intent behind the row (#1583). They are built only from the
// asset type, which insert_assets validates and the asset store returns, and
// from numeric ids, never from model or target text.

// insertAssetsScopeReason is the reason stored on the auto scope row of one
// insert_assets item. intentID is the calling worker's intent; 0 means a caller
// without an owner node, such as the planner.
func insertAssetsScopeReason(assetType string, assetID, intentID int64) string {
	if intentID > 0 {
		return fmt.Sprintf("%s registered via insert_assets by worker intent #%d", autoScopeAssetRef(assetType, assetID), intentID)
	}
	return autoScopeAssetRef(assetType, assetID) + " registered by the agent via insert_assets"
}

// intentTargetScopeReason is the reason stored on the auto scope row of one asset
// a worker intent targets.
func intentTargetScopeReason(assetType string, assetID, intentID int64) string {
	if intentID > 0 {
		return fmt.Sprintf("%s targeted by worker intent #%d", autoScopeAssetRef(assetType, assetID), intentID)
	}
	return autoScopeAssetRef(assetType, assetID) + " targeted by a worker intent"
}

// autoScopeAssetRef names the asset behind an auto scope row, for example
// "endpoint asset #192".
func autoScopeAssetRef(assetType string, assetID int64) string {
	typ := strings.TrimSpace(assetType)
	if typ == "" {
		typ = "unknown"
	}
	if assetID > 0 {
		return fmt.Sprintf("%s asset #%d", typ, assetID)
	}
	return typ + " asset"
}
