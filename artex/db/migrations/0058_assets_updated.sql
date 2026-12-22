-- AutoAR reads the assets in the order in which they changed (AssetUpdates).
CREATE INDEX IF NOT EXISTS idx_av2_updated ON assets(updated_at, id);
