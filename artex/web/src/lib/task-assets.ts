import { t } from "@/i18n";
import type { Asset, NewAssetType } from "@/lib/types";

const ASSET_TYPE_LABELS: Record<NewAssetType, string> = {
  app: t("App"),
  endpoint: t("Endpoint"),
  ip: "IP",
  root_domain: t("Root domain"),
  service: t("Service"),
  subdomain: t("Subdomain"),
};

const TASK_ASSET_SOURCE_LABELS: Record<string, string> = {
  agent: t("Agent-discovered"),
  anchor: t("Blackboard anchor"),
  api: t("Assets API"),
  autoar: "AutoAR",
  company: t("Company association"),
  legacy: t("Legacy association"),
  manual: t("Manually added"),
  system: t("System association"),
  task: t("AutoAi run initialization"),
};

export function taskAssetTypeLabel(type: NewAssetType): string {
  return ASSET_TYPE_LABELS[type];
}

/** The link of a web service. Any other is its host and port, with the name of the service behind when it is known. */
export function serviceAddress(
  asset: Pick<Asset, "service_type" | "service_name" | "url" | "ip" | "domain" | "port">,
): string {
  if (asset.service_type === "http") return asset.url || "";
  const address = [asset.ip || asset.domain, asset.port].filter(Boolean).join(":");
  const name = asset.service_name === "unknown" ? "" : asset.service_name || "";
  return address && name ? `${address} (${name})` : address || name;
}

export function taskAssetSourceLabel(source: string): string {
  return TASK_ASSET_SOURCE_LABELS[source] ?? source;
}
