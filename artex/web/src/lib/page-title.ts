import { t } from "@/i18n";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

const DETAIL_TITLES: Record<string, (id: string) => string> = {
  "/function/tasks/detail": (id) => t("AutoAi run #{id}", { id }),
  "/function/findings/detail": (id) => t("Finding #{id}", { id }),
};

const PAGES = sidebarItems
  .flatMap((group) => group.items)
  .flatMap((item) => (item.subItems ? item.subItems : [item]))
  .sort((a, b) => b.url.length - a.url.length);

// pageTitle names a page the way the sidebar does, or "" for an unknown path.
export function pageTitle(pathname: string, search: string): string {
  const path = pathname.replace(/\/+$/, "");
  const id = new URLSearchParams(search).get("id");
  if (id && DETAIL_TITLES[path]) return DETAIL_TITLES[path](id);
  return PAGES.find((page) => path === page.url || path.startsWith(`${page.url}/`))?.title ?? "";
}
