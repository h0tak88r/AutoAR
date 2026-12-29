// usualSite is the first ticked asset that is one site, for the accounts of a file that names none.
export function usualSite(targets: Iterable<string>): string {
  for (const target of targets) {
    const site = target.replace(/^https?:\/\//i, "").replace(/[/:].*$/, "");
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(site) && !/^[\d.]+$/.test(site)) return site.toLowerCase();
  }
  return "";
}
