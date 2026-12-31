// Hosts, the hunt's scope and cookies: what belongs to what. Nothing here keeps a state or
// talks to Chrome.

// hostOf is the host of a web page's address, or '' for anything else.
export function hostOf(url) {
  try {
    const { protocol, hostname } = new URL(url);
    return protocol === 'https:' || protocol === 'http:' ? hostname : '';
  } catch {
    return '';
  }
}

// patternFor is the entry of the scope that covers host, or ''. "*.example.com" does not cover
// example.com, as everywhere in AutoAR. The widest one wins: with it Chrome shows the cookies
// of the parent domain and the requests to the site's API too, after one question.
export function patternFor(scope, host) {
  const covering = scope.filter((p) => (p.startsWith('*.') ? host.endsWith(p.slice(1)) : host !== '' && p === host));
  const wildcards = covering.filter((p) => p.startsWith('*.')).sort((a, b) => a.length - b.length);
  return wildcards[0] ?? covering[0] ?? '';
}

// EVERYWHERE is Chrome's permission for all sites.
export const EVERYWHERE = '*://*/*';

// originOf is an entry of the scope as Chrome's permission.
export const originOf = (pattern) => `*://${pattern}/*`;

// sentTo tells whether a browser sends cookie to host, whatever the path. A partitioned cookie
// counts only for the site it was set on.
export function sentTo(cookie, host) {
  const under = (domain) => host === domain || host.endsWith(`.${domain}`);
  if (cookie.hostOnly ? cookie.domain !== host : !under(cookie.domain.replace(/^\./, ''))) return false;
  const top = cookie.partitionKey?.topLevelSite;
  return !top || under(hostOf(top));
}

const SAME_SITE = { no_restriction: 'none', lax: 'lax', strict: 'strict' };

// wire is a cookie of Chrome's as AutoAR takes it.
export function wire(cookie) {
  return {
    name: cookie.name,
    value: cookie.value,
    domain: cookie.domain.replace(/^\./, ''),
    host_only: cookie.hostOnly,
    path: cookie.path,
    secure: cookie.secure,
    http_only: cookie.httpOnly,
    same_site: SAME_SITE[cookie.sameSite] ?? '',
    expires: Math.floor(cookie.expirationDate ?? 0),
  };
}

// hidden are the cookies of a Cookie header that Chrome did not list: those of a parent domain
// the permission does not cover. Only their names and values are known.
export function hidden(header, listed, host) {
  const names = new Set(listed.map((c) => c.name));
  return header
    .split('; ')
    .map((pair) => /^([^=]+)=(.*)$/s.exec(pair))
    .filter((pair) => pair && !names.has(pair[1]))
    .map(([, name, value]) => wire({ name, value, domain: host, hostOnly: true, path: '/', secure: false, httpOnly: false }));
}
