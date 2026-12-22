import { fileURLToPath } from "node:url";

// AutoAR serves the app and its API under this path; src/lib/base-path.ts has the same value.
const basePath = "/hunt";

// Static export: `NEXT_EXPORT=1 next build` produces a pure static directory at web/out,
// embedded by the engine. Dev (next dev) leaves the variable unset, keeping the API reverse proxy and hot reload.
const isExport = process.env.NEXT_EXPORT === "1";
// Demo: the whole site runs on mock, no backend, no reverse proxy needed.
const isMock = process.env.NEXT_PUBLIC_MOCK === "1";

/** @type {import('next').NextConfig} */
const nextConfig = {
  basePath,
  // Prevent a parent directory's lockfile from affecting root inference and asset path generation.
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactCompiler: true,
  // Keep `next dev` from writing an AGENTS.md into the repository.
  agentRules: false,
  // Allow accessing dev resources (HMR) from LAN IPs; add or remove as needed.
  // In dev, allow any IPv4 origin to access /_next/* and HMR (unaffected by LAN IP changes).
  // Note: Next forbids a bare "*" for security; use segmented wildcards — "*.*.*.*" matches any IPv4.
  allowedDevOrigins: ["*.*.*.*"],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  ...(isExport
    ? {
        // Pure static export: no Node runtime; images unoptimized; each route emits <route>/index.html.
        output: "export",
        images: { unoptimized: true },
        trailingSlash: true,
      }
    : isMock
      ? {
          images: { unoptimized: true },
        }
      : {
          // Gzip would hold back SSE frames, which go through the rewrites below.
          compress: false,
          // AutoAR's pages end in "/"; without this Next redirects /ui/ to /ui and AutoAR redirects it back.
          skipTrailingSlashRedirect: true,
          // Dev: AutoAR (default :8000, override with AUTOAR_API) serves its own pages, the login and both APIs.
          // Open http://localhost:3000/ui/ to sign in, then http://localhost:3000/hunt/.
          // AUTOPENTEST_API sends the engine's API straight to an engine that runs without AUTOAR_HUNT_SECRET.
          async rewrites() {
            const autoar = process.env.AUTOAR_API ?? "http://localhost:8000";
            const engine = process.env.AUTOPENTEST_API ?? `${autoar}${basePath}`;
            return [
              { source: `${basePath}/api/:path*`, destination: `${engine}/api/:path*`, basePath: false },
              { source: "/api/:path*", destination: `${autoar}/api/:path*`, basePath: false },
              // Its own rule: with an empty path the one below would ask for /ui, which AutoAR redirects to /ui/.
              { source: "/ui/", destination: `${autoar}/ui/`, basePath: false },
              { source: "/ui/:path*", destination: `${autoar}/ui/:path*`, basePath: false },
            ];
          },
        }),
};

export default nextConfig;
