// Runs after `next build`: adds redirects from the URLs of the previous site,
// then fails if an internal link or anchor in the export is broken.
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { basePath, siteUrl } from "../src/lib/shared";

const out = fileURLToPath(new URL("../out", import.meta.url));

const redirects: Record<string, string> = {
  architecture: "docs/concepts/architecture",
  "code-of-conduct": "docs/project/code-of-conduct",
  contributing: "docs/project/contributing",
  "guides/advanced-tuning": "docs/guides/confine-a-service",
  "guides/common-deployments": "docs/quick-start",
  "guides/diagnostics": "docs/reference/doctor",
  "guides/performance": "docs/reference/performance",
  "guides/reverse-proxy": "docs/guides/web-ui",
  "guides/security-exceptions": "docs/reference/security-exceptions",
  "guides/security-profile-decision-matrix": "docs/concepts/profiles",
  "guides/transmission": "docs/recipes/transmission",
  "guides/troubleshooting": "docs/help/troubleshooting",
  "guides/upgrading": "docs/help/upgrading",
  "reference/options-generated": "docs/reference/options",
  security: "docs/project/security",
  "threat-model": "docs/concepts/threat-model",
};

const pages = readdirSync(out, { recursive: true, encoding: "utf8" }).filter(
  (file) => file.endsWith(".html"),
);

for (const [from, to] of Object.entries(redirects)) {
  if (!existsSync(join(out, to, "index.html"))) {
    throw new Error(`Redirect ${from} points to a missing page: ${to}`);
  }
  const url = `${basePath}/${to}/`;
  const file = join(out, from, "index.html");
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(
    file,
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Moved</title>
<link rel="canonical" href="${siteUrl}/${to}/">
<script>location.replace(${JSON.stringify(url)} + location.hash)</script>
<meta http-equiv="refresh" content="0; url=${url}">
<p>This page moved to <a href="${url}">${url}</a>.</p>
</html>
`,
  );
}

const html = new Map(
  pages.map((page) => [page, readFileSync(join(out, page), "utf8")]),
);

function isBroken(href: string, base: URL) {
  const url = new URL(href.replaceAll("&amp;", "&"), base);
  if (url.origin !== base.origin) return false;
  if (!url.pathname.startsWith(`${basePath}/`)) return true;
  const path = decodeURI(url.pathname.slice(basePath.length + 1));
  const text = html.get(
    path === "" || path.endsWith("/") ? `${path}index.html` : path,
  );
  if (text === undefined) return !existsSync(join(out, path));
  const anchor = decodeURIComponent(url.hash.slice(1));
  return anchor !== "" && !text.includes(`id="${anchor}"`);
}

const broken: string[] = [];
for (const [page, text] of html) {
  const base = new URL(page.replace(/index\.html$/, ""), `${siteUrl}/`);
  for (const [, href] of text.matchAll(/<a\b[^>]*?\shref="([^"]*)"/g)) {
    if (href !== undefined && isBroken(href, base)) {
      broken.push(`${page}: ${href}`);
    }
  }
}
if (broken.length > 0) {
  throw new Error(`Broken links:\n${[...new Set(broken)].join("\n")}`);
}
console.log(`Checked the links of ${pages.length} pages.`);
