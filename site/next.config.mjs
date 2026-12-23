import { fileURLToPath } from "node:url";
import { createMDX } from "fumadocs-mdx/next";

/** @type {import('next').NextConfig} */
const config = {
  output: "export",
  // GitHub Pages serves the project under this path. src/lib/shared.ts repeats it.
  basePath: "/vpn-confinement",
  // Keeps the /page/ URLs of the previous site.
  trailingSlash: true,
  reactStrictMode: true,
  // The recipes include files from ../examples.
  turbopack: { root: fileURLToPath(new URL("..", import.meta.url)) },
};

export default createMDX()(config);
