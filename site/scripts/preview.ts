// Serves the export under the same base path as GitHub Pages.
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { basePath } from "../src/lib/shared";

const out = fileURLToPath(new URL("../out", import.meta.url));

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: Number(process.env.PORT ?? 4321),
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (!pathname.startsWith(`${basePath}/`)) {
      return Response.redirect(`${basePath}/`);
    }
    const path = decodeURI(pathname.slice(basePath.length));
    const file = Bun.file(
      join(out, path.endsWith("/") ? `${path}index.html` : path),
    );
    return (await file.exists())
      ? new Response(file)
      : new Response(Bun.file(join(out, "404.html")), { status: 404 });
  },
});

console.log(`Serving http://127.0.0.1:${server.port}${basePath}/`);
