import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ImageResponse } from "next/og";
import { notFound } from "next/navigation";
import { appName, tagline } from "@/lib/shared";
import { source } from "@/lib/source";

export const revalidate = false;
export const dynamicParams = false;

const logo = `data:image/png;base64,${readFileSync(join(process.cwd(), "public/logo.png"), "base64")}`;

/** Social preview images. /og/image.png is the one of the landing page. */
export async function GET(
  _request: Request,
  { params }: RouteContext<"/og/[...slug]">,
) {
  const slugs = (await params).slug.slice(0, -1);
  const page = slugs.length > 0 ? source.getPage(slugs) : undefined;
  if (slugs.length > 0 && !page) notFound();

  return new ImageResponse(
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: 72,
        background: "#110d0e",
        color: "#f1ebec",
        borderBottom: "14px solid #be1824",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 24 }}>
        <img src={logo} alt="" width={96} height={96} />
        <span style={{ fontSize: 38 }}>{appName} for NixOS</span>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 24 }}>
        <span style={{ fontSize: 76, lineHeight: 1.1 }}>
          {page?.data.title ?? "Your service uses the VPN, or nothing at all."}
        </span>
        <span style={{ fontSize: 34, lineHeight: 1.4, color: "#b3a8aa" }}>
          {page?.data.description ?? tagline}
        </span>
      </div>
    </div>,
    { width: 1200, height: 630 },
  );
}

export function generateStaticParams() {
  return [[], ...source.getPages().map((page) => page.slugs)].map((slugs) => ({
    slug: [...slugs, "image.png"],
  }));
}
