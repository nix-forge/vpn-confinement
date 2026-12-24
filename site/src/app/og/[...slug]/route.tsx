import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ImageResponse } from "next/og";
import { notFound } from "next/navigation";
import { appName, tagline } from "@/lib/shared";
import { source } from "@/lib/source";

export const revalidate = false;
export const dynamicParams = false;

const wyrm = `data:image/svg+xml;base64,${readFileSync(join(process.cwd(), "public/wyrm.svg"), "base64")}`;

const font = readFileSync(
  join(
    process.cwd(),
    "node_modules/@fontsource/funnel-display/files/funnel-display-latin-700-normal.woff",
  ),
);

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
        padding: "60px 64px",
        background: "#d8f1e4",
        color: "#10241f",
        fontFamily: "Funnel Display",
      }}
    >
      <img
        src={wyrm}
        alt=""
        width={520}
        height={500}
        style={{ position: "absolute", right: 24, bottom: 0 }}
      />
      <span style={{ fontSize: 40, letterSpacing: "-0.02em" }}>
        {appName} for NixOS
      </span>
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 24,
          width: 600,
        }}
      >
        <span
          style={{ fontSize: 68, lineHeight: 1.04, letterSpacing: "-0.03em" }}
        >
          {page?.data.title ?? "Your service uses the VPN, or nothing at all."}
        </span>
        <span style={{ fontSize: 29, lineHeight: 1.35, color: "#3c5a51" }}>
          {page?.data.description ?? tagline}
        </span>
      </div>
    </div>,
    {
      width: 1200,
      height: 630,
      fonts: [{ name: "Funnel Display", data: font, weight: 700 }],
    },
  );
}

export function generateStaticParams() {
  return [[], ...source.getPages().map((page) => page.slugs)].map((slugs) => ({
    slug: [...slugs, "image.png"],
  }));
}
