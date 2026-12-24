import type { Metadata } from "next";
import "@fontsource-variable/funnel-display/wght.css";
import "@fontsource-variable/funnel-sans/wght.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import { Provider } from "@/components/provider";
import {
  appName,
  basePath,
  pageImagePath,
  siteUrl,
  tagline,
} from "@/lib/shared";
import "./global.css";

export const metadata: Metadata = {
  metadataBase: new URL(`${siteUrl}/`),
  title: { default: `${appName} for NixOS`, template: `%s | ${appName}` },
  description: tagline,
  icons: `${basePath}/icon.svg`,
  openGraph: { siteName: appName, type: "website", images: pageImagePath([]) },
  twitter: { card: "summary_large_image" },
};

export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen flex-col">
        <Provider>{children}</Provider>
      </body>
    </html>
  );
}
