import starlight from "@astrojs/starlight";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://nix-forge.github.io",
  base: "/vpn-confinement/",
  // Pages merged into the setup guide.
  redirects: {
    "/guides/reverse-proxy": "/vpn-confinement/guides/common-deployments/",
    "/guides/advanced-tuning": "/vpn-confinement/guides/common-deployments/",
  },
  integrations: [
    starlight({
      title: "vpn-confinement",
      description:
        "Fail-closed WireGuard confinement for selected NixOS services",
      logo: {
        src: "./src/assets/logo.png",
        alt: "vpn-confinement",
      },
      favicon: "/logo.png",
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/nix-forge/vpn-confinement",
        },
      ],
      customCss: ["./src/styles/global.css"],
      disable404Route: true,
      sidebar: [
        {
          label: "Getting Started",
          items: [
            { label: "Overview", slug: "index" },
            { label: "Set up a namespace", slug: "guides/common-deployments" },
            { label: "Transmission recipe", slug: "guides/transmission" },
            { label: "Troubleshooting", slug: "guides/troubleshooting" },
            { label: "Diagnostics", slug: "guides/diagnostics" },
            {
              label: "Choosing Profiles",
              slug: "guides/security-profile-decision-matrix",
            },
            { label: "Upgrading", slug: "guides/upgrading" },
          ],
        },
        {
          label: "Core Concepts",
          items: [
            { label: "Architecture", slug: "architecture" },
            { label: "Threat Model", slug: "threat-model" },
          ],
        },
        {
          label: "Advanced",
          items: [
            { label: "Performance", slug: "guides/performance" },
            {
              label: "Security Exceptions",
              slug: "guides/security-exceptions",
            },
          ],
        },
        {
          label: "Reference",
          items: [
            {
              label: "Generated Options",
              slug: "reference/options-generated",
            },
          ],
        },
        {
          label: "Project",
          items: [
            { label: "Contributing", slug: "contributing" },
            { label: "Security", slug: "security" },
            { label: "Code of Conduct", slug: "code-of-conduct" },
          ],
        },
      ],
    }),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
