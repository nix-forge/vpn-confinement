export const appName = "VPN Confinement";
export const tagline =
  "Run selected NixOS services through WireGuard. If the tunnel drops, their traffic stops instead of leaking.";
export const basePath = "/vpn-confinement";
export const siteUrl = `https://nix-forge.github.io${basePath}`;
export const repoUrl = "https://github.com/nix-forge/vpn-confinement";

export function pageImagePath(slugs: string[]) {
  return ["/og", ...slugs, "image.png"].join("/");
}
