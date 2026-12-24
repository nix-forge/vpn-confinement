import { ServerCodeBlock } from "fumadocs-ui/components/codeblock.rsc";
import Link from "next/link";
import type { ReactNode } from "react";
import { TunnelDemo } from "@/components/tunnel-demo";
import { Wyrm, WyrmTail } from "@/components/wyrm";
import { repoUrl } from "@/lib/shared";

const config = `services.wyrmhole.namespaces.vpn = {
  # The WireGuard file from your provider
  wireguard.configFile =
    "/var/lib/wyrmhole/vpn.conf";

  # Optional: a web UI at http://localhost:8080
  publishToLocalhost.tcp = [ 8080 ];
};

systemd.services.qbittorrent.vpn.enable = true;`;

const situations = [
  [
    "The VPN server goes offline",
    "Traffic waits until it is back. Nothing falls back to your ISP.",
  ],
  ["The tunnel or its firewall fails to start", "The service does not start."],
  [
    "The service asks another DNS server",
    "Plain DNS works only with your provider's resolver, through the tunnel.",
  ],
  [
    "Your ISP offers IPv6 and the VPN does not",
    "IPv6 is off in the namespace, so there is nothing to leak through.",
  ],
  [
    "The service asks a host daemon to connect for it",
    "Host sockets under /run are hidden from it.",
  ],
  [
    "You keep the private key in the Nix store",
    "The build fails, because every user could read the key.",
  ],
] as const;

const uses = [
  [
    "Forwarded ports",
    "Proton VPN and others change the port. The service gets the new one by itself.",
    "/docs/guides/incoming-ports",
  ],
  [
    "Web UIs",
    "Open them on localhost or on your LAN, and never on the VPN side.",
    "/docs/guides/web-ui",
  ],
  [
    "Podman containers",
    "One option puts a container behind the same tunnel.",
    "/docs/guides/containers",
  ],
  [
    "Browsers and commands",
    "Run a single program through the VPN, apart from your other files.",
    "/docs/guides/run-a-command",
  ],
  [
    "Host and LAN services",
    "Let an app use one port of a database or media manager, and nothing else there.",
    "/docs/guides/host-services",
  ],
  [
    "Existing secrets",
    "Keep the WireGuard key in sops-nix or agenix, if you already use one.",
    "/docs/guides/secrets",
  ],
] as const;

const band = "mx-auto w-full max-w-6xl px-5 sm:px-8";

function Heading({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="max-w-2xl">
      <h2 className="heading text-3xl sm:text-4xl">{title}</h2>
      <p className="mt-4 text-lg text-fd-muted-foreground">{children}</p>
    </div>
  );
}

function Terminal({ children }: { children: ReactNode }) {
  return (
    <div className="terminal" tabIndex={0} role="region" aria-label="Terminal">
      {children}
    </div>
  );
}

export default function HomePage() {
  return (
    <main>
      <section className="bg-stage text-stage-foreground">
        <div
          className={`${band} grid items-center gap-10 py-12 lg:grid-cols-[1fr_1.15fr] lg:gap-6 lg:py-14`}
        >
          <div>
            <h1 className="heading text-[2.6rem] leading-[1.03] sm:text-6xl">
              Your service uses the VPN, or nothing at all.
            </h1>
            <p className="mt-6 max-w-md text-balance text-lg text-stage-muted">
              A NixOS module that sends the services you choose through
              WireGuard. If the tunnel drops, their traffic stops instead of
              leaking. The rest of your host stays as it is.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link className="button" href="/docs/quick-start">
                Get started
              </Link>
              <a className="button button-plain" href={repoUrl}>
                View on GitHub
              </a>
            </div>
          </div>
          <div className="text-stage-muted">
            <TunnelDemo />
          </div>
        </div>
      </section>

      <section className={`${band} py-20`}>
        <Heading title="Declare a tunnel, pick your services">
          Point the module at your provider&apos;s WireGuard file, then turn on
          one option for any systemd service.{" "}
          <Link className="link" href="/docs/guides/containers">
            Podman containers
          </Link>{" "}
          and{" "}
          <Link className="link" href="/docs/guides/run-a-command">
            single programs
          </Link>{" "}
          work too.
        </Heading>
        <div className="mt-10 grid items-start gap-5 lg:grid-cols-2">
          <ServerCodeBlock
            lang="nix"
            code={config}
            codeblock={{ title: "vpn.nix", className: "my-0" }}
          />
          <Terminal>
            <b>$ sudo wyrmhole-doctor</b>
            {"\nvpn: "}
            <em>OK</em>
            {
              "\n  wg0; balanced profile; DNS strict; IPv6 disable\n  published to localhost: host port 8080,\n    namespace port 8080\n  service qbittorrent: active, in namespace\n  handshakes: 6 s ago"
            }
          </Terminal>
        </div>
      </section>

      <section className="overflow-hidden border-y bg-fd-card">
        <div className={`${band} relative py-20`}>
          <svg
            className="absolute right-0 -bottom-px hidden w-96 lg:block"
            viewBox="600 70 520 400"
            data-tunnel="down"
            aria-hidden="true"
          >
            <Wyrm id="shut" hole={false} />
          </svg>
          <Heading title="When something goes wrong">
            Each case ends with the service offline, not exposed. The{" "}
            <Link className="link" href="/docs/concepts/threat-model">
              threat model
            </Link>{" "}
            also lists what is not covered. A VPN does not make you anonymous.
          </Heading>
          <dl className="mt-10 divide-y border-y lg:mr-88">
            {situations.map(([situation, result]) => (
              <div
                key={situation}
                className="grid gap-1 py-5 md:grid-cols-2 md:gap-8"
              >
                <dt className="font-bold">{situation}</dt>
                <dd className="text-fd-muted-foreground">{result}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section className={`${band} py-20`}>
        <Heading title="Confined, not cut off">
          You open what a service needs, one port at a time.
        </Heading>
        <ul className="mt-10 grid gap-px overflow-hidden rounded-xl border bg-fd-border sm:grid-cols-2 lg:grid-cols-3">
          {uses.map(([use, result, href]) => (
            <li key={use} className="bg-fd-background">
              <Link
                className="block h-full p-6 transition-colors hover:bg-fd-muted"
                href={href}
              >
                <h3 className="heading text-xl">{use}</h3>
                <p className="mt-2 text-fd-muted-foreground">{result}</p>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <section
        className={`${band} grid items-start gap-x-14 gap-y-8 pb-20 lg:grid-cols-2`}
      >
        <div>
          <h2 className="heading text-3xl sm:text-4xl">
            Problems come with a fix
          </h2>
          <p className="mt-4 text-lg text-fd-muted-foreground">
            <Link className="link" href="/docs/reference/doctor">
              wyrmhole-doctor
            </Link>{" "}
            checks the tunnel, firewall, DNS and services on the running system.
            It finds the root cause and prints the command to run. It never
            reads your keys or sends traffic.
          </p>
        </div>
        <Terminal>
          <b>$ sudo wyrmhole-doctor</b>
          {"\nvpn: "}
          <strong>1 problem</strong>
          {
            "\n  wg0; balanced profile; DNS strict; IPv6 disable\n  problem: tunnel is down: wireguard-wg0 is inactive\n    fix: "
          }
          <em>systemctl start wireguard-wg0 qbittorrent</em>
          {"\n  service qbittorrent: inactive, no process"}
        </Terminal>
      </section>

      <section className="border-t bg-fd-card">
        <div className={`${band} py-20`}>
          <Heading title="Tested from the outside">
            One virtual machine plays your Internet provider and records every
            packet that a second one sends, starting before it boots. The{" "}
            <a
              className="link"
              href={`${repoUrl}/blob/main/tests/vm/leaks.nix`}
            >
              leak test
            </a>{" "}
            cuts the tunnel, deletes the namespace, restarts the firewall and
            changes the policy while confined services keep trying to get out.
            It runs on every pull request, and fails if any of their traffic
            leaves outside WireGuard.
          </Heading>
        </div>
      </section>

      <footer className="bg-stage text-stage-foreground">
        <div className={`${band} pt-16 pb-10`}>
          <div className="flex items-end justify-between gap-8">
            <div className="pb-6">
              <h2 className="heading max-w-lg text-3xl sm:text-4xl">
                Two settings to your first confined service
              </h2>
              <div className="mt-7 flex flex-wrap gap-3">
                <Link className="button" href="/docs/quick-start">
                  Get started
                </Link>
                <Link
                  className="button button-plain"
                  href="/docs/concepts/comparison"
                >
                  Is it the right tool?
                </Link>
              </div>
            </div>
            <svg
              className="hidden w-48 shrink-0 sm:block"
              viewBox="1150 440 170 196"
              data-tunnel="up"
              aria-hidden="true"
            >
              <WyrmTail id="footer" />
            </svg>
          </div>
          <div className="mt-10 flex flex-wrap justify-between gap-4 text-sm text-stage-muted">
            <p>MIT licensed. For NixOS 26.11 and unstable.</p>
            <nav className="flex flex-wrap gap-6" aria-label="Project">
              <Link href="/docs/project/contributing">Contributing</Link>
              <Link href="/docs/project/security">Security</Link>
              <a href={repoUrl}>GitHub</a>
            </nav>
          </div>
        </div>
      </footer>
    </main>
  );
}
