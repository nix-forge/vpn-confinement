import { ServerCodeBlock } from "fumadocs-ui/components/codeblock.rsc";
import Link from "next/link";
import type { ReactNode } from "react";
import { ConfinementDiagram } from "@/components/confinement-diagram";
import { repoUrl } from "@/lib/shared";

const config = `services.vpnConfinement.namespaces.vpn = {
  # The WireGuard file from your provider
  wireguard.configFile = "/var/lib/vpn-confinement/vpn.conf";

  # Optional: a web UI at http://localhost:8080
  publishToLocalhost.tcp = [ 8080 ];
};

systemd.services.qbittorrent.vpn.enable = true;`;

const doctor = `$ sudo vpn-confinement-doctor
vpn: 1 problem
  wg0; balanced profile; DNS strict; IPv6 disable
  published to localhost: host port 8080, namespace port 8080
  problem: tunnel is down: wireguard-wg0 is inactive
    fix: systemctl start wireguard-wg0 qbittorrent
  service qbittorrent: inactive, no process`;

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
] as const;

function Section(props: {
  title: string;
  intro: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="grid gap-8 border-t py-16 lg:grid-cols-[2fr_3fr] lg:gap-14">
      <div>
        <h2 className="font-display text-2xl font-bold sm:text-3xl">
          {props.title}
        </h2>
        <div className="mt-4 space-y-4 text-fd-muted-foreground">
          {props.intro}
        </div>
      </div>
      <div className="min-w-0">{props.children}</div>
    </section>
  );
}

export default function HomePage() {
  return (
    <main className="mx-auto w-full max-w-6xl px-5 sm:px-8">
      <section className="grid items-center gap-12 py-14 lg:grid-cols-2 lg:py-24">
        <div>
          <h1 className="font-display text-4xl leading-[1.08] font-extrabold sm:text-5xl xl:text-6xl">
            Your service uses the VPN, or nothing at all.
          </h1>
          <p className="mt-6 max-w-lg text-lg text-fd-muted-foreground">
            A NixOS module that sends the services you choose through WireGuard.
            If the tunnel drops, their traffic stops instead of leaking. The
            rest of your host stays as it is.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link className="button button-primary" href="/docs/quick-start">
              Get started
            </Link>
            <a className="button" href={repoUrl}>
              View on GitHub
            </a>
          </div>
        </div>
        <ConfinementDiagram />
      </section>

      <Section
        title="Declare a tunnel, pick your services"
        intro={
          <>
            <p>
              Point the module at your provider&apos;s WireGuard file, then turn
              on one option per service.
            </p>
            <p>
              Ready-made configurations:{" "}
              <Link className="link" href="/docs/recipes/qbittorrent">
                qBittorrent
              </Link>{" "}
              and{" "}
              <Link className="link" href="/docs/recipes/transmission">
                Transmission
              </Link>
              .
            </p>
          </>
        }
      >
        <ServerCodeBlock lang="nix" code={config} />
      </Section>

      <Section
        title="What happens when something goes wrong"
        intro={
          <p>
            Each case ends with the service offline, not exposed. The{" "}
            <Link className="link" href="/docs/concepts/threat-model">
              threat model
            </Link>{" "}
            also lists what is not covered. A VPN does not make you anonymous.
          </p>
        }
      >
        <dl className="divide-y">
          {situations.map(([situation, result]) => (
            <div
              key={situation}
              className="grid gap-1 py-4 first:pt-0 sm:grid-cols-2 sm:gap-8"
            >
              <dt className="font-semibold">{situation}</dt>
              <dd className="text-fd-muted-foreground">{result}</dd>
            </div>
          ))}
        </dl>
      </Section>

      <Section
        title="Made for real setups"
        intro={
          <p>
            Confined does not mean cut off. You open what a service needs, one
            port at a time.
          </p>
        }
      >
        <dl className="divide-y">
          {uses.map(([use, result, href]) => (
            <div
              key={use}
              className="grid gap-1 py-4 first:pt-0 sm:grid-cols-2 sm:gap-8"
            >
              <dt className="font-semibold">
                <Link className="link" href={href}>
                  {use}
                </Link>
              </dt>
              <dd className="text-fd-muted-foreground">{result}</dd>
            </div>
          ))}
        </dl>
      </Section>

      <Section
        title="Problems come with a fix"
        intro={
          <p>
            <Link className="link" href="/docs/reference/doctor">
              vpn-confinement-doctor
            </Link>{" "}
            checks the tunnel, firewall, DNS and services on the running system.
            It finds the root cause and prints the command to run. It never
            reads your keys or sends traffic.
          </p>
        }
      >
        <ServerCodeBlock lang="console" code={doctor} />
      </Section>

      <Section
        title="Tested from the outside"
        intro={
          <p>
            The{" "}
            <a
              className="link"
              href={`${repoUrl}/blob/main/tests/vm/leaks.nix`}
            >
              leak test
            </a>{" "}
            runs on every pull request.
          </p>
        }
      >
        <p className="max-w-2xl text-lg">
          One virtual machine plays your Internet provider and records every
          packet that a second one sends, starting before it boots. The test
          cuts the tunnel, deletes the namespace, restarts the firewall and
          changes the policy while confined services keep trying to get out. It
          fails if any of their traffic leaves outside WireGuard.
        </p>
      </Section>

      <footer className="flex flex-wrap justify-between gap-4 border-t py-10 text-sm text-fd-muted-foreground">
        <p>MIT licensed. For NixOS 26.11 and unstable.</p>
        <nav className="flex flex-wrap gap-6" aria-label="Project">
          <Link href="/docs/concepts/comparison">Comparison</Link>
          <Link href="/docs/project/contributing">Contributing</Link>
          <Link href="/docs/project/security">Security</Link>
          <a href={repoUrl}>GitHub</a>
        </nav>
      </footer>
    </main>
  );
}
