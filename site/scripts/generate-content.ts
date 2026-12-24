// Writes the files that have their source elsewhere: the root documents, the
// images and the options reference. Git ignores all of them.
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));

function writePage(
  path: string,
  page: { title: string; description: string; editPath: string; body: string },
) {
  const target = join(repoRoot, "site/content/docs", path);
  mkdirSync(dirname(target), { recursive: true });
  const { body, ...frontmatter } = page;
  const header = Object.entries(frontmatter).map(
    ([key, value]) => `${key}: ${JSON.stringify(value)}`,
  );
  writeFileSync(target, ["---", ...header, "---", "", body].join("\n"));
}

const rootDocuments = [
  {
    from: "CONTRIBUTING.md",
    title: "Contributing",
    description: "Set up a checkout, run the checks and open a pull request.",
  },
  {
    from: "SECURITY.md",
    title: "Security policy",
    description: "Supported versions and how to report a vulnerability.",
  },
  {
    from: "CODE_OF_CONDUCT.md",
    title: "Code of conduct",
    description: "What we expect from everyone who takes part.",
  },
];

for (const { from, title, description } of rootDocuments) {
  const body = readFileSync(join(repoRoot, from), "utf8").replace(
    /^#\s+.*\n+/,
    "",
  );
  const name = from.toLowerCase().replaceAll("_", "-");
  writePage(`project/${name}`, { title, description, editPath: from, body });
}

mkdirSync(join(repoRoot, "site/public"), { recursive: true });
for (const image of ["icon.svg", "wyrm.svg"]) {
  cpSync(
    join(repoRoot, ".github/assets", image),
    join(repoRoot, "site/public", image),
  );
}

// --- Options reference -----------------------------------------------------

type Text = { _type: string; text: string };
type Option = {
  declarations: { name: string; url: string }[];
  default?: Text;
  description: string;
  example?: Text;
  readOnly: boolean;
  type: string;
};
type Group = {
  title: string;
  intro?: string;
  /** Left out of the headings. */
  strip: string;
  /** Options go to the first group with a matching prefix, in this order. */
  prefixes: string[];
  exact?: boolean;
  /** Keeps heading anchors unique across groups. */
  anchor?: string;
};

const optionsFile = join(repoRoot, "site/options.json");
if (!existsSync(optionsFile)) {
  throw new Error(
    "Missing site/options.json. Run: bash site/scripts/generate-options.sh x86_64-linux",
  );
}
const options: Record<string, Option> = JSON.parse(
  readFileSync(optionsFile, "utf8"),
);

const namespace = "services.wyrmhole.namespaces.<name>.";

const groups: Group[] = [
  {
    title: "Module",
    intro: "Set directly under `services.wyrmhole`.",
    strip: "services.wyrmhole.",
    prefixes: ["enable", "defaultNamespace", "namespaces"],
    exact: true,
  },
  {
    title: "Namespace policy",
    intro:
      "Every option from here to [derived values](#derived-values) belongs to a namespace, under `services.wyrmhole.namespaces.<name>`.",
    strip: namespace,
    prefixes: ["enable", "securityProfile", "servicePolicy"],
    anchor: "namespace-",
  },
  {
    title: "WireGuard",
    intro:
      "The tunnel. Set `configFile` to use your provider's file, or `peer`, `privateKeyFile` and `addresses` to repeat its values in Nix. Define `networking.wireguard.interfaces` yourself for several peers in Nix.",
    strip: namespace,
    prefixes: ["wireguard.configFile", "wireguard."],
  },
  { title: "DNS", strip: namespace, prefixes: ["dns."] },
  { title: "IPv6", strip: namespace, prefixes: ["ipv6."] },
  {
    title: "Ports and host access",
    intro:
      "Who may connect to confined services, and which services on the host and the LAN they may reach. Everything is closed by default.",
    strip: namespace,
    prefixes: [
      "publishToLocalhost.",
      "publishToLan.",
      "publishToHost.",
      "connectToHost.",
      "connectToLan.",
      "ingress.",
      "portForwarding.",
      "hostLink.",
    ],
  },
  { title: "Egress", strip: namespace, prefixes: ["egress."] },
  {
    title: "Derived values",
    intro:
      "Read-only. Use these in your configuration instead of copying addresses.",
    strip: namespace,
    prefixes: ["derived."],
  },
  {
    title: "Service options",
    intro: "Set on a unit, under `systemd.services.<name>`.",
    strip: "systemd.services.<name>.",
    prefixes: [
      "vpn.enable",
      "vpn.namespace",
      "vpn.hardeningProfile",
      "vpn.hostRuntimePaths",
      "vpn.restrictBind",
      "vpn.forwardedPortVariable",
      "vpn.",
    ],
  },
  {
    title: "Socket options",
    intro: "Set on a socket unit, under `systemd.sockets.<name>`.",
    strip: "systemd.sockets.<name>.",
    prefixes: ["vpn."],
    anchor: "socket-",
  },
  {
    title: "Container options",
    intro:
      "Set on a container, under `virtualisation.oci-containers.containers.<name>`.",
    strip: "virtualisation.oci-containers.containers.<name>.",
    prefixes: ["vpn."],
    anchor: "container-",
  },
];

const readableTypes: [string, string][] = [
  [
    "16 bit unsigned integer; between 0 and 65535 (both inclusive)",
    "port number",
  ],
  [
    "((submodule) or port number convertible to it)",
    "port number, or `{ port, hostPort }`",
  ],
  ["(optionally newline-terminated) single-line string", "single-line string"],
];

function renderText(value: Text) {
  if (value["_type"] === "literalMD") return value.text;
  return `\`${value.text.replaceAll(/\s*\n\s*/g, " ")}\``;
}

function renderOption(
  name: string,
  option: Option,
  heading: string,
  id: string,
) {
  const type = readableTypes.reduce(
    (text, [from, to]) => text.replace(from, to),
    option.type,
  );
  const facts = [`**Type:** ${type.replaceAll("<", String.raw`\<`)}`];
  if (option.readOnly) facts.push("**Read-only**");
  else if (option.default)
    facts.push(`**Default:** ${renderText(option.default)}`);
  else facts.push("**Required**");
  if (option.example) facts.push(`**Example:** ${renderText(option.example)}`);

  return [
    `### \`${heading}\` [#${id}]`,
    `\`${name}\``,
    option.description.trim().replaceAll("<", String.raw`\<`),
    facts.map((fact) => `- ${fact}`).join("\n"),
  ].join("\n\n");
}

const remaining = new Map(Object.entries(options));

function takeOptions(group: Group, prefix: string) {
  const start = group.strip + prefix;
  const names = [...remaining.keys()].filter((name) =>
    group.exact ? name === start : name.startsWith(start),
  );
  return names.map((name) => {
    const option = remaining.get(name)!;
    remaining.delete(name);
    const heading = name.slice(group.strip.length);
    const id = `${group.anchor ?? ""}${heading.replaceAll(".", "-")}`;
    return renderOption(name, option, heading, id);
  });
}

const sections = groups.map((group) =>
  [
    `## ${group.title}`,
    group.intro,
    ...group.prefixes.flatMap((prefix) => takeOptions(group, prefix)),
  ]
    .filter(Boolean)
    .join("\n\n"),
);
if (remaining.size > 0) {
  throw new Error(
    `Options without a group: ${[...remaining.keys()].join(", ")}`,
  );
}

writePage("reference/options.md", {
  title: "Options",
  description: "Every option, with its type and default.",
  editPath: "modules/wyrmhole/options.nix",
  body: `Generated from the module source. Most setups need only the options in the
[quick start](../quick-start.mdx).\n\n${sections.join("\n\n")}\n`,
});
