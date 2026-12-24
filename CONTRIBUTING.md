# Contributing

Thanks for your interest in improving Wyrmhole.

## Development Setup

- Install Nix with flakes enabled.
- Clone the repository.
- Enter the development environment:

```bash
nix develop
```

## Before Opening a Pull Request

Run these checks locally:

```bash
nix fmt
nix flake check --show-trace --system x86_64-linux
```

The `eval` check reads its firewall tables back from the kernel in a
throwaway user and network namespace, so it needs unprivileged user namespaces.
Ubuntu 24.04 and later restrict them through AppArmor; allow them with
`sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`.

If you have access to additional platforms, also run:

```bash
nix flake check --show-trace --system aarch64-linux
```

If your change affects options or docs, build the docs site. The build also
fails on broken internal links. The options reference and the site copies of
the root documents are generated, not committed:

```bash
bash site/scripts/generate-options.sh x86_64-linux
bun install --cwd site --frozen-lockfile
bun run --cwd site check
bun run --cwd site build
bun run --cwd site preview # or `dev`, to reload while you write
```

## Testing policy

CI runs formatting, flake evaluation, dependency review, CodeQL, the generated
documentation build, and the applicable VM/runtime checks on pull requests and
merge groups. Run the focused check for the behavior you changed, then the
commands above before requesting review. For example,
`nix build -L .#checks.x86_64-linux.vm-ports` runs `tests/vm/ports.nix`, and
`eval` or `doctor` in its place needs no virtual machine. The `vm-*` checks need
KVM and exist only for x86_64-linux.

Every major change to namespace, routing, DNS, firewall, credentials, service
lifecycle, or public interfaces must add or update an automated test. If an
automated test is not practical, record the reason, manual evidence, and a
follow-up plan in the pull request. Security and dependency findings follow the
[dependency-management policy](https://github.com/nix-forge/wyrmhole/blob/main/docs/dependency-management.md).

Project docs live in `site/content/docs/`, and the site uses
[Fumadocs](https://fumadocs.dev). Files in `examples/` are included in the
recipe pages, so change them there. `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md` and `SECURITY.md` at the repository root, and `icon.svg` and
`wyrm.svg` in `.github/assets/`, are the sources for their site copies.

## Contribution Guidelines

- Keep changes focused and easy to review.
- Prefer secure defaults and fail-closed behavior.
- Document user-visible option or behavior changes.
- Include tests for behavior and assertions where practical.
- Avoid introducing compatibility escape hatches unless there is a clear
  operational need.

## Code layout

- `modules/wyrmhole/`: the NixOS module. `default.nix` imports the files
  that define options or configuration:

  | File | Part |
  | --- | --- |
  | `options.nix` | the options of a namespace, and its `derived.*` values |
  | `units.nix` | the `vpn` options of services and sockets, and their sandbox |
  | `namespace.nix` | the namespace, endpoint pinning and WireGuard units |
  | `config-file.nix` | the tunnel from a provider's file |
  | `containers.nix` | Podman containers in a namespace |
  | `port-forwarding.nix` | the port that a provider assigns |
  | `proxies.nix` | ports that sockets proxy to and from the host and the LAN |
  | `run.nix`, `doctor.nix` | the two commands |
  | `assertions/` | errors and warnings that depend on several options |

  The others are functions that those files import: `names.nix` (every derived
  name), `addresses.nix` (address parsing), `types.nix` (option types),
  `nftables.nix` (rulesets), `sandbox.nix` (what confined processes see) and
  `service-audit.nix` (what a unit's settings allow).

- `packages/`: the Rust programs that hosts run, one package each.

- `flake/`: the flake outputs. `flake/dev/` holds the checks, the formatter and
  the development shell. It has its own inputs, which users of the module never
  fetch.

- `examples/`: complete configurations. The recipes in the documentation show
  them, and a VM test runs them.

- `site/`: the website. User documentation is in `site/content/docs/`.

- `docs/`: policies for maintainers.

- `security/`: which reported vulnerabilities affect the project.

A name that appears in more than one file, such as a unit, a path or an nftables
table, belongs in `names.nix`. The Rust programs get names through the files
that the module writes, and never compose their own. The exceptions are
`/run/netns`, which belongs to iproute2, and the nftables sets that
`nftables.nix` declares for `packages/config-file`.

## Test layout

- `tests/eval/`: one fast evaluation check (`.#checks.<system>.eval`) with the
  rejection table, unit wiring invariants and firewall policy matrix. Rejection
  cases match an option path plus a key phrase, and an unrelated failure never
  counts as a pass. It also runs the doctor, and `render` of the provider-file
  program, with the files that the module writes for them.
- `packages/doctor/src/inspect/tests.rs`: doctor unit tests against a fake host
  (`.#checks.<system>.doctor`).
- `packages/config-file/src/` and `packages/port-forwarding/src/`: unit tests for
  reading provider files and NAT-PMP answers, next to the code they test
  (`.#checks.<system>.config-file` and `port-forwarding`). Hosts that build the packages
  do not run these tests; only the checks do.
- `packages/doctor/fuzz/`: feeds the doctor random tool output. CI runs it; try
  it with `nix run .#doctor-fuzz -- -max_total_time=60`.
- `tests/vm/leaks.nix`: an outside observer captures the client's uplink from
  boot and asserts that only WireGuard leaves it.
- `tests/vm/services.nix`: service sandboxing, socket activation, host
  publishing, diagnostics and the files in `examples/`.
- `tests/vm/config-file.nix`: a provider file from boot without name resolution
  to a mistake in it, with an endpoint that is a host name.
- `tests/vm/ports.nix`: ports published to localhost and the LAN, a port of
  another machine, and port changes that keep the tunnel and open connections.
- `tests/vm/port-forwarding.nix`: a port from a NAT-PMP gateway, with its firewall
  rule, its services, a change and its end.
- `tests/vm/containers.nix`: a Podman container in a namespace.
- `tests/vm/desktop.nix`: `wyrmhole-run --desktop` with a headless Wayland
  compositor.
- `tests/vm/benchmark.nix`: an opt-in measurement, not a check
  (`nix build .#vpn-benchmark`).
- `tests/vm/provider.nix` and `tests/vm/loopback-peer.nix`: the VPN servers of the
  VM tests, on a machine of its own and on the client itself.
- `tests/common.nix`: the keys, addresses and provider file that the tests share.
- `tests/tools/`: the programs these tests run inside the VMs and the build
  sandbox.

The evaluation and VM checks also run on the current stable NixOS release, as
`stable-eval`, `stable-vm-leaks` and so on. When a new release is out, change
`nixpkgs-stable` in `flake/dev/flake.nix`.

## Languages

Nix is the main language. For anything new, use the first of these that fits:

1. Nix, with functions from `lib` and builders from `pkgs` instead of
   hand-written ones. [Noogle](https://noogle.dev) searches both.
2. A program that nixpkgs already packages. Call it with `lib.getExe` or
   `lib.getExe'`.
3. Rust, for code that has to parse, decide or use system calls. Unsafe code is
   forbidden, Clippy warnings fail the checks, and each dependency needs a
   reason: hosts compile the programs under `packages/` themselves.

Keep shell to a few lines that call programs. The VM test scripts are Python
because the NixOS test driver accepts nothing else.

## Pull Request Expectations

- Describe what changed and why.
- Document security impact when network, DNS, namespace, or lifecycle behavior
  changes.
- Note migration impact if defaults or assertions change, and add it to
  `site/content/docs/help/upgrading.md`.

## Reporting Security Issues

Do not open public issues for vulnerabilities. Follow
[SECURITY.md](https://github.com/nix-forge/wyrmhole/blob/main/SECURITY.md) and use GitHub private vulnerability reporting for
this repository.

## Code of Conduct

By participating in this project, you agree to follow `CODE_OF_CONDUCT.md`.
