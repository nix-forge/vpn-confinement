# Contributing

Thanks for your interest in improving `vpn-confinement`.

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
bash scripts/generate-options-doc.sh x86_64-linux
bun install --cwd site --frozen-lockfile
bun run --cwd site check
bun run --cwd site build
bun run --cwd site preview # or `dev`, to reload while you write
```

## Testing policy

CI runs formatting, flake evaluation, dependency review, CodeQL, the generated
documentation build, and the applicable VM/runtime checks on pull requests and
merge groups. Run the focused check for the behavior you changed, then the
commands above before requesting review.

Every major change to namespace, routing, DNS, firewall, credentials, service
lifecycle, or public interfaces must add or update an automated test. If an
automated test is not practical, record the reason, manual evidence, and a
follow-up plan in the pull request. Security and dependency findings follow the
[dependency-management policy](https://github.com/nix-forge/vpn-confinement/blob/main/docs/dependency-management.md).

Project docs live in `site/content/docs/`, and the site uses
[Fumadocs](https://fumadocs.dev). Files in `examples/` are included in the
recipe pages, so change them there. `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, `SECURITY.md` and `logo.png` at the repository root are the
sources for their site copies.

## Contribution Guidelines

- Keep changes focused and easy to review.
- Prefer secure defaults and fail-closed behavior.
- Document user-visible option or behavior changes.
- Include tests for behavior and assertions where practical.
- Avoid introducing compatibility escape hatches unless there is a clear
  operational need.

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
[SECURITY.md](https://github.com/nix-forge/vpn-confinement/blob/main/SECURITY.md) and use GitHub private vulnerability reporting for
this repository.

## Code of Conduct

By participating in this project, you agree to follow `CODE_OF_CONDUCT.md`.

## Test layout

- `tests/eval/`: one fast evaluation check (`.#checks.<system>.eval`) with the
  rejection table, unit wiring invariants and firewall policy matrix. Rejection
  cases match an option path plus a key phrase, and an unrelated failure never
  counts as a pass.
- `packages/doctor/src/inspect/tests.rs`: doctor unit tests against a fake host,
  run when the package builds (`.#checks.<system>.doctor`).
- `packages/tunnel/src/`: unit tests for reading provider files, next to the code
  they test (`.#checks.<system>.tunnel`).
- `packages/doctor/fuzz/`: feeds the doctor random tool output. CI runs it; try
  it with `nix run .#doctor-fuzz -- -max_total_time=60`.
- `tests/vm/leaks.nix`: an outside observer captures the client's uplink from
  boot and asserts that only WireGuard leaves it.
- `tests/vm/services.nix`: service sandboxing, socket activation, host
  publishing, diagnostics and the files in `examples/`.
- `tests/vm/features.nix`: a provider file whose endpoint is a host name, boot
  without a network, ports published to localhost and the LAN, single commands,
  and policy changes that keep connections open.
- `tests/tools/`: the programs these tests run inside the VMs and the build
  sandbox.

The evaluation and VM checks also run on the current stable NixOS release, as
`stable-eval`, `stable-vm-leaks` and so on. When a new release is out, change
`nixpkgs-stable` in `flake/dev/flake.nix`.
