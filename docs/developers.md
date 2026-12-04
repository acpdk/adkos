# Developing for adkos

How a developer builds, tests, debugs and publishes a capsule. This is a
design: nothing here is built yet beyond what [writing programs](programs.md)
describes. Its minimal version is roadmap item 14, in the base,
and the rest is item 24; it builds on [capsules](capsules.md)
and [updates](updates.md).

The goal is a first app in minutes without weakening any rule of the capsule
model: every convenience below that touches an adkos machine works only when
its profile allows development, and nothing a developer tool does is possible
on a production or kiosk profile.

## The flow

1. **Create**: `adk new calculator --template app` writes a cargo project that
   depends on `adkos-user` and `adkos-proto`, with a manifest that needs only
   what the template uses (`screen` and `input`) and `min_level` set to the
   newest released level.
2. **Write**: ordinary Rust, `#![forbid(unsafe_code)]`. The SDK generated from
   the IDL exposes only what exists at `min_level`, because every item carries
   its `@since`, so a call that is too new does not compile.
3. **Test**: `adk test` runs the unit tests on the host (under Miri too when a
   crate has `unsafe`), then the capsule in the host simulator, then in QEMU on
   the real base at every level between `min_level` and `target_level`.
4. **Run**: `adk run` starts it in the simulator or, with `--qemu`, in QEMU
   with the real base, and reloads it on every save.
5. **Publish**: `adk sign` builds the package (blobs by hash, the manifest and
   its levels) and signs it with the developer's key; the source adds its
   signature, publishes it in the transparency log and rolls it out in waves.
6. **The user** installs it; an update that needs more than the installed
   version asks through the trusted path.

`adk` stays one minimal tool on cargo, as FOUNDATIONS says: every command is a
thin layer over `cargo` and the tools below, with no build system of its own.

## Priorities

Three things shorten learning the most, so they come first:

### 1. Host simulator

Most work never needs a whole machine. The simulator runs the capsule as an
ordinary host process and serves its routed protocols in the same process.

- **The same service code**: the simulator serves protocols with the real
  service code in `libs/serve`, the code the fuzzers already drive (today
  block, file and socket; each service moves its protocol logic there, as the
  compositor and input will for `screen` and `input`), over
  in-memory channels with the real wire encoding. It does not reimplement the
  base, so it cannot drift from it as simulators of other systems do (Xcode's
  simulator differs from the device in memory, sensors and timing).
- **The same model**: the capsule receives only what its manifest, a
  development profile and the powerbox allow, with the same quotas, levels and
  refusals. A screen surface is a host window; input comes from it only while
  it has focus.
- **What it does not cover**: drivers, timing, memory pressure and anything
  that needs the kernel. `adk test` always ends in QEMU, and a package is
  never signed from a result of the simulator alone.

### 2. Errors that say what to do

- **At build time**: `adk build` compares the protocols the code links from
  `adkos-proto` with the manifest's needs and names the exact line to add or
  remove, as Tauri does with its capability files. A need the code never uses
  is a warning, because least privilege also means asking for less.
- **Against a profile**: `adk check --profile <file>` resolves the routes as
  the session would and names any need the profile leaves unrouted, as
  Fuchsia's `scrutiny` checks routes before a build ships.
- **At run time**: opening a protocol the profile did not route fails because
  it is absent from the namespace, and a refused call names the right and the
  reason (not in the manifest or refused by the user). The development console
  prints it in full. On a production profile the error carries only the code,
  so it tells an attacker nothing about the profile.

### 3. Templates

`adk new --template` with `app` (graphical), `service`, `driver` and `kiosk`
(one capsule and its profile). Each comes with the smallest manifest that
works, unit tests, a simulator test, a QEMU scenario, a CI workflow that runs
`adk test` on every supported level, and a `.gitignore` that keeps keys out.
The base ships only the `service` template, without the simulator test;
roadmap item 14 says when the others come.
The driver template targets a device class from `idl/` and runs against a
virtio device in QEMU, since the simulator has no hardware.

## Later

4. **Reload on save**: `adk run` rebuilds on save and replaces the running
   capsule. Before stopping it, the capsule is asked to save its state, as the
   mobile lifecycle already requires, and the new build restores it, which
   Flutter's hot restart does not; every reload therefore exercises the restore
   path the app needs anyway. A reload that changes the manifest stops and asks
   again.
5. **Debugging**: `adk debug` attaches gdb to QEMU's stub with the capsule's
   symbols. `adk log` reads the capsule's own logs. `adk trace` shows the IDL
   messages on the capsule's own channels, decoded by level, as `ffx` and
   Android Studio show their traces. Tracing is a capability of the
   development profile and covers only the developer's capsule, never another
   one's channels.
6. **Documentation from the IDL**: every protocol, method and field rendered
   with its `@since` level and its examples, which compile as tests, so an
   example never goes stale.
7. **Developer key in one command**: `adk key new` creates the hybrid key
   (ML-DSA-65 + Ed25519) and stores it in the host's key store, or in a hardware
   key where it supports both algorithms, never in the project;
   `adk key rotate` signs the new key with the old one, the lineage of
   [updates](updates.md#for-developers).

## Development profile

Reloading, tracing, detailed errors and installing unpublished builds on a
machine need it, and it changes nothing for other profiles. The QEMU tests of
`adk test` need none of it: they boot the profile under test, a kiosk profile
included, unchanged and without development features, on a throwaway image
with its own test owner key and a test source that signs the build like a real
one. Those test keys exist only in that image.

- Signed by the device owner like every profile, who turns development on
  explicitly; the trusted screen shows that development is on while it is.
- Accepts packages signed by a local development key that the profile names,
  separate from the key that publishes, without a source and only on that
  machine; the transparency log and waves apply only to published packages.
  This covers a driver under development too, which keeps every other
  condition of [drivers as capsules](capsules.md#drivers-as-capsules) (IOMMU,
  device classes, quotas, the owner's explicit install). Turning development
  off removes everything installed this way.
- Grants tracing, reloading and detailed errors to the developer's capsules
  only.
- A production or kiosk profile cannot include any of it, and the attestation
  of [capsules](capsules.md#kiosk) shows whether a machine runs a development
  profile.

## What others do well, and what we leave

| Tool | Taken | Left |
|---|---|---|
| Android Studio | Emulator with the real system image, Apply Changes, lint of the manifest | A heavy IDE as the usual path |
| Xcode | Previews, signing in one place | A simulator that is not the device; signing and provisioning that confuse newcomers |
| Flutter | Stateful hot reload and hot restart | Nothing |
| Tauri | Capability files with clear errors when a permission is missing | Nothing |
| Fuchsia `ffx` | One tool for logs, components and traces; route checks before shipping | Many tools and concepts to learn first |

## Order of work

After the capsule manifest and the session of [capsules](capsules.md#order-of-work):
templates, errors and the simulator first, then reload, debugging, documentation
and the key commands.
