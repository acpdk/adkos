# Capsules and profiles

How everything above the base is built, started and confined: apps, desktops,
services and drivers. This is a design: nothing here is built yet beyond what
the [roadmap](roadmap.md#done) lists as done (handles with rights, quotas lent by
the parent, the powerbox, the trusted confirmation, isolated drivers that
restart). It covers the profile of roadmap item 10, the manifest of
item 14, the lifecycle of item 24, the compositor of item 25 and the device manager of item 15.

adkos is a sealed base: one signed A/B image ([updates](updates.md)). Above it
there are only **capsules**, and one signed **profile** decides which capsules
run, who may talk to whom and how much each may spend. A desktop, a headless
server and a cash machine are the same base with different profiles. Four
concepts, no more: capsule, profile, route and session.

## Capsules

A capsule is a running unit; a package is how it is distributed. Every package
of [updates](updates.md) (a signed manifest listing blobs by hash) carries one
capsule manifest:

- **Identity**: a reverse domain identifier, the publisher key, a semver
  version with a `build` number that only goes up, `min_level` and
  `target_level` ([names and versions](naming.md#capsules)).
- **Needs**: the IDL protocols it uses, each with a level and the rights it
  wants on the handle, such as `screen.surface` or `socket.connect`. Never a
  category such as "storage" or "network".
- **Offers**: the protocols it serves.
- **Resources**: pages, handles, messages and programs (the `Quota` that already
  exists), a scheduling class (real time, interactive, normal, background or
  idle) and its own storage.
- **Lifecycle**: on demand (started at the first connection to what it offers
  and stopped when idle), persistent, or a task the system schedules; how often
  to restart it and what to do when it keeps failing.
- **Kind**: `app`, `launcher`, `service` or `driver`. The kind only limits what
  may be asked for (only a driver may need a device); it adds no mechanism.

The manifest is a ceiling, not a grant. A capsule receives the intersection of
its manifest, its profile and what the user picks in the powerbox, as handles
in its namespace and nothing else. Rights can only narrow on the way, as for
every handle.

## Profiles

A profile is the signed, declarative configuration of roadmap item 10: the whole
system above the base, the same format on a server, a laptop and a kiosk.

- **Capsules**: which packages (identifier, publisher and lowest version) and which
  one is the session root.
- **Routes**: who serves each protocol to whom. A protocol that is not routed
  to a capsule does not exist in its namespace, so nothing is reached by a
  global name.
- **Quotas**: what each capsule is lent out of the session's own budget, so the
  whole tree is bounded by what the profile was given (until item 14 applies a
  profile, the services started at boot get fixed quotas from the kernel). A
  profile may also bind memory to a NUMA node and grant isolated cores, which
  are capabilities like any other ([performance path](architecture.md#performance-path)).
- **Tasks**: scheduled [scripts](shell.md#scripts), each with its handles,
  period and time limit.
- **Publishers**: the keys accepted for third-party capsules beyond the
  system's sources, when sources are a fixed list.
- **Sources**: open by default, so any user installs apps for themselves from
  any source and adds one, with a warning for a source outside the profile;
  another user sees the app only after installing it too, and the blobs are
  stored once. A source a user adds still signs with TUF roles and publishes
  in a transparency log, and a package without a proof of inclusion is
  refused ([updates](updates.md)). A profile may fix the list instead, for a
  managed device or a future parental control. Drivers stay with the owner,
  as [below](#drivers-as-capsules).
- **Policy**: powerbox (open, a fixed list or none), updates (update channel and
  the hour the system may restart; with none set, only the user restarts it) and what happens when the session root fails.

The profile is signed by a **device owner** ([authority](authority.md)), a role
separate from the adkos release keys, as TUF separates roles. It carries a version that never goes
back, is measured into the TPM like the boot stages, and is installed like a
package: a new generation, confirmed by a healthy start, otherwise the previous
one returns. A personal machine runs a default profile signed by its owner at
setup; a fleet signs one profile and rolls it out in waves with a stop button,
since nothing skips the waves, configuration included, and a fleet profile
fixes the list of sources.

## Encoding

Manifests and profiles use the [wire format](wire.md) and are described in
`idl/`, so the base gains no new parser and their decoders are the generated ones,
fuzzed and resting on the Kani-checked `libs/wire`. Every record fits one 4080-byte body; a profile is a
signed list of records addressed by hash, as a package manifest lists blobs,
so its size is bounded by its entries, not by one message. Both carry an API
level, and new fields are added at the end with a higher `@since`.

## Session and launcher

- The **session** is part of the base and trusted. `users` starts it at login
  (a kiosk has a device session without login). It holds the session's handles,
  applies the profile and starts capsules.
- A **launcher** is an ordinary capsule with no privilege. It asks the session
  to start a capsule through a `launch` protocol and never receives that
  capsule's handles. It places the windows of what it started, but cannot read
  their contents or their input; it sees a title and an icon. It may propose
  an object for the capsule it starts, but the session grants it only after the
  person confirms it on the trusted path. Changing the
  desktop is changing the launcher capsule. The current shell becomes the first
  launcher, a text one.

## Compositor and input

- The compositor and the input service are small base services, because window
  isolation and the trusted path are security rather than a desktop; the
  desktop itself stays a capsule. The display driver is separate and serves
  the `Display` class.
- Each capsule receives a surface handle. Buffers are lent shared memory, so a
  frame is never copied; when the peer is not local the protocol falls back to
  copying in pieces of at most 4080 bytes, as every bulk protocol does.
- Only damaged rectangles are composed, at the display's refresh. A hidden
  surface is sent no frame requests, so it does no work. A single full-screen
  surface is scanned out directly, without composition.
- No global screen or input: input goes only to the focused surface; no
  capsule draws over another except its parent in the view tree, so there are
  no overlays; screen capture and accessibility are separate capabilities that
  the profile or the user grants, with an indicator that stays visible.
- **Trusted path**: a reserved key combination never reaches a capsule and opens
  the system screen (administration, powerbox, new permissions), which no
  capsule can draw or imitate.

## Kiosk

A kiosk is not a mode: it is a profile with one capsule as the session root and
no launcher.

- Nothing to escape to: no shell, no system dialogs beyond those the profile
  allows, a closed powerbox. The kiosk is an allowlist by construction, not a
  desktop with parts hidden.
- Direct start: the loader, the base services the profile's routes reach, and
  the capsule. Nothing else starts, which saves memory and boot time.
- Failure: the capsule restarts with a growing delay; if it keeps failing, the
  base shows a fixed out-of-service screen, never a desktop.
- Administration: through the trusted path with a FIDO2 key, or by a new signed
  profile.
- **Attestation**: a TPM quote over the measurements of the loader, the base,
  the profile and the capsule manifests lets a remote server, such as a bank's,
  check exactly what runs before it accepts a transaction.

## Drivers as capsules

- A driver capsule needs a device. The device manager hands it only that
  device's registers, interrupts and an IOMMU DMA domain, and only when the
  profile routes the device to it. A failed driver is restarted with its DMA
  stopped, as drivers already are.
- It serves only device classes defined in `idl/`, such as those of the
  [standards table](architecture.md#drivers-by-standard-not-by-product); a new
  kind of device, such as a card reader, first gets its class there. The
  profile routes it only to who needs it: the card reader only to the cash
  machine capsule. Class protocols follow API levels, so a base update does not
  break a driver built for an earlier level.
- Third-party drivers are allowed only under these conditions:
  - never in the kernel or the base, which ships only its own drivers by
    standard;
  - only on machines with an IOMMU: without one they are not loaded;
  - with quotas, like every capsule;
  - signed, in the transparency log and rolled out in waves, like any package
    (a development profile may run an unpublished build on its own machine,
    as [developing](developers.md#development-profile) describes);
  - installed explicitly by the device owner, through the profile.
- "Foreign drivers are never run" still means no code from other systems in
  any form: no driver VM, compatibility layer or binary module
  ([policy](architecture.md#drivers-by-standard-not-by-product));
  a native adkos driver from a third party is one more isolated capsule, and a
  bad one loses only its device.

## Updates and stability

- Capsules update as packages: blobs by hash, TUF roles, the transparency log
  and staged rollout of [updates](updates.md). A capsule declares `min_level`
  and `target_level`; a built capsule keeps running because each channel
  negotiates its level and the base keeps released levels
  ([protocol compatibility](updates.md#protocol-compatibility)), and the
  generated types are `#[non_exhaustive]`, so rebuilding against a newer level
  does not break its source.
- **Permissions never grow silently**: an update whose manifest asks for more
  than the installed one waits for the user's consent through the trusted path,
  or, on a managed device, for a new profile signed by the owner.
- A capsule's data stays readable by its previous version, so going back never
  loses it.
- A capsule that fails restarts under its policy; the base falls back to its
  other slot, packages and profiles to their previous generation.

## Verification

- Manifest and profile decoding use the generated wire decoders, already fuzzed
  and covered by Kani on hostile bodies.
- Route resolution (manifest ∩ profile ∩ powerbox) is a pure function of
  bounded inputs: property tests check that a capsule never receives a
  protocol, a right or a quota it was not routed, and a Kani proof covers it on
  small graphs.
- Boot scenarios in CI: a kiosk profile that starts one capsule, one that
  crashes until the out-of-service screen, and a profile that asks for an
  unrouted protocol and is refused.

## Lessons from other systems

| System | Failure | Rule above |
|---|---|---|
| Windows [Assigned Access](https://learn.microsoft.com/windows/configuration/assigned-access/overview) | Kiosks are a full desktop locked down and are escaped through system dialogs and the browser ([NVISO](https://blog.nviso.eu/2022/05/24/breaking-out-of-windows-kiosks-using-only-microsoft-edge/), [TrustedSec](https://trustedsec.com/blog/kioskpos-breakout-keys-in-windows)) | Kiosk is an allowlist by construction |
| Windows, CrowdStrike 2024 | Third-party drivers in the kernel take the whole system down ([Microsoft](https://www.microsoft.com/security/blog/2024/07/27/windows-security-best-practices-for-integrating-and-managing-security-tools/)) | Drivers as capsules in user space |
| Android | Permissions by category; overlays and accessibility give full control of the interface ([Cloak & Dagger](https://www.blackhat.com/docs/us-17/thursday/us-17-Fratantonio-Cloak-And-Dagger-From-Two-Permissions-To-Complete-Control-Of-The-UI-Feedback-Loop.pdf)) | Needs by protocol, no overlays, capture and accessibility as visible capabilities |
| Android [Treble](https://source.android.com/docs/core/architecture/aidl/stable-aidl) | Vendor code broke on every system update until the interface was versioned | Class protocols by API level |
| ChromeOS | The kiosk app format was retired and every kiosk had to migrate ([end of Chrome apps](https://support.google.com/chrome/a/answer/15950395)) | Capsules depend only on versioned levels |
| iOS [single app mode](https://developer.apple.com/documentation/devicemanagement/autonomoussingleappmode) | Only the vendor signs entitlements and only its device management enables a kiosk | The owner signs the profile |
| Fuchsia [sessions](https://fuchsia.dev/docs/contribute/governance/rfcs/0194_addendum_sessions) and [drivers](https://fuchsia.googlesource.com/fuchsia/+/main/docs/concepts/drivers/comparison_between_dfv1_and_dfv2.md) | A large component framework with repeated rewrites (views, drivers); the session is fixed when the product is built | Four concepts; drivers are capsules from the start; the session comes from a signed profile |
| Genode [init](https://genode.org/documentation/genode-foundations/25.05/system_configuration/The_init_component.html) | Routes and lent quotas work, but large hand-written XML is fragile | Same routes and quotas, in the checked wire format |
| seL4 [CAmkES to Microkit](https://www.trustworthy.systems/projects/microkit) | The static component framework was replaced for its complexity | Small model, resolved at start |
| Qubes [GUI](https://doc.qubes-os.org/en/r4.3/developer/system/gui.html) | A virtual machine per domain costs memory, battery and graphics acceleration | Isolation by process, IOMMU and capabilities; the trusted indicator is kept |

From Fuchsia's view system ([RFC-0147](https://fuchsia.googlesource.com/fuchsia/+/HEAD/docs/contribute/governance/rfcs/0147_view_system.md))
comes the parent that places a child's view without reading it; from Genode's
Nitpicker and Qubes the trusted screen that no program can imitate.

## Order of work

These steps order only the capsule work. The profile belongs to item 10 and
steps 1 to 3 to item 14, both in stage 2 of the [roadmap](roadmap.md#roadmap);
the device manager is item 15, in stage 3; the rest comes on top of the base.

1. Manifest and profile schemas in `idl/`, and the owner key role that signs
   profiles (the profile schema and the key role with item 10).
2. The session applies a profile's routes and quotas to test capsules.
3. The `launch` protocol, with the shell as the first launcher.
4. The compositor with surfaces and focus (item 25), and the kiosk boot
   scenario in CI.
5. A first driver shipped as a separate signed capsule, through the device
   manager.
