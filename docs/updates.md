# Updates

How adkos updates itself and its apps. This is a design: nothing here is built
yet beyond what [boot](boot.md) describes (signed images with a base version
and security floor, the versioned key list with revocations, measured boot). It is item 11 of the
[roadmap](roadmap.md#roadmap).

The goal is an update that is efficient, safe and boring: for the people who
publish software, for the people who use it, and above all against attackers.
Every rule below answers a real failure of another system; the
[lessons](#lessons-from-other-systems) section lists them.

## Two units, nothing more

- **The base**: loader, kernel, system services and the drivers by standard,
  built together as one signed, versioned image. Drivers live in the base
  because they are few, generic and our own; testing them together removes the
  combinations that break other systems. Drivers as separate packages wait
  until there are third-party drivers, which ship as capsules
  ([capsules](capsules.md#drivers-as-capsules)).
- **Packages**: apps, and later whole environments such as a desktop. A
  package is a signed manifest that lists its blobs by hash, as in Fuchsia.
  Only blobs a machine does not have are downloaded, so deltas come for free
  and a static dependency that did not change is never fetched again.

## Atomicity and rollback

- **Base, A/B**: two slots, each a GPT partition whose attribute bits keep its
  priority, tries left and success, as in ChromeOS. Only our own code reads and
  writes them, in the loader and in the running system; no file system and no
  firmware call after boot are involved. The update writes only the inactive slot; the loader tries it a
  limited number of times and falls back unless the new system confirms a
  healthy boot (started, see [boot](boot.md#base-slots-ab)). The active slot is never touched while it runs. The boot path
  never depends on a writable file system being consistent.
- **Packages, generations**: blobs are written first, then one pointer moves to
  the new manifest. The previous generation stays until the next one is
  confirmed, so going back is moving the pointer back.
- **Data survives rollback**: a service reads the data format of the previous
  release, so returning to it never leaves data unreadable. (started: adkfs mounts
  format 4 volumes as they are, without converting them, see
  [boot](boot.md#file-system).)
- **Security floor**: every signed release carries its version and a floor,
  the lowest version allowed to run after it. A release that closes a
  vulnerability raises the floor; one that does not keeps it, so the previous
  release can still boot. The loader refuses any version below the highest
  floor it has seen, kept in a boot-only UEFI variable today and in a TPM NV
  counter later. (started: the release record and the floor, see
  [boot](boot.md#signed-images).)

## Signatures, keys and revocation

The model is [TUF](https://theupdateframework.io/security/), as hardened for
fleets by [Uptane](https://uptane.org/learn-more/design), on top of the key
list that already exists.

- **Roles**: root (offline, hybrid ML-DSA-65 + Ed25519 plus SLH-DSA, threshold 2
  of 3) signs the key list; targets keys sign the base and each package source;
  snapshot ties all manifests of one release together; timestamp is the only
  online key and its signature expires in hours.
- **What that stops**: one stolen key cannot sign a release (threshold); a
  mirror or network attacker cannot serve old versions (version and rollback
  checks), freeze a machine on an old release (expiry), or mix files of
  different releases (snapshot). Mirrors are untrusted by design.
- **Revocation works**: a revoked key is in the next key list and every
  verifier refuses it from then on; signatures carry no "valid at signing time"
  escape hatch.
- **Updates do not lock users out**: user secrets are sealed to the *root
  key* that signs the key list, measured in PCR 12, not to the hash of an image, so a new base unseals
  the same secrets and an image signed by anyone else does not.

## Supply chain

- **Reproducible builds from git**: base releases and open source packages
  are built from the commit that a signed tag names, fetched by its hash,
  never from release tarballs or from the publisher's own CI, and are signed
  only when two independent builders produce identical bytes. Attestations
  made elsewhere are not trusted in their place. A closed source package is
  signed as its publisher built it and labelled so.
- **Transparency log**: every base image and package manifest is published in
  an append-only public log, as Android does for Pixel images. A machine
  refuses an update without a proof of inclusion, so a malicious update aimed
  at a few machines is visible to everyone.
- **Staged rollout with a stop button**: every release goes out in waves and
  can be halted. Nothing skips the waves, including configuration and data
  files.

## The update client

- An isolated process whose only rights are reading the network service and
  writing the inactive slot or the blob store. It cannot run what it downloads.
- It checks signatures and declared sizes before it parses anything, and every
  structure has a fixed maximum, as in the [wire format](wire.md): an endless
  or malformed download cannot exhaust memory.
- It is a background-class task: it waits for an unmetered network, enough
  battery and an idle machine.

## Protocol compatibility

- API levels from the IDL ([wire format](wire.md#levels)) are the contract.
  A base keeps every released level; a level is retired only after a
  published notice spanning at least two releases, so an app built today
  keeps running.
- A package declares `min_level` and `target_level`; a base that does not offer
  `min_level` refuses to install it, with a clear message.
- CI replays recorded messages of every supported level against the new
  servers, so an old app keeps working.

## Without a restart

- Packages update without a restart: when the app is closed, or at once if it
  is not running.
- The base restarts into the new slot in this first design: it is the robust
  choice, Fuchsia does the same, and it takes seconds.
- Later: services and drivers already restart in isolation when they fail, so
  one can be replaced live by handing its handles to the new version.

## For developers

- **Publish**: `adk sign` builds a manifest with the hash of every blob and the
  levels the app needs. The developer signs every version with their own
  hybrid key and the source adds its signature on top. The developer keeps the
  key; there is no custody by the store, and no long-lived publishing token
  or password that phishing or a stolen CI secret could use.
- **Rotate a key**: a signed lineage (old key signs new key), as in APK
  signature scheme v3, so a lost or retired key does not orphan an app. A
  stolen key is revoked by the source.
- **Test levels**: the SDK only exposes what exists at `min_level`, because
  every method carries `@since`, so the compiler catches a call that is too
  new. `adk test` boots the app against each declared level in QEMU.
- **Deltas**: nothing to do. Reproducible builds keep the set of new blobs
  small.
- **Review**: checks are automatic and fast: `adk build` and `adk test`, plus
  `cargo deny`, the reproducible build and a fixed time of fuzzing the
  protocols the app offers. A person reviews only the first publication of an
  app, any update that asks for a new capability, and any change of
  publisher, such as an app handed to someone else, which counts as a first
  publication. A new key with no lineage to the old one makes a new capsule,
  not an update ([names](naming.md#capsules)).
- **Advisories**: when a new security advisory names a dependency, every
  published package built with it is checked again; its publisher is told,
  and its listing is marked until a fixed version ships.

## For users

- **Security is automatic** and on by default, and carries no visible changes;
  releases that change the interface are separate.
- **No interruptions**: downloads and installs run in the background. The base
  is ready in the other slot and applies at the next restart the user makes,
  with a discreet notice. The system never restarts without permission: an
  urgent security fix left waiting for days only makes the notice more
  insistent. Servers restart only at the hour their administrator sets; with
  no hour set, they follow the same rule.
- **Installing runs nothing**: a package is signed data. Installing checks it,
  writes the blobs and moves one pointer; no script of the package ever runs.
- **No dependencies between apps**: every package is complete, so removing
  one never breaks another, and a blob two apps share is downloaded once.
- **Permissions never grow silently**: an update that asks for a new
  capability asks the user, through the trusted path.
- **Going back**: automatic if the new base does not confirm a healthy boot,
  and a "return to the previous version" option for the base and for each app.
- **One line of "what changed"**, never a wall of text.

## Lessons from other systems

| Failure | What it teaches | Rule above |
|---|---|---|
| [Nvidia](https://www.bleepingcomputer.com/news/security/malware-now-using-nvidias-stolen-code-signing-certificates/) certificates stolen and still accepted; Microsoft signing key stolen (Storm-0558) | One key must not be enough, and revocation must work | Threshold roles, revocation |
| [ShadowHammer](https://securelist.com/operation-shadowhammer-a-high-profile-supply-chain-attack/90380/): ASUS updater shipped a legitimately signed backdoor to targeted machines | Signed does not mean legitimate | Transparency log |
| SolarWinds and CCleaner build servers compromised; [xz](https://tag-security.cncf.io/community/catalog/compromises/2024/xz/) tarball differed from git | The build machine is a target | Reproducible builds from git, two builders |
| [CrowdStrike](https://newsletter.pragmaticengineer.com/p/the-biggest-ever-global-outage-lessons) "content" file skipped staged rollout | Nothing skips the waves | Staged rollout with a stop button |
| [Snap Store](https://itsfoss.com/news/snap-store-under-siege/) scam wallet apps | A signature proves who, not what | Review of first publication; powerbox |
| [Flatpak](https://www.linuxjournal.com/content/when-flatpaks-sandbox-cracks-real-life-security-issues-beyond-ideal) apps asking for the whole home folder | Broad permissions void the sandbox | No broad capabilities exist |
| Users avoid updates for fear of interruptions and broken features ([study](https://arxiv.org/pdf/1805.04594)) | Separate security from change, never interrupt | Automatic security, user-chosen restart |

Fuchsia (packages and blob store), ChromeOS and Android ([A/B](https://source.android.com/docs/core/ota/ab)),
OSTree and NixOS (generations) were compared. Putting the base in shared blobs
as Fuchsia does, or using generations on one file system as OSTree and NixOS
do, saves space but makes boot and rollback depend on the file system and on
garbage collection; A/B slots for the base keep that path simple.
