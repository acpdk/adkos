# Device authority

Who may administer a machine when there is no root. This is a design for
stage 2 (roadmap item 10). What is built today is in the
[roadmap](roadmap.md#done) and [boot](boot.md#encrypted-users-and-the-tpm).

Authority over a machine is not an account. It has three parts:

- **The device phrase**: 24 words shown once at setup, written on paper and
  kept away from the machine. It recovers authority; it is not used to
  administer, and it never opens a user's files.
- **Owners**: people, or an administrator's hybrid key, each holding
  one narrow capability, "manage the device". An owner creates and removes
  accounts, changes the profile and resets the machine, and reads no one's
  data.
- **Users**: each logs in with a name and a strong password, which is their
  master key and keeps their own recovery key, apart from the phrase. Day to
  day they unlock with a short unlock PIN, a pattern or a fingerprint,
  rate-limited by the TPM; it only reopens a session whose key `users` still
  holds in memory, and never opens a disk slot or an account key.

Losing the phrase costs no data: users keep their accounts and files, and an
active owner can make a new phrase.

## The phrase

- 256 random bits and an 8-bit checksum, written as 24 words of the English
  BIP39 word list, whose first four letters tell each word apart. Only the
  word list is used: the checksum is taken from SHA-384 rather than SHA-256 and
  only catches typing errors, and neither the BIP39 seed derivation nor BIP32,
  which rests on classical elliptic curves, is used.
- It is typed whole, and only on the trusted path, on the machine itself.
  Setup asks for three words at random to check that it was written down; no
  later step accepts part of it, since a few words carry too few bits and
  checking them would mean storing hints.
- Its 256 bits are the disk's recovery code written as words: the `Recovery`
  slot takes them as it takes today's hexadecimal code, so the disk format
  does not change, and disks set up before keep their hexadecimal code.
  HKDF-SHA-512 derives the rest, each under its own domain string:
  1. the **device key**, ML-DSA-65 + Ed25519 + SLH-DSA-SHAKE-192s generated
     from seeds (FIPS 204 and 205), of which the machine keeps only the public
     half;
  2. a slot that wraps the TPM's machine secret, so that after a board or TPM
     change each user recovers their account with the phrase and their own
     password. Someone who holds both the disk and the phrase can try weak
     passwords offline; the password rules make that search fail.
- It is asked for only to:
  1. open the disk when the TPM changed or no disk password is known;
  2. name an owner when none is left, or remove an owner;
  3. replace the phrase at once;
  4. lower the base's security without wiping it (developer mode, another
     root signing key); wiping the machine is the other way;
  5. act as the owner of a machine that has none, such as a server or a
     device without users.
- Splitting it into shares (two of three, as in SLIP-39) is an option for a
  family or a company, never the default.

## Owners

- The first user is the owner of a personal machine. A server or a device set
  up without users has no owner and the phrase acts as one; setup offers to
  register an administrator's key (ML-DSA-65 + Ed25519, both verified) when
  the machine is administered often. A FIDO2 key signs with classical curves
  only, so it confirms an owner together with that owner's password, never
  alone.
- `users` keeps the list of owners, with a version that never goes back (a TPM
  counter, like the boot counter) and authenticated by a key derived from the
  volume key. It replaces the single device owner key of
  [capsules](capsules.md#profiles) and [scripts](shell.md#scripts). Each owner
  has a signing key (ML-DSA-65 + Ed25519) held by `users` under that owner's
  account key and used only after a confirmation on the trusted path; once the
  volume is open, `users` checks a profile or script signature against the
  list before the profile is applied and measured. The device key stands above
  them all.
- Authority is a handle, not an identity. An owner confirms on the trusted
  path with their PIN or fingerprint, and their session gets from `users` a
  handle narrowed to the action (accounts, profile or reset), which expires
  within minutes and is written to the audit log. No app ever gets one.
- An owner may add another owner but not remove one, nor remove an owner's
  account, so one owner cannot take the machine from another; both need the
  phrase.
- Without the old phrase, an owner can replace it after 72 hours, with every
  owner told; the old phrase cancels the change during that time, as Apple's
  security delay does for stolen devices. Replacing it rewraps the recovery
  slot and the machine-secret slot, derives a new device key and replaces its
  public half; a copy of the old header still opens with the old
  phrase, so after a theft a new volume key is offered too.
- Removing an account that holds data waits seven days by default, a period
  the profile may change: the account stays locked and its user cancels by
  logging in.

## Each user's files

The key of a user will be reached only through that user's session (planned:
the stage 1 fix of accounts). `unlock` will answer a session handle, a channel
to `users`, and every read, write and erase of the user's files and every file
lent from `/user/<name>` will go through it, never by name. While the shell
acts as the session it holds one such handle at a time; with the session of
item 14 each user's session holds its own, and the protocol stays the same. Someone sitting at an
unlocked console still sees that user's files; locking, by hand or when idle,
is the answer.

## When the phrase is lost

| Situation | Effect | Way out |
|---|---|---|
| An owner is active | Nothing changes day to day | The owner makes a new phrase, after the 72-hour delay |
| No owner is left | Users keep their accounts and files; no account can be created or removed and no owner named | Each user copies their data out and the machine is set up again; there is no back door |
| A server with no owner | It keeps booting with its secret or network key; its profile cannot change | Set it up again from a backup, or register an owner, keep the phrase in a vault or split it |
| A new board or TPM | The disk does not open: its password slot needs the old TPM | A backup |

A yearly reminder, which can be turned off, asks for the whole phrase on the
trusted path, so that a lost phrase is noticed while an owner can still
replace it.

## What history taught

| Source | Kept | Avoided |
|---|---|---|
| Unix root, sudo, setuid | Separating everyday use from administration | One account that can do everything, including reading every user's data; sudo flaws that grant root to anyone (CVE-2021-3156) |
| Windows UAC | Confirmation on a secure screen | Consent by habit, prompts apps imitate, and many bypasses: owners confirm with a PIN or fingerprint, only for what matters |
| ChromeOS | The first user is the owner, who decides who may log in and reads no one's data | Tying the owner to a cloud account |
| Android and iOS | One owner, security delays for critical changes | Recovery that depends on a company's cloud |
| Windows Hello, passkeys | A short PIN bound to hardware with an attempt limit | Trusting the TPM's limit alone: the unlock PIN only reopens a session already in memory, and disk slots need eight characters through Argon2id |
| Bitcoin, BIP39 | A word list with a checksum, written by hand, working offline | Losing the phrase meaning losing everything, phrases photographed or typed into fake sites |
| Mirai, the EU Cyber Resilience Act | — | Default passwords: every machine makes its own phrase, secure by default |
