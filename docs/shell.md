# The adkos shell

This document explains why the adkos command line looks the way it does and how
it must be built and extended. It is the contract for every future command: a
new feature adds a branch, a field or a `do` action, never a new command.

## Goals

- **Few words, learned once.** Nine verbs cover every object in the system.
  Knowing them is enough to manage files, processes, devices, the network and
  updates.
- **Structured data.** Commands exchange records, not text to be cut apart with
  regular expressions.
- **One namespace.** Everything the system exposes has a path, so the same
  verbs, filters and help work everywhere.
- **Safe by default.** The shell never holds more rights than the user gave it,
  and it can hand a program even fewer.
- **Discoverable.** `help` on any path tells what it holds and what can be done
  with it.

## What we take and what we leave

| Source | Taken | Left out |
| --- | --- | --- |
| Unix shells | short names, pipes, paths, optional aliases (`cd`, `cat`, `ps`) | text as the only data type, hundreds of tools each with its own flags and output format, quoting traps |
| PowerShell | objects in pipes, consistent verb set, common options such as `-WhatIf` | `Verb-Noun` explosion, long names, a large runtime |
| Nushell | tables as the native data, `where` and `sort` on fields | a separate language for every task |
| fish | sane defaults, good completion and suggestions, readable errors | features that only matter for interactive styling |
| Plan 9 | everything is a named object in one tree, per-process namespaces | file-only interface that forces text parsing of control files |

## Verbs

| Verb | Meaning | Example |
| --- | --- | --- |
| `ls` | list the children of a path as records | `ls /proc` |
| `get` | read an object or one of its fields | `get /sys/mem free` |
| `set` | change a field | `set /proc/42 prio high` |
| `new` | create an object | `new /user/ana` |
| `rm` | remove an object | `rm /file/tmp/old.log` |
| `mv` | move or rename | `mv /file/a.txt /file/b.txt` |
| `run` | start a program as a new process | `run --cap /dev/usb backup` |
| `watch` | stream changes of an object or a list | `watch /sys/temp` |
| `do` | an action specific to one kind of object | `do /svc/usb restart` |

Nine verbs is the full set. They map to the generic operations every kernel
object supports through its handle: enumerate, read, write, create, destroy,
rename, start, wait for events and invoke a typed method. `do` is the escape
hatch for actions that are not one of the other eight, such as `format`, `ping`,
`restart` or `rollback`, so the verb list never grows.

## Branches

The root holds ten branches. A path without a branch means `/file`.

| Branch | Holds |
| --- | --- |
| `/file` | files and directories (the default) |
| `/vol` | disks, mounts and snapshots |
| `/proc` | processes and threads |
| `/svc` | supervised services and drivers |
| `/dev` | devices: `cpu`, `gpu`, `usb`, `disk`, `disp`, `input`, `audio` |
| `/net` | interfaces, addresses, routes, connections |
| `/user` | users, groups and their secrets |
| `/cap` | rights, grants and the audit log |
| `/sys` | `mem`, `power`, `temp`, `boot`, `log`, `time` |
| `/pkg` | installed packages and updates |

Branches are fixed by this document. Everything below them is described by the
service that owns it.

## Filters

Filters take records in and give records out:

- `where <field> <op> <value>` keeps matching records;
- `sort <field> [desc]` orders them;
- `pick <field>...` keeps only some fields;
- `count` returns how many there are;
- `first <n>` keeps the first records.

```
ls /proc | sort cpu desc | first 5
ls /svc | where state = failed | pick name since
ls /file/logs | where size > 10M | count
```

Output is rendered as a table when it reaches the terminal and as JSON with
`--json`, so scripts never parse the human format.

## Text

Records cover most work, but files still hold text:

- `find <text> [path]` searches inside files and returns matches as records
  (`path`, `line`, `text`);
- `edit <path>` opens the file in the built-in editor.

## Help

`help <path>` describes any object: its fields with their types and whether they
can be set, its children and every `do` action with its arguments and the rights
it needs. `help` with no path lists the verbs and branches. Completion uses the
same description, so it is always in sync with the object.

## Common options

Every verb accepts the same options, with the same meaning. One option belongs
to a single verb: `set --keep` seals a file under `/user/<name>` in the "after
first unlock" class instead of "only while unlocked".

| Option | Meaning |
| --- | --- |
| `--json` | machine readable output |
| `--all` | include hidden or inactive entries |
| `--force` | skip the confirmation of a destructive step |
| `--cap <path>...` | run with only these rights (see below) |
| `--dry` | show what would change and change nothing |

Destructive steps (`rm`, `do /vol/... format`, `do /sys/boot rollback`) ask for
confirmation unless `--force` is given, and support `--dry`.

## How it fits the kernel

The shell is an ordinary user process. Today it also acts as the session; in
the [capsule model](capsules.md) it will become the first launcher, a text
one. It holds handles, and every path it resolves becomes a handle that the
owning service grants with some rights.

- **Paths are names for handles.** Resolving `/svc/usb` asks for a handle to
  that service; once profiles exist the session gives it only when the profile
  routes it to the shell. There is no global string lookup in the kernel.
- **Verbs are methods on handles.** Each verb is a versioned IPC message to the
  object's owner: `ls` enumerates, `get` and `set` read and write fields, `do`
  invokes a named method. Unknown methods or newer versions fail with a clear
  error instead of undefined behaviour.
- **Rights travel with handles.** A handle carries rights, and duplicating it
  can only narrow them or give the copy an expiry. `run --cap /dev/usb backup` gives the new process a
  handle to `/dev/usb` and nothing else, so a compromised program cannot touch
  the rest of the system. Naming the object on the command line is the
  person's choice. As an unprivileged launcher capsule the shell will only
  propose it: the session grants the object after the person confirms it on
  the trusted path, as with the powerbox, since a launcher's request alone is
  not consent.
- **Everything is audited.** Denied operations and every use of `--force` are
  written to `/cap/audit`, which the shell reads like any other branch.
- **Records are typed.** Objects describe their fields (name, type, unit,
  writable) once, and the shell, filters, completion and `help` all use that
  description.

## Rules for growing the shell

1. **No new verbs.** If an operation does not fit `ls`, `get`, `set`, `new`,
   `rm`, `mv`, `run` or `watch`, it is a `do` action on the object it affects.
2. **No new commands.** A new feature is a new object, field or action under an
   existing branch. Tools that do not fit are programs started with `run`.
3. **New branches only by changing this document**, after showing that the
   objects belong under none of the ten.
4. **Every object describes itself**: fields with types and units, children,
   actions with arguments, the rights each action needs and whether it is
   destructive. Nothing is reachable without a description.
5. **Actions are versioned.** Changing the arguments of an action adds a new
   version; old callers keep working until the old version is retired.
6. **Destructive actions** declare it, so the shell asks for confirmation and
   supports `--dry`.
7. **Names** are short, lower case, English words or common abbreviations
   (`mem`, `temp`, `disp`), consistent across branches.
8. **Aliases are optional.** Unix aliases (`cd`, `cat`, `ps`, `kill`) can be
   turned on, and they only expand to the native verbs.

## Scripts

A script is shell lines saved in a file, for the jobs a server administrator
repeats: backups, log rotation, health checks and deployments, run by hand or
on a schedule. It is the same language as the prompt, so there is nothing
else to learn and no other interpreter to trust. Seven keywords are added;
they control the lines and are not commands, so the nine verbs stay the only
ones.

| Keyword | Meaning |
| --- | --- |
| `params <name>...` | first line only: the arguments `run` must give, in order |
| `let <name> = <line>` | keep a value: text, a number with its unit, a record or a list of records |
| `if <a> <op> <b> { } else { }` | the comparisons of `where` |
| `for <name> in <pipeline> { }` | once per record of a list; the only loop |
| `fn <name> <param>... { }` | a group of lines; it may call only functions defined before it, and its name is not a verb, filter, keyword or alias |
| `try { } else { }` | the only way to go on after a failed line |
| `exit <code>` | end with this code; `try` does not catch it |

`$name` reads a value and `$name.field` one field of a record.

```
params dir days
fn old path {
    ls $path | where age > $days
}
for f in old $dir {
    rm $f.path --force
}
let free = get /sys/mem free
if $free < 100M {
    try { do /svc/cache restart } else { exit 2 }
}
```

- **Every script ends.** There is no `while`, no recursion and no `eval`, and
  `watch` is refused, since its stream never ends. The number of steps is
  bounded by the text and the lists it reads. A loop that must run forever is
  a service, not a script. The process quota bounds the memory a script holds.
- **A script is a program.** `run --cap /file/logs --cap /sys/mem --cap
  /svc/cache clean.ash /file/logs 7` starts a new shell process holding only
  those handles, which runs the file. An argument that names a path grants
  nothing; only `--cap` does. A path not reached through a handle fails and is
  written to `/cap/audit`.
- **Signed.** A script runs only with a signature (`clean.ash.sig`) by the
  device owner key that signs the [profile](capsules.md#profiles), not by a
  program key, under its own domain string so that a script signature never
  passes for a program's. The new shell checks it before it reads a line.
- **Unattended.** A script never waits for a person: a destructive line
  without `--force` fails instead of asking, and it has no powerbox. `run
  --dry` passes `--dry` to every destructive line.
- **Exit codes.** A failed line outside `try` stops the script with code 1 and
  that line's error; the caller sees `exited code=N`, as for a program.
- **Logged.** Each run writes its start, end, code and stopping error to
  `/sys/log` under the script's name. The script may add its own lines with
  `do /sys/log add <text>`, the one handle it gets without `--cap`.
- **Scheduled.** A scheduled script is an object under `/svc`, declared in the
  signed profile or created with `new /svc/clean script=clean.ash every=1d
  at=03:00 cap=/file/logs`. Its handles are fixed when it is created: the
  person confirms them on the trusted path, as for `run --cap`. It has a time
  limit and the fields `last`, `code` and `next`. A run still going when the
  next is due makes that next run skip, with a line in `/sys/log`, and a run
  missed while the machine was off happens once at boot.

## Examples

```
ls /proc | sort cpu | first 5
set /proc/42 prio high
do /svc/usb restart
run --cap /dev/usb backup
do /sys/boot rollback --dry
watch /sys/temp | where value > 80
get /cap/audit | where denied = yes | first 20
```

## Status

The first shell runs `help`, `ls` and `get` with every filter over `/proc`,
`/sys` and `/dev`, answered by the kernel through a namespace handle, and
`ls`, `get`, `new`, `set`, `rm` and `mv` over `/file`, answered by the `files`
service (see [boot.md](boot.md#shell)). `run <program> [number]` starts an
allowed program from the boot archive in the foreground, through a launcher
handle that only the shell holds, and reports `exited code=N` or `killed
<fault>`. `run /bin/hello` instead reads `/bin/hello` and `/bin/hello.sig`
from the file system and starts it only if the signature verifies (see
[boot.md](boot.md#signed-programs)). `run <program> with /net` lends the
program its own channel to the network service, created with the `channel`
call, so it opens sockets under its own name; the service frees them when the
program ends. The channel carries a grant of 4 connections and 4 ports taken
out of the shell's own (16 and 32), returned when the program ends; a program
that opens a channel of its own can lend at most what it holds. `do /net/tcp/<host>:<port> send <text>` sends a line to a TCP
peer, by address or by name, and prints its answer. `get /net/dns/<name>`
resolves a name through the DNS server the DHCP lease names, and `set /net/dns
<address>:<port>` replaces that server.
Before `shell ready`, the shell sets up or opens an encrypted disk: on a new
one it asks for the first user's name and password, or nothing for a server,
and on a locked one for its password or recovery code
([boot.md](boot.md#encrypted-users-and-the-tpm)).
Under `/user`, `do /user/<name>` with `create`, `unlock`, `lock`, `password`,
`recover` or `remove` manages an encrypted user; the shell asks for the
passwords and recovery key afterwards without echoing them, never on the
command line, and `set` or `set --keep`, `get` and `rm` on
`/user/<name>/<file>` write (in the "only while unlocked" or "after first
unlock" class), read and erase that user's sealed files (see
[boot.md](boot.md#encrypted-users-and-the-tpm)). `run <program> [number] with
<path>` is the powerbox: the program can reach that one file and no other
([boot.md](boot.md#sessions-the-powerbox-and-confirmations)). The other verbs
and branches arrive as the services behind them exist.
[Scripts](#scripts) are designed and not built yet (roadmap item 10).
