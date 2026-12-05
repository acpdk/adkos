# The adkos shell

This document explains why the adkos command line looks the way it does and how
it must be built and extended. It is the contract for every future command: a
new feature adds an object, a field or an action, never a new common verb.

## Goals

- **Few words, learned once.** Ten common verbs, ten kinds of object and six
  filters cover files, processes, services, devices, the network, users and
  updates.
- **One shape.** Every command is `verb object [field=value ...] [--option ...]`.
- **Structured data.** Commands exchange records, not text to be cut apart with
  regular expressions.
- **Safe by default.** The shell never holds more rights than the user gave it,
  it can hand a program even fewer, and a secret is never typed on the
  command line.
- **Discoverable.** `help` on any object tells what it holds and what can be
  done with it.

## What we take and what we leave

| Source | Taken | Left out |
| --- | --- | --- |
| Unix shells | short names, pipes, file paths, `cd`, `cp`, `grep`, optional aliases (`cat`, `ps`, `kill`) | text as the only data type, hundreds of tools each with its own flags and output format, quoting traps |
| PowerShell | objects in pipes, consistent verb set, common options such as `-WhatIf` | `Verb-Noun` explosion, long names, a large runtime |
| Nushell | tables as the native data, `where` and `sort` on fields | a separate language for every task |
| fish | sane defaults, good completion and suggestions, readable errors | features that only matter for interactive styling |
| Plan 9 | everything is a named object, per-process namespaces | file-only interface that forces text parsing of control files |
| kubectl, apt | `verb kind name`, `install` and `update` as words people already know | a tool per subsystem |

## Grammar

```
verb object [field=value ...] [--option ...] [| filter ...]
```

The object is one of two things. If the first word after the verb is one of
the ten kinds below, the object is a system object; any other word is a file.

- **A file**: a path, as in any system. `/srv/www` starts at the root,
  `web.conf` and `../logs` start at the current directory, `~` is the
  session user's home. The slash means files and nothing else.
- **A system object**: a kind and, below it, names separated by spaces:
  `svc web`, `proc 42`, `net if eth0`. The shell descends while a word names a
  child of the object it has reached.

The ten kinds are reserved words:

| Kind | Holds |
| --- | --- |
| `proc` | processes and threads |
| `svc` | supervised services, drivers and scheduled tasks |
| `net` | interfaces (`if`), routes (`route`), connections (`conn`), names (`dns`) and firewall rules (`rule`) |
| `vol` | volumes, mounts and snapshots |
| `dev` | hardware: `cpu`, `gpu`, `usb`, `disk`, `disp`, `input`, `audio` |
| `user` | users, owners and their sealed files |
| `cap` | rights and grants: which program or service may reach which object |
| `pkg` | the base, the installed and available packages, and their updates |
| `log` | the system log, one child per source (`log web`), and the audit log (`log audit`) |
| `sys` | `mem`, `power`, `temp`, `time` |

A file in the current directory whose name is a kind is written `./pkg`, as
in Unix a file named `-x` is written `./-x`.

After the object come, in this order: at most one more bare word, then
`field=value` arguments, then options. The bare word is the name of the object
being created (`new user ana`, `install pkg nginx`), the field to read
(`get sys mem free`), the target of `cp` and `mv` (`mv a.txt b.txt`), or the
main argument an action declares (`ping net 9.9.9.9`).
Without a name, `new` numbers the new object. Every other argument is
`field=value` (`set proc 42 prio=high`,
`new net route default via=192.0.2.1`), so there is one way to pass them. A
value with spaces or commas is written in double quotes (`text="disk full"`).
Values carry units: sizes (`10M`, `2G`) and durations
(`15m`, `7d`); a duration with a minus sign is a time in the past
(`-1h` is one hour ago). A `*` has a meaning only after `like`; the shell
never expands it into file names, so `rm *.log` removes a file named `*.log`
or fails, and `ls | where name like *.log | rm` is how many files go at once.

**Secrets never go on the command line.** A password, a recovery key or any
other secret is asked for at a prompt after the command, without echo, and a
new password is asked for twice.

## Common verbs

| Verb | Meaning | Example |
| --- | --- | --- |
| `ls` | list the children of an object as records | `ls proc` |
| `get` | read one object, or one of its fields | `get sys mem free` |
| `set` | change fields | `set net if eth0 addr=192.0.2.10/24` |
| `new` | create an object | `new user ana` |
| `rm` | remove an object | `rm old.log` |
| `mv` | move or rename | `mv a.txt b.txt` |
| `cp` | copy | `cp web.conf web.conf.bak` |
| `cd` | change the current directory | `cd /srv/www` |
| `run` | start a program or script as a new process | `run ./backup.ash with vol data` |
| `watch` | stream changes of an object or a list | `watch log web` |

Ten verbs is the full set. They map to the generic operations every object
supports through its handle: enumerate, read, write, create, destroy, rename,
copy, start and wait for events (`cd` only changes the shell's own state).
`ls` always gives a list, and `get` gives one record, or one value when a
field is named.

## Actions

An operation that is not one of the common verbs is an **action** that the
object declares, written in the verb's place:

```
restart svc web
stop proc 4242
ping net 9.9.9.9
install pkg nginx
update pkg
rollback pkg base
format vol data
unlock user ana
```

`help <object>` lists its actions with their arguments, the rights they need
and whether they are destructive. Actions with the same meaning share a name
across kinds (`stop` works the same on `svc` and `proc`), so the whole
system has a short list of them. An unknown word in the
verb's place is an error that names the actions of that object.

## Filters

Filters take records in and give records out:

- `where <field> <op> <value>` keeps matching records; `op` is one of
  `= != < > <= >=`, `like` (a pattern with `*`) and `has` (contains the text);
- `sort <field> [desc]` orders them;
- `pick <field>...` keeps only some fields;
- `count` returns how many there are;
- `first <n>` and `last <n>` keep the first or the last records.

```
ls proc | sort cpu desc | first 5
ls svc | where state = failed | pick name since
ls log web | where time > -1h | last 50
ls /srv --deep | where name like *.conf
```

A verb or action at the end of a pipeline, without an object, acts on the
object of every record that reaches it, and asks one confirmation for all of
them when it is destructive:

```
ls /srv/logs | where modified < -7d | rm --dry
ls svc | where state = failed | restart
```

Output is rendered as a table when it reaches the terminal and as JSON with
`--json`, so scripts never parse the human format.

## Text

Records cover most work, but files still hold text. `grep` and `edit`, with
`help`, are the shell's own commands: they are not verbs or actions, they keep
the fixed forms below, and no other command is added.

- `grep <text> [path]` searches inside files and returns matches as records
  (`path`, `line`, `text`), with `--deep` for every file below `path`;
- `edit <path>` opens the file in the built-in editor.

Files are found by name with `ls <dir> --deep | where name like <pattern>`.

## Help

`help <object>` describes any object: its fields with their types and whether
they can be set, its children and every action with its arguments and the
rights it needs. `help` alone lists the verbs, the kinds and the filters.
Completion uses the same description, so it is always in sync with the object.

## Common options

Every verb and action accepts the same options, with the same meaning. One
option belongs to a single verb: `set --keep` seals a file of a user in the
"after first unlock" class instead of "only while unlocked".

| Option | Meaning |
| --- | --- |
| `--json` | machine readable output |
| `--all` | include hidden or inactive entries |
| `--deep` | walk every level below the object, not only its children |
| `--force` | skip the confirmation of a destructive step |
| `--dry` | show what would change and change nothing |

Destructive steps (`rm`, `format`, `rollback`) ask for confirmation unless
`--force` is given, and support `--dry`.

## Lending rights: `with`

`run <program> [field=value ...] [--option ...] with <object>, <object>...`
starts a program that can reach only the objects named, separated by commas,
and nothing else: `run backup with vol data`, `run shout with notes.txt`.
`with` and its list end the command. A program named without a slash
(`backup`) is an installed one; a file is named by its path (`./backup.ash`),
so a file in the current directory never stands in for an installed program.
`with` is the only way to give a program a right, and a path or name that is
just an argument gives none. A service gets a lasting right with a grant:
`new cap svc=web to=/srv/www rights=read`.

## How it fits the kernel

The shell is an ordinary user process. Today it also acts as the session; in
the [capsule model](capsules.md) it will become the first launcher, a text
one. It holds handles, and every object it names becomes a handle that the
owning service grants with some rights.

- **Names are names for handles.** Resolving `svc web` asks for a handle to
  that service; once profiles exist the session gives it only when the profile
  routes it to the shell. There is no global string lookup in the kernel.
- **Verbs and actions are methods on handles.** Each is a versioned IPC
  message to the object's owner: `ls` enumerates, `get` and `set` read and
  write fields, an action invokes a named method. Unknown methods or newer
  versions fail with a clear error instead of undefined behaviour.
- **Rights travel with handles.** A handle carries rights, and duplicating it
  can only narrow them or give the copy an expiry. `run backup with vol data`
  gives the new process a handle to that volume and nothing else, so a
  compromised program cannot touch the rest of the system. Naming the object
  on the command line is the person's choice. As an unprivileged launcher
  capsule the shell will only propose it: the session grants the object after
  the person confirms it on the trusted path, as with the powerbox, since a
  launcher's request alone is not consent.
- **Everything is audited.** Denied operations and every use of `--force` are
  written to `log audit`, which the shell reads like any other object.
- **Records are typed.** Objects describe their fields (name, type, unit,
  writable) once, and the shell, filters, completion and `help` all use that
  description.

## Rules for growing the shell

1. **No new common verbs.** An operation that is not one of the ten is an
   action declared by the object it affects.
2. **No new commands** beyond `help`, `grep` and `edit`. A new feature is a
   new object, field or action under
   an existing kind. Tools that do not fit are programs started with `run`.
3. **New kinds only by changing this document**, after showing that the
   objects belong under none of the ten.
4. **Every object describes itself**: fields with types and units, children,
   actions with arguments, the rights each action needs and whether it is
   destructive. Nothing is reachable without a description.
5. **Actions are versioned.** Changing the arguments of an action adds a new
   version; old callers keep working until the old version is retired.
6. **Destructive actions** declare it, so the shell asks for confirmation and
   supports `--dry`.
7. **Names** are short, lower case, English words or common abbreviations
   (`mem`, `temp`, `disp`), consistent across kinds. An action reuses the
   name another kind already gives the same meaning.
8. **Arguments are `field=value`**, secrets are asked for at a prompt, and
   `with` is the only way to lend a right.
9. **Aliases are optional.** Unix aliases (`cat`, `ps`, `kill`) can be turned
   on, and they only expand to the native verbs and actions.

## Packages and `adk`

On the machine, packages are objects of the shell, like everything else:
`search pkg editor`, `ls pkg`, `install pkg nginx`, `update pkg --dry`,
`update pkg`, `rm pkg nginx`, `rollback pkg base`. A short name
([names](naming.md#capsules)) is looked up in every source the profile names
or the user added; before anything is installed the shell shows the publisher,
the identifier and the capabilities asked for, and several matches give a
numbered list, the official source first. `rm pkg nginx` removes the app and its data, after
showing how much data that is; `rm pkg nginx data=keep` keeps the data. The
base is the package `base`, and its new version applies at the next restart
([updates](updates.md)). There is no separate package tool: `adk` is the
developer's tool on top of cargo ([developing](developers.md)), and it runs on
the developer's machine, not in the base.

## Scripts

A script is shell lines saved in a file, for the jobs a server administrator
repeats: backups, log rotation, health checks and deployments, run by hand or
on a schedule. It is the same language as the prompt, so there is nothing
else to learn and no other interpreter to trust. Seven keywords are added;
they control the lines and are not commands, so the common verbs stay the
only ones. A keyword counts only at the start of a line or block, so
`set net if eth0` is still a command.

| Keyword | Meaning |
| --- | --- |
| `params <name>...` | first line only: the arguments `run` must give, as `name=value` |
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
let free = get sys mem free
if $free < 100M {
    try { restart svc cache } else { exit 2 }
}
```

- **Every script ends.** There is no `while`, no recursion and no `eval`, and
  `watch` is refused, since its stream never ends. The number of steps is
  bounded by the text and the lists it reads. A loop that must run forever is
  a service, not a script. The process quota bounds the memory a script holds.
- **A script is a program.** `run ./clean.ash dir=/srv/logs days=7d with
  /srv/logs, sys mem, svc cache` starts a new shell process holding only
  those handles, which runs the file. An argument that names a path grants
  nothing; only `with` does. An object not reached through a handle fails and
  is written to `log audit`.
- **Signed.** A script runs only with a signature (`clean.ash.sig`) by the
  device owner ([authority](authority.md)) who signs the [profile](capsules.md#profiles), not by a
  program key, under its own domain string so that a script signature never
  passes for a program's. The new shell checks it before it reads a line.
- **Unattended.** A script never waits for a person: a destructive line
  without `--force` fails instead of asking, and it has no powerbox. `--dry`
  on `run` passes `--dry` to every destructive line.
- **Exit codes.** A failed line outside `try` stops the script with code 1 and
  that line's error; the caller sees `exited code=N`, as for a program.
- **Logged.** Each run writes its start, end, code and stopping error to
  `log <script>` under the script's name. The script may add its own lines
  with `new log text=<text>`, the one handle it gets without `with`.
- **Scheduled.** A scheduled script is an object under `svc`, declared in the
  signed profile or created with `new svc clean script=/srv/clean.ash
  every=1d at=03:00 dir=/srv/logs days=7d with /srv/logs, sys mem, svc cache`.
  Its handles are fixed when it is created: the person confirms them on the
  trusted path, as for `run ... with`. It has a time limit and the fields
  `last`, `code` and `next`. A run still going when the
  next is due makes that next run skip, with a line in its log, and a run
  missed while the machine was off happens once at boot.

## Examples

A day on a server:

```
cd /srv/www
cp web.conf web.conf.bak
grep timeout /srv/conf --deep
ls /srv --deep | sort size desc | first 10
ls /srv/logs | where modified < -7d
ls svc | where state = failed
get svc web
ls log web | last 50
restart svc web
ls proc | sort cpu desc | first 5
stop proc 4242
ls net conn | where state = listen
ping net example.org:443
new net rule action=allow port=443
new user ana
set user ana owner=yes
new cap svc=web to=/srv/www rights=read
update pkg
new svc backup script=/srv/backup.ash every=1d at=03:00 with vol data
watch log | where level = error
```

## Status

The shell built so far still uses the first spelling of this contract: a
slash before the system kinds (`/proc`, `/sys`, `/dev`, `/net`, `/user`),
`/file` before file paths and `do <path> <action>` for actions. It moves to
the grammar above in small steps, one kind at a time. Every command in this
section is written as the shell accepts it today, not in the grammar above.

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
command line, and for `create` and `remove` the proof `users` wants (the disk
password or recovery code, or for `remove` also the user's own password),
and `set` or `set --keep`, `get` and `rm` on `/user/<name>/<file>`, for the
one user unlocked, whose session the shell holds, write (in the "only while
unlocked" or "after first unlock" class), read and erase that user's sealed
files (see
[boot.md](boot.md#encrypted-users-and-the-tpm)). `run <program> [number] with
<path>` is the powerbox: the program can reach that one file and no other
([boot.md](boot.md#sessions-the-powerbox-and-confirmations)). The other verbs
and kinds arrive as the services behind them exist.
[Scripts](#scripts) are designed and not built yet (roadmap item 10).
