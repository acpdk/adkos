# Contributing

adkos is a personal project built with LLMs (see
[Why adkos](README.md#why-adkos)). Most of the code is written by models, so the
most useful contributions are the ones that test how well that works:

- **Bug reports**, above all crashes, isolation breaks and security issues
  (report security issues privately, see [SECURITY.md](SECURITY.md)).
- **Review and criticism** of existing code and design.
- **Small, focused pull requests.** Larger changes are best discussed in an
  issue first, since they must fit [the design](docs/FOUNDATIONS.md).

## Before opening a pull request

```sh
cargo xtask ci-fast   # check of the generated protocol code, size budget, lint, dependency checks and host unit tests
cargo xtask test      # also boots the scenarios in QEMU
```

Follow the rules in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md):

- One goal per pull request, kept small, with its own documentation updated.
- Code a person can follow: clear names, short functions, a simple structure
  and no needless tricks. Comments only for documentation (`///`, `//!`) and
  `// SAFETY:`.
- `unsafe` only in the fenced crates and always with a `// SAFETY:` comment.
- Tests for every change.
- No new fixed limit or shortcut without an entry in
  [Known debt](docs/debt.md#known-debt) that gives the reason.
- Nothing that will have to be removed later.

Pull requests are squash-merged, so the title becomes the commit message.
Say in the description if you used an LLM; it is expected here, not a problem.

By contributing you agree that your work is released under the
[MIT license](LICENSE).
