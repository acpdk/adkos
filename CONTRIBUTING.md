# Contributing

adkos is a personal project built with LLMs (see
[Why adkos](README.md#why-adkos)). Most of the code is written by models,
audited by a fresh agent and supervised by the maintainer, so the most useful contributions are the ones that
test how well that works:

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

Follow the rules in [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md): `unsafe` only
in the fenced crates and always with a `// SAFETY:` comment, no new fixed
limits without recording them as known debt, and tests for every change.

Pull requests are squash-merged, so the title becomes the commit message.
Say in the description if you used an LLM; it is expected here, not a problem.

By contributing you agree that your work is released under the
[MIT license](LICENSE).
