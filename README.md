# adkos

An operating system built from scratch in Rust.

We want it fast, secure and stable, and able to make the most of whatever
hardware it runs on. The plan is simple: learn from every OS that came before,
keep what worked, drop what didn't, and write the rest ourselves.

This is a personal experiment: adkos is being built to see how far LLMs can go
when developing real, complex software.

## The idea in a few lines

- **Small kernel, everything else isolated.** Drivers and services run on their
  own. If one crashes, it restarts, and the system keeps going.
- **Hardware as generic parts.** CPU, storage, display, USB, network: one driver
  per standard covers every compliant device.
- **Runs your software.** Compatibility layers let existing Linux programs run
  unchanged.
- **Safe by design.** Rust everywhere, with all `unsafe` code kept in one small,
  audited place.

## Status

Early days. We are laying the foundations before writing code.
Read [docs/FOUNDATIONS.md](docs/FOUNDATIONS.md) to see where we're heading.

## License

[MIT](LICENSE)
