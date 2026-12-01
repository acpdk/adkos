# CI: runners de GitHub y runner propio (opcional)

El repositorio es público, así que los workflows de `.github/workflows/` corren
en runners alojados de GitHub (`ubuntu-latest`), gratis y sin límite de
minutos. La preparación común (Rust, caché de cargo con `Swatinem/rust-cache`,
herramientas de cargo, QEMU/OVMF con KVM y Kani en caché) está en
`.github/actions/setup`.

| Workflow  | Cuándo                                   | Qué ejecuta            | Tiempo aprox.      |
|-----------|------------------------------------------|------------------------|--------------------|
| `ci-fast` | cada pull request a `main`               | `cargo xtask ci-fast`  | unos minutos       |
| `ci-full` | cada pull request y cada fusión en `main`| `cargo xtask ci-full`  | según QEMU y Kani  |
| `nightly` | cada noche a las 03:00 UTC               | `cargo xtask nightly`  | ~1 h               |

`ci-fast` es el check obligatorio para fusionar en `main`. `nightly` seguirá en
rojo mientras queden mutantes sin detectar (ver *Known debt* en
`docs/FOUNDATIONS.md`); el informe queda como artefacto del run.

## Runner propio (opcional)

Ya no hace falta. Sirve si quieres correr los workflows en tu equipo (por
ejemplo, para conservar `target/` y el corpus del fuzz entre ejecuciones). En un
repositorio público, **nunca** lo uses para pull requests: cualquiera podría
proponer código que se ejecute en tu equipo. Úsalo solo con `workflow_dispatch`
o en un fork privado.

## 1. Paquetes del sistema y usuario dedicado

Con tu usuario (necesita `sudo`):

```sh
# Debian/Ubuntu; en Arch: sudo pacman -S qemu-full edk2-ovmf base-devel
sudo apt install build-essential curl git qemu-system-x86 ovmf
sudo adduser --disabled-password adkos-ci
```

`adkos-ci` no tiene `sudo`, así un trabajo no puede tocar tus archivos ni el
sistema.

## 2. Herramientas de Rust (una sola vez, como `adkos-ci`)

```sh
sudo -iu adkos-ci

# Rust: la versión fija de rust-toolchain.toml se instala sola al compilar
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. ~/.cargo/env
rustup toolchain install nightly --profile minimal -c miri,rust-src
rustup component add llvm-tools-preview --toolchain 1.97.0

# Herramientas de cargo
cargo install --locked cargo-deny cargo-llvm-cov cargo-mutants cargo-fuzz kani-verifier
cargo kani setup
```

## 3. Registrar el runner

1. En GitHub: **Settings → Actions → Runners → New self-hosted runner**, elige
   *Linux* y *x64*. La página da los comandos de descarga y un token temporal.
2. Ejecuta la descarga en `~/actions-runner` y luego, con el token de esa página:

   ```sh
   ./config.sh --url https://github.com/acpdk/adkos --token <TOKEN> \
     --name adkos-pc --labels adkos --unattended
   ```

   Para usarlo, cambia `runs-on: ubuntu-latest` por
   `runs-on: [self-hosted, linux, x64, adkos]` en el workflow que quieras.
3. Instálalo como servicio para que arranque con el equipo:

   ```sh
   exit                                  # vuelve a tu usuario
   cd /home/adkos-ci/actions-runner
   sudo ./svc.sh install adkos-ci && sudo ./svc.sh start
   ```

   El servicio usa el `PATH` guardado en `.path` al configurar; si `cargo` no
   aparece, añade `/home/adkos-ci/.cargo/bin` a ese archivo y reinicia el
   servicio (`sudo ./svc.sh stop && sudo ./svc.sh start`).

Para probarlo: **Actions → ci-fast → Run workflow**. El runner descarga el
repositorio con su propio token, así que `adkos-ci` no necesita credenciales
de GitHub. Los builds, las claves de desarrollo y el corpus del fuzz se quedan
en `~/actions-runner/_work` entre ejecuciones.

## Seguridad

- **Settings → Actions → General** pide aprobación antes de ejecutar workflows
  de colaboradores externos y de pull requests desde forks.
- Los workflows solo leen el repositorio (`permissions: contents: read`), no
  guardan credenciales en el checkout y no usan secretos.
- Si registras un runner propio, que pertenezca solo a este repositorio, corra
  como `adkos-ci` sin `sudo` y no atienda eventos `pull_request`.
