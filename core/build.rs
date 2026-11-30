fn main() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/linker.ld");
    println!("cargo:rerun-if-changed={script}");
    if std::env::var("TARGET").is_ok_and(|target| target.ends_with("-none")) {
        println!("cargo:rustc-link-arg-bins=-T{script}");
    }
}
