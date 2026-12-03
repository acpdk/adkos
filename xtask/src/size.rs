//! The size budget: the kernel's lines and the workspace's `unsafe` sites
//! may not grow past the limits below. A pull request that needs more raises
//! the limit here and says why.

use std::fs;
use std::path::Path;

use crate::Result;

const KERNEL_LINES: usize = 8_000;
const UNSAFE_SITES: usize = 220;

const KERNEL_CRATES: [&str; 2] = ["core/src", "kernel/src"];
const SOURCE_ROOTS: [&str; 6] = ["boot", "core", "kernel", "libs", "user", "fuzz"];
const UNSAFE_FORMS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "unsafe extern"];

pub fn check(workspace: &Path) -> Result {
    let mut kernel = 0;
    for crate_path in KERNEL_CRATES {
        for file in rust_files(&workspace.join(crate_path))? {
            if !is_test_file(&file) {
                kernel += code_lines(&fs::read_to_string(&file)?);
            }
        }
    }
    let mut sites = 0;
    for root in SOURCE_ROOTS {
        for file in rust_files(&workspace.join(root))? {
            sites += unsafe_sites(&fs::read_to_string(&file)?);
        }
    }
    println!("size: kernel {kernel}/{KERNEL_LINES} lines, unsafe {sites}/{UNSAFE_SITES} sites");
    if kernel > KERNEL_LINES || sites > UNSAFE_SITES {
        return Err("size budget exceeded: shrink the change or raise the limit in xtask/src/size.rs and say why in the pull request".into());
    }
    Ok(())
}

fn rust_files(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                files.extend(rust_files(&path)?);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
    Ok(files)
}

fn is_test_file(path: &Path) -> bool {
    path.file_stem().is_some_and(|stem| stem == "tests")
        || path.components().any(|part| part.as_os_str() == "tests")
}

/// Non-blank lines that are not comments, up to an inline `mod tests`.
fn code_lines(source: &str) -> usize {
    let mut lines = source.lines().map(str::trim).peekable();
    let mut count = 0;
    while let Some(line) = lines.next() {
        if line == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.starts_with("mod tests {"))
        {
            break;
        }
        if !line.is_empty() && !line.starts_with("//") {
            count += 1;
        }
    }
    count
}

fn unsafe_sites(source: &str) -> usize {
    source
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .map(|line| {
            UNSAFE_FORMS
                .iter()
                .map(|form| line.matches(form).count())
                .sum::<usize>()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_lines_skip_blanks_comments_and_inline_tests() {
        let source = "fn a() {}\n\n// note\n/// doc\nfn b() {}\n#[cfg(test)]\nmod tests {\n    fn c() {}\n}\n";
        assert_eq!(code_lines(source), 2);
    }

    #[test]
    fn code_lines_keep_test_items_outside_the_test_module() {
        assert_eq!(code_lines("#[cfg(test)]\nmod tests;\nfn a() {}\n"), 3);
    }

    #[test]
    fn unsafe_sites_count_each_form_and_skip_comments() {
        let source = "unsafe fn f() { unsafe { g() } }\nunsafe impl Send for T {}\n// unsafe {\n#![forbid(unsafe_code)]\nunsafe extern \"C\" {}\n";
        assert_eq!(unsafe_sites(source), 4);
    }

    #[test]
    fn test_files_are_recognized_by_name_and_directory() {
        assert!(is_test_file(Path::new("kernel/src/process/tests.rs")));
        assert!(is_test_file(Path::new("kernel/src/tests/pci_tests.rs")));
        assert!(!is_test_file(Path::new("kernel/src/process.rs")));
    }
}
