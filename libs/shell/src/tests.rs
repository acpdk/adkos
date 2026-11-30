extern crate std;

use std::string::String;

use super::{Command, Error, HELP};

const PROC: &str = "id=7 handles=2\nid=8 handles=3\nid=9 handles=3\nid=10 handles=1\n";
const DEV: &str = "name=display kind=display width=1280\nname=serial kind=ports base=0x3f8\n";

fn run(line: &str, records: &str) -> Result<String, Error> {
    let command = Command::parse(line)?;
    let mut out = String::new();
    command.render(records, &mut out)?;
    Ok(out)
}

#[test]
fn commands_name_the_path_they_query() {
    let query = |line| Command::parse(line).map(|command| command.query());
    assert_eq!(query("ls"), Ok(Some("/")));
    assert_eq!(query("ls /proc | count"), Ok(Some("/proc")));
    assert_eq!(query("get /sys/mem free"), Ok(Some("/sys/mem")));
    assert_eq!(query(" help "), Ok(None));
    assert_eq!(query("help /dev"), Ok(Some("/dev")));
    assert_eq!(query("rm /proc/9"), Err(Error::UnknownVerb));
    assert_eq!(query(""), Err(Error::UnknownVerb));
    for line in ["get", "ls /proc id", "help /a /b", "get /a b c"] {
        assert_eq!(query(line), Err(Error::BadArguments), "{line}");
    }
}

#[test]
fn filters_keep_sort_cut_and_count_records() {
    assert_eq!(run("ls /proc", PROC).unwrap(), PROC);
    assert_eq!(
        run(
            "ls /proc | where handles >= 2 | sort id desc | first 2 | pick id",
            PROC
        )
        .unwrap(),
        "id=9\nid=8\n"
    );
    assert_eq!(
        run("ls /proc | sort id | first 1", PROC).unwrap(),
        "id=7 handles=2\n"
    );
    assert_eq!(
        run("ls /proc | where handles != 3 | count", PROC).unwrap(),
        "count=2\n"
    );
    assert_eq!(
        run("ls /dev | where kind = ports | pick base name", DEV).unwrap(),
        "base=0x3f8 name=serial\n"
    );
    assert_eq!(
        run("ls /dev | where base < 0x400 | pick name", DEV).unwrap(),
        "name=serial\n"
    );
    assert_eq!(
        run("ls /dev | sort base", DEV).unwrap().lines().next(),
        Some("name=serial kind=ports base=0x3f8")
    );
    for line in [
        "ls | where id ~ 1",
        "ls | sort id up",
        "ls | first x",
        "ls | count | first 1",
        "ls | where id",
        "ls | jump",
    ] {
        assert_eq!(run(line, PROC), Err(Error::BadFilter), "{line}");
    }
}

#[test]
fn get_reads_fields_and_help_describes_paths() {
    assert_eq!(
        run("get /sys/mem free", "name=mem free=512").unwrap(),
        "512\n"
    );
    assert_eq!(
        run("get /sys/mem used", "name=mem free=512"),
        Err(Error::NoField)
    );
    assert_eq!(run("help", "").unwrap(), HELP);
    assert_eq!(run("help /proc", PROC).unwrap(), "fields: id handles\n");
    let many = "id=1\n".repeat(super::MAX_RECORDS + 1);
    assert_eq!(run("ls", &many), Err(Error::TooManyRecords));
}
