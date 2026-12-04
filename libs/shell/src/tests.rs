extern crate std;

use std::string::{String, ToString};

use super::{
    Account, Command, Echo, Error, HELP, Host, Launch, Names, Request, Verb, account, connection,
    launch, names,
};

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
    assert_eq!(query("rm /proc/9"), Err(Error::ReadOnly));
    assert_eq!(query("del /proc/9"), Err(Error::UnknownVerb));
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

#[test]
fn file_commands_name_their_path_and_text() {
    let parse = |line| {
        Command::parse(line).map(|command| {
            (
                command.verb,
                command.file(),
                command.text(),
                command.directory(),
            )
        })
    };
    assert_eq!(
        parse("set /file/a.txt hello | world"),
        Ok((Verb::Set, Some("/a.txt"), "hello | world", false))
    );
    assert_eq!(
        parse("new /file/docs dir"),
        Ok((Verb::New, Some("/docs"), "", true))
    );
    assert_eq!(
        parse("rm /file/docs"),
        Ok((Verb::Remove, Some("/docs"), "", false))
    );
    assert_eq!(
        parse("mv /file/a.txt /file/docs/b.txt"),
        Ok((Verb::Move, Some("/a.txt"), "/docs/b.txt", false))
    );
    assert_eq!(parse("ls /file"), Ok((Verb::Ls, Some("/"), "", false)));
    assert_eq!(parse("ls /filet"), Ok((Verb::Ls, None, "", false)));
    for (line, error) in [
        ("set /sys/mem 1", Error::ReadOnly),
        ("new /file/x file", Error::BadArguments),
        ("rm", Error::BadArguments),
        ("mv /file/a", Error::BadArguments),
        ("mv /file/a /sys/b", Error::ReadOnly),
        ("mv /file/a /file/b | count", Error::BadArguments),
        ("rm /file/x | count", Error::BadArguments),
        ("set ", Error::BadArguments),
    ] {
        assert_eq!(parse(line), Err(error), "{line}");
    }
    assert_eq!(run("set /file/a b", "").unwrap(), "ok\n");
}

#[test]
fn run_takes_a_program_and_an_optional_number() {
    assert_eq!(launch("ls /proc"), None);
    let run = |name, argument, grant| {
        Some(Ok(Launch {
            name,
            argument,
            grant,
            memory: 0,
        }))
    };
    assert_eq!(launch("  run hello "), run("hello", 0, None));
    assert_eq!(launch("run fault 2"), run("fault", 2, None));
    assert_eq!(
        launch("run shout with /file/a"),
        run("shout", 0, Some("/file/a"))
    );
    assert_eq!(
        launch("run shout 4 with /user/ana/b"),
        run("shout", 4, Some("/user/ana/b"))
    );
    assert_eq!(
        launch("run fetch 80 with /net"),
        run("fetch", 80, Some("/net"))
    );
    for line in [
        "run",
        "run fault x",
        "run a 1 2",
        "run a with /sys/mem",
        "run a with",
        "run a 1 with /file/a b",
        "run a 1 by /file/a",
    ] {
        assert_eq!(launch(line), Some(Err(Error::BadArguments)));
    }
}

#[test]
fn do_sends_text_to_a_tcp_peer() {
    assert_eq!(connection("run hello"), None);
    assert_eq!(
        connection(" do /net/tcp/10.0.2.2:8080 send hola adkos "),
        Some(Ok(((Host::Address([10, 0, 2, 2]), 8080), "hola adkos")))
    );
    assert_eq!(
        connection("do /net/tcp/adkos.test:7 send x"),
        Some(Ok(((Host::Name("adkos.test"), 7), "x")))
    );
    for line in [
        "do /net/tcp/10.0.2.2:8080",
        "do /net/tcp/10.0.2.2:0 send x",
        "do /net/tcp/10.0.2:80 send x",
        "do /net/tcp/10.0.2.2.1:80 send x",
        "do /net/tcp/10.0.2.300:80 send x",
        "do /net/udp/10.0.2.2:80 send x",
        "do /net/tcp/10.0.2.2:80 get x",
        "do /net/tcp/10.0.2.2:80 send ",
        "do /net/tcp/a/b:80 send x",
    ] {
        assert_eq!(connection(line), Some(Err(Error::BadArguments)), "{line}");
    }
}

#[test]
fn dns_lookups_and_the_server_are_set_through_net_dns() {
    assert_eq!(names("get /file/a"), None);
    assert_eq!(names("ls /net/dns"), None);
    assert_eq!(
        names(" get /net/dns/adkos.test "),
        Some(Ok(Names::Lookup("adkos.test")))
    );
    assert_eq!(
        names("set /net/dns 10.0.2.2:5353"),
        Some(Ok(Names::Server([10, 0, 2, 2], 5353)))
    );
    for line in [
        "get /net/dns/",
        "get /net/dns/a/b",
        "set /net/dns 10.0.2.2",
        "set /net/dns 10.0.2.2:0",
        "set /net/dns x:53",
        "set /net/dns",
        "set /net/dns 1.2.3.4:53 more",
    ] {
        assert_eq!(names(line), Some(Err(Error::BadArguments)), "{line}");
    }
}

#[test]
fn user_commands_name_the_user_the_item_and_hide_passwords() {
    let request = |action, name, item, text| {
        Some(Ok(Request {
            action,
            name,
            item,
            text,
        }))
    };
    assert_eq!(
        account("do /user/ana create"),
        request(Account::Create, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana unlock"),
        request(Account::Unlock, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana lock"),
        request(Account::Lock, "ana", "", "")
    );
    assert_eq!(
        account("set /user/ana/notes hello  there"),
        request(Account::Set, "ana", "notes", "hello  there")
    );
    assert_eq!(
        account("get /user/ana/notes"),
        request(Account::Get, "ana", "notes", "")
    );
    assert_eq!(
        account("set --keep /user/ana/token abc"),
        request(Account::Keep, "ana", "token", "abc")
    );
    assert_eq!(
        account("keep /user/ana/token abc"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("get --keep /user/ana/token"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("set --keep /file/token abc"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(account("set /file/token abc"), None);
    assert_eq!(
        account("set  --keep  /user/ana/token abc"),
        request(Account::Keep, "ana", "token", "abc")
    );
    assert_eq!(
        account("set --keep /user/ana"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do --keep /user/ana lock"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana recover"),
        request(Account::Recover, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana password"),
        request(Account::Password, "ana", "", "")
    );
    assert_eq!(
        account("do /user/ana recover 12ab-34cd new"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana/notes lock"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana create two words"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana unlock pw"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana password old new"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(
        account("do /user/ana lock now"),
        Some(Err(Error::BadArguments))
    );
    assert_eq!(account("get /user/ana"), Some(Err(Error::BadArguments)));
    assert_eq!(account("get /user//notes"), Some(Err(Error::BadArguments)));
    assert_eq!(account("get /file/notes"), None);
    assert_eq!(account("help"), None);
}

#[test]
fn echo_never_shows_what_follows_a_user_action() {
    let echo = |line| Echo(line).to_string();
    assert_eq!(echo("do /user/ana unlock hunter2"), "do /user/ana unlock");
    assert_eq!(
        echo("do  /user/ana   password a b"),
        "do /user/ana password"
    );
    assert_eq!(echo("do --keep /user/ana unlock pw"), "do --keep");
    assert_eq!(echo("do /user/ana hunter2"), "do /user/ana");
    assert_eq!(echo("do /user/ana lock"), "do /user/ana lock");
    assert_eq!(
        echo("set /user/ana/notes hi there"),
        "set /user/ana/notes hi there"
    );
    assert_eq!(echo("do /svc/usb restart now"), "do /svc/usb restart now");
}
