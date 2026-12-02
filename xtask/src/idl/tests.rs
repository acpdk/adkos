use super::rust::{camel, literal};
use super::{compile, registry};

fn error(source: &str) -> String {
    match compile(source, "test", false) {
        Ok(_) => panic!("accepted:\n{source}"),
        Err(error) => error.to_string(),
    }
}

fn wrap(body: &str) -> String {
    format!("protocol demo = 3 @since(1) {{\n{body}\n}}\n")
}

#[test]
fn a_small_protocol_compiles() {
    let source = wrap(
        "/// Doc.\nconst MAX = 0x1_0;\nenum E : u32 { a = 1, b = 2 @since(2), }\n\
         @1 go(name: string<MAX>, more: vec<u8, 2>?) -> (ok: bool) ! E;",
    );
    let (name, code, id) = compile(&source, "test", false).unwrap();
    assert_eq!((name.as_str(), id), ("demo", 3));
    assert!(code.contains("pub const MAX: usize = 16;"));
    assert!(code.contains("Fails with [`E`]."));
    assert!(code.contains("pub enum Request<'a>"));
}

#[test]
fn errors_name_the_line_and_column() {
    assert_eq!(
        error("protocol demo = 3 @since(1) {\n  @1 go(x: u8) ;\n  @1 stop();\n}"),
        "3:3: stop repeats ordinal 1"
    );
    assert_eq!(
        error("protocol demo = 3 {}"),
        "1:19: expected `@since(<level>)` on the protocol, found `{`"
    );
    assert_eq!(
        error("protocol demo = 3 @since(1) { $ }"),
        "1:31: unexpected character '$'"
    );
    assert_eq!(
        error("protocol demo = 3 @since(1) {}\nextra"),
        "2:1: expected the end of the file, found `extra`"
    );
    assert_eq!(error("enum"), "1:1: expected `protocol`, found `enum`");
    assert_eq!(
        error("protocol demo = 0xZ @since(1) {}"),
        "1:17: bad number 0xZ"
    );
}

#[test]
fn the_checker_refuses_what_could_break_the_wire() {
    let cases = [
        (
            "struct S { a: u8 @since(2); b: u8; }",
            "b must come before the fields added at level 2",
        ),
        (
            "struct S { a: Missing; }",
            "Missing is not a type declared above",
        ),
        (
            "struct S { a: string<MAX>; }",
            "MAX is not a constant declared above",
        ),
        ("struct S { a: bytes<0>; }", "a maximum must be at least 1"),
        ("struct S { a: u8?? ; }", "expected `;`, found `?`"),
        (
            "struct S { a: vec<u64, 600>; }",
            "these fields can take more than 4080 bytes",
        ),
        ("struct S { type: u8; }", "type is not a valid field name"),
        ("struct S { a: u8; a: u8; }", "a is declared twice"),
        ("struct s {}", "s is not a valid type name"),
        (
            "struct FooRequest {}",
            "FooRequest would clash with a generated type",
        ),
        ("struct S {} struct S {}", "S is declared twice"),
        ("const max = 1;", "max is not a valid constant name"),
        ("const MAX = 0;", "MAX must be between 1 and 4080"),
        ("enum E : i8 { a = 1 }", "E needs an unsigned base type"),
        ("enum E : u8 {}", "E has no members"),
        ("enum E : u8 { a = 256 }", "a does not fit in u8"),
        ("enum E : u8 { a = 1, b = 1 }", "b repeats a value"),
        ("enum E : u8 { a = 1, a = 2 }", "a is declared twice"),
        (
            "enum E : u8 { a = 1 b = 2 }",
            "expected `,` or `}`, found `b`",
        ),
        (
            "enum E : u8 { a = 1 @since(0) }",
            "level 0 is before the protocol's 1",
        ),
        (
            "bits B : u8 { a = 1, b = 3 }",
            "b must be nonzero and share no bit",
        ),
        ("bits B : u8 { all = 1 }", "`all` is kept for every bit"),
        ("union U {}", "U has no variants"),
        (
            "union U { @1 a: u8; @1 b: u8; }",
            "b needs its own u32 ordinal",
        ),
        ("union U { @1 a: u8; @2 a: u8; }", "a is declared twice"),
        (
            "@0xFFFF0000 go();",
            "ordinals from 0xffff0000 up are kept for control methods",
        ),
        (
            "@1 go() -> () ! Nope;",
            "Nope must be a u32 enum declared above",
        ),
        (
            "enum E : u8 { a = 1 } @1 go() -> () ! E;",
            "E must be a u32 enum declared above",
        ),
        ("@1 go(a: u8 b: u8);", "expected `,` or `)`, found `b`"),
        ("@1 go(); @2 go();", "go is declared twice"),
        ("@1 go() @since(5000000000);", "the level is past u32"),
        ("@1 event go() -> ();", "expected `;`, found `->`"),
        ("struct S { a: string<x; }", "expected `>`, found `;`"),
        ("struct S { a: vec<u8 2>; }", "expected `,`, found `2`"),
        ("struct S { a: string<;>; }", "expected a size, found `;`"),
        ("thing", "expected a declaration, found `thing`"),
        (
            "enum E : u8 { a = 1 @since(2), b = 2 }",
            "the first entry of E is its default",
        ),
        (
            "union U { @1 a: u8 @since(2); }",
            "the first entry of U is its default",
        ),
        (
            "struct Option {}",
            "Option would clash with a generated type",
        ),
        ("const SINCE = 1;", "SINCE is declared twice"),
        ("@1 protocol();", "PROTOCOL is declared twice"),
        (
            "@1 go_1(); @2 go1();",
            "go1 has the same Rust name as another method",
        ),
        ("enum E : u8 { x_1 = 1, x1 = 2 }", "x1 is declared twice"),
        ("struct S { a: é; }", "unexpected character 'é'"),
    ];
    for (body, expected) in cases {
        let got = error(&wrap(body));
        assert!(got.contains(expected), "{body}: {got}");
    }
}

#[test]
fn identifiers_are_split_between_the_system_and_tests() {
    assert!(
        error("protocol demo = 0xF0000000 @since(1) {}").ends_with("demo must be below 0xf0000000")
    );
    assert!(compile("protocol demo = 3 @since(1) {}", "test", true).is_err());
    assert!(compile("protocol demo = 0xF0000001 @since(1) {}", "test", true).is_ok());
    assert!(
        error("protocol demo = 0x100000000 @since(1) {}").ends_with("the identifier is past u32")
    );
    assert!(error("protocol Demo = 1 @since(1) {}").ends_with("Demo is not a valid protocol name"));
}

#[test]
fn the_registry_only_grows() {
    assert_eq!(
        registry("# comment\n1 echo\n\n2 input # trailing\n"),
        Ok(vec![(1, "echo".to_owned()), (2, "input".to_owned())])
    );
    for bad in ["2 a\n1 b", "1 a\n2 a", "1", "x a", "1 a b", "4026531840 a"] {
        assert!(registry(bad).is_err(), "{bad}");
    }
}

#[test]
fn names_and_numbers_are_written_as_rust_wants_them() {
    assert_eq!(camel("receive_from"), "ReceiveFrom");
    assert_eq!(camel("v4"), "V4");
    assert_eq!(literal(9_999), "9999");
    assert_eq!(literal(10_000), "0x2710");
    assert_eq!(literal(0xF000_0000), "0xf000_0000");
    assert_eq!(literal(0x1_0000_0000), "0x1_0000_0000");
}

#[test]
fn the_generated_code_in_the_repository_is_up_to_date() {
    super::run(&crate::build::workspace(), true).unwrap();
}

#[test]
fn the_example_in_the_wire_format_document_compiles() {
    let doc = std::fs::read_to_string(crate::build::workspace().join("docs/wire.md")).unwrap();
    let example = doc
        .split("## The IDL\n\n```\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .unwrap();
    let (name, _, id) = compile(example, "docs/wire.md", false).unwrap();
    assert_eq!((name.as_str(), id), ("file", 5));
}

#[test]
fn a_lane_lists_calls_without_handles() {
    let (_, code, _) = compile(
        &wrap("@1 go(x: u8) -> ();\n@2 stop() -> ();\n/// Doc.\nlane { go, stop, }"),
        "test",
        false,
    )
    .unwrap();
    assert!(code.contains("pub const LANE: [u32; 2] = [GO, STOP];"));
    assert!(code.contains("matches!(method, GO | STOP)"));
    assert_eq!(
        error(&wrap("lane { go }\n@1 go() -> ();")),
        "2:8: go is not a method declared before the lane"
    );
    assert_eq!(
        error(&wrap("@1 go(h: handle) -> ();\nlane { go }")),
        "3:8: go carries a handle"
    );
    assert_eq!(
        error(&wrap("@1 go();\nlane { go }")),
        "3:8: go must be a call with a reply"
    );
    assert_eq!(
        error(&wrap("@1 go() -> ();\nlane { go, go }")),
        "3:12: go is on the lane twice"
    );
    assert_eq!(
        error(&wrap("@1 go() -> ();\nlane { go }\nlane { go }")),
        "4:1: LANE is declared twice"
    );
    assert_eq!(
        error(&wrap("lane { }")),
        "2:1: a lane needs at least one method"
    );
}
