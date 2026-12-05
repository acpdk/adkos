//! The rules a protocol must follow before any code is generated.

use std::collections::{BTreeMap, BTreeSet};

use super::parse::{Decl, Field, Member, Method, Position, Protocol, Scalar, Size, Type, Variant};
use super::rust::camel;
use super::{Error, MAX_BODY, TEST_IDS};

/// What a declared type is, as the generator needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// Holds text or bytes borrowed from the message, so it takes `'a`.
    pub borrows: bool,
    /// The most bytes it encodes to.
    pub max: u64,
}

/// Constants and declared types of one protocol, in declaration order.
#[derive(Debug, Default)]
pub struct Context {
    pub consts: BTreeMap<String, u64>,
    pub types: BTreeMap<String, Shape>,
}

impl Context {
    pub fn size(&self, size: &Size) -> u64 {
        match size {
            Size::Number(number) => *number,
            Size::Const(name) => self.consts.get(name).copied().unwrap_or(0),
        }
    }

    pub fn shape(&self, ty: &Type) -> Shape {
        match ty {
            Type::Scalar(scalar) => Shape {
                borrows: false,
                max: scalar.size(),
            },
            Type::Handle => Shape {
                borrows: false,
                max: 4,
            },
            Type::Text(size) | Type::Bytes(size) => Shape {
                borrows: true,
                max: self.size(size).saturating_add(4),
            },
            Type::List(item, size) => {
                let item = self.shape(item);
                Shape {
                    borrows: item.borrows,
                    max: item.max.saturating_mul(self.size(size)).saturating_add(4),
                }
            }
            Type::Optional(inner) => {
                let inner = self.shape(inner);
                Shape {
                    borrows: inner.borrows,
                    max: inner.max.saturating_add(1),
                }
            }
            Type::Named(name) => self.types.get(name).copied().unwrap_or(Shape {
                borrows: false,
                max: 0,
            }),
        }
    }

    pub fn fields(&self, fields: &[Field]) -> Shape {
        fields.iter().fold(
            Shape {
                borrows: false,
                max: 0,
            },
            |shape, field| {
                let field = self.shape(&field.ty);
                Shape {
                    borrows: shape.borrows || field.borrows,
                    max: shape.max.saturating_add(field.max),
                }
            },
        )
    }
}

const KEYWORDS: [&str; 52] = [
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "static", "struct", "super", "trait", "true", "try", "type", "typeof",
    "unsafe", "unsized", "use", "virtual", "where", "while", "yield", "union",
];

fn is_snake(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.contains("__")
        && !name.ends_with('_')
        && !KEYWORDS.contains(&name)
}

fn is_camel(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
}

fn is_upper(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn name(at: Position, name: &str, ok: bool, kind: &str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::at(at, format!("{name} is not a valid {kind} name")))
    }
}

/// Checks a protocol; `testing` allows only the identifiers kept for tests.
pub fn check(protocol: &Protocol, testing: bool) -> Result<Context, Error> {
    let at = protocol.at;
    name(at, &protocol.name, is_snake(&protocol.name), "protocol")?;
    let id = u32::try_from(protocol.id)
        .map_err(|_| Error::at(at, "the identifier is past u32".into()))?;
    if testing != (id >= TEST_IDS) {
        let range = if testing { "at or above" } else { "below" };
        return Err(Error::at(
            at,
            format!("{} must be {range} {TEST_IDS:#x}", protocol.name),
        ));
    }
    let mut context = Context::default();
    let mut names = BTreeSet::from(GENERATED_CONSTANTS.map(str::to_owned));
    let mut ordinals = BTreeSet::new();
    let mut variants = BTreeSet::new();
    let mut unique = |at: Position, name: &str| {
        if names.insert(name.to_owned()) {
            Ok(())
        } else {
            Err(Error::at(at, format!("{name} is declared twice")))
        }
    };
    for decl in &protocol.decls {
        match decl {
            Decl::Const {
                name: n, value, at, ..
            } => {
                name(*at, n, is_upper(n), "constant")?;
                unique(*at, n)?;
                if *value == 0 || *value > MAX_BODY {
                    return Err(Error::at(
                        *at,
                        format!("{n} must be between 1 and {MAX_BODY}"),
                    ));
                }
                context.consts.insert(n.clone(), *value);
            }
            Decl::Enum {
                name: n,
                base,
                members,
                bits,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                enumeration(protocol, n, *base, members, *bits, *at)?;
                context.types.insert(
                    n.clone(),
                    Shape {
                        borrows: false,
                        max: base.size(),
                    },
                );
            }
            Decl::Struct {
                name: n,
                fields,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                self::fields(protocol, &context, fields)?;
                let shape = context.fields(fields);
                context.types.insert(n.clone(), shape);
            }
            Decl::Union {
                name: n,
                variants,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                let shape = union(protocol, &context, n, variants, *at)?;
                context.types.insert(n.clone(), shape);
            }
            Decl::Method(method) => {
                self::method(protocol, &context, method)?;
                unique(method.at, &method.name)?;
                unique(method.at, &method.name.to_uppercase())?;
                let n = &method.name;
                once(&mut variants, camel(n), method.at, || {
                    format!("{n} has the same Rust name as another method")
                })?;
                once(&mut ordinals, method.ordinal, method.at, || {
                    format!("{n} repeats ordinal {}", method.ordinal)
                })?;
            }
            Decl::Lane { methods, at, .. } => {
                unique(*at, "LANE").and_then(|()| lane(protocol, methods, *at))?;
            }
        }
    }
    Ok(context)
}

/// Adds `value` to `set`, or fails with `message` if it was there.
fn once<T: Ord>(
    set: &mut BTreeSet<T>,
    value: T,
    at: Position,
    message: impl FnOnce() -> String,
) -> Result<(), Error> {
    if set.insert(value) {
        Ok(())
    } else {
        Err(Error::at(at, message()))
    }
}

/// Every method of a lane is a call declared before it whose messages carry
/// no handle, since a ring moves bytes only.
fn lane(protocol: &Protocol, methods: &[(String, Position)], at: Position) -> Result<(), Error> {
    if methods.is_empty() {
        return Err(Error::at(at, "a lane needs at least one method".into()));
    }
    let mut seen = BTreeSet::new();
    for (n, at) in methods {
        let declared = protocol
            .decls
            .iter()
            .take_while(|decl| !matches!(decl, Decl::Lane { .. }));
        let found = declared.filter_map(|decl| match decl {
            Decl::Method(method) => Some(method),
            _ => None,
        });
        let Some(method) = found.into_iter().find(|method| method.name == *n) else {
            return Err(Error::at(
                *at,
                format!("{n} is not a method declared before the lane"),
            ));
        };
        if method.event || method.reply.is_none() {
            return Err(Error::at(*at, format!("{n} must be a call with a reply")));
        }
        let mut fields = method.params.iter().chain(method.reply.iter().flatten());
        if fields.any(|field| handles(protocol, &field.ty)) {
            return Err(Error::at(*at, format!("{n} carries a handle")));
        }
        if !seen.insert(n) {
            return Err(Error::at(*at, format!("{n} is on the lane twice")));
        }
    }
    Ok(())
}

/// Whether a value of `ty` can hold a handle.
fn handles(protocol: &Protocol, ty: &Type) -> bool {
    match ty {
        Type::Handle => true,
        Type::Scalar(_) | Type::Text(_) | Type::Bytes(_) => false,
        Type::List(item, _) | Type::Optional(item) => handles(protocol, item),
        Type::Named(n) => protocol.decls.iter().any(|decl| match decl {
            Decl::Struct { name, fields, .. } if name == n => {
                fields.iter().any(|field| handles(protocol, &field.ty))
            }
            Decl::Union { name, variants, .. } if name == n => variants
                .iter()
                .any(|variant| handles(protocol, &variant.ty)),
            _ => false,
        }),
    }
}

/// Constants every generated module already has.
const GENERATED_CONSTANTS: [&str; 2] = ["PROTOCOL", "SINCE"];

/// Prelude names the generated code relies on, and `Self`.
const RESERVED_NAMES: [&str; 8] = [
    "Option", "Result", "Default", "Some", "None", "Ok", "Err", "Self",
];

/// Endings of the types the generated code adds.
const GENERATED_SUFFIXES: [&str; 3] = ["Request", "Response", "Event"];

fn type_name(at: Position, n: &str) -> Result<(), Error> {
    name(at, n, is_camel(n), "type")?;
    if RESERVED_NAMES.contains(&n) || GENERATED_SUFFIXES.iter().any(|end| n.ends_with(end)) {
        return Err(Error::at(
            at,
            format!("{n} would clash with a generated type"),
        ));
    }
    Ok(())
}

fn since(protocol: &Protocol, at: Position, level: Option<u64>) -> Result<(), Error> {
    match level {
        Some(level) if level < protocol.since => Err(Error::at(
            at,
            format!("level {level} is before the protocol's {}", protocol.since),
        )),
        Some(level) if u32::try_from(level).is_err() => {
            Err(Error::at(at, "the level is past u32".into()))
        }
        _ => Ok(()),
    }
}

fn ty(context: &Context, at: Position, ty: &Type) -> Result<(), Error> {
    let size = |size: &Size| match size {
        Size::Number(0) => Err(Error::at(at, "a maximum must be at least 1".into())),
        Size::Number(_) => Ok(()),
        Size::Const(name) if context.consts.contains_key(name) => Ok(()),
        Size::Const(name) => Err(Error::at(
            at,
            format!("{name} is not a constant declared above"),
        )),
    };
    match ty {
        Type::Scalar(_) | Type::Handle => Ok(()),
        Type::Text(max) | Type::Bytes(max) => size(max),
        Type::List(item, max) => {
            size(max)?;
            self::ty(context, at, item)
        }
        Type::Optional(inner) => {
            if matches!(**inner, Type::Optional(_)) {
                return Err(Error::at(at, "an optional cannot be optional again".into()));
            }
            self::ty(context, at, inner)
        }
        Type::Named(name) if context.types.contains_key(name) => Ok(()),
        Type::Named(name) => Err(Error::at(
            at,
            format!("{name} is not a type declared above"),
        )),
    }
}

/// Field names, types and levels: a field added later goes after the others.
fn fields(protocol: &Protocol, context: &Context, fields: &[Field]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    let mut level = protocol.since;
    for field in fields {
        name(field.at, &field.name, is_snake(&field.name), "field")?;
        since(protocol, field.at, field.since)?;
        ty(context, field.at, &field.ty)?;
        if !seen.insert(&field.name) {
            return Err(Error::at(
                field.at,
                format!("{} is declared twice", field.name),
            ));
        }
        let field_level = field.since.unwrap_or(protocol.since);
        if field_level < level {
            return Err(Error::at(
                field.at,
                format!(
                    "{} must come before the fields added at level {level}",
                    field.name
                ),
            ));
        }
        level = field_level;
    }
    if context.fields(fields).max > MAX_BODY {
        let at = fields.first().map_or(protocol.at, |field| field.at);
        return Err(Error::at(
            at,
            format!("these fields can take more than {MAX_BODY} bytes"),
        ));
    }
    Ok(())
}

fn method(protocol: &Protocol, context: &Context, method: &Method) -> Result<(), Error> {
    name(method.at, &method.name, is_snake(&method.name), "method")?;
    since(protocol, method.at, method.since)?;
    if method.ordinal >= u64::from(super::CONTROL) {
        return Err(Error::at(
            method.at,
            format!(
                "ordinals from {:#x} up are kept for control methods",
                super::CONTROL
            ),
        ));
    }
    fields(protocol, context, &method.params)?;
    if let Some(reply) = &method.reply {
        fields(protocol, context, reply)?;
    }
    if let Some(error) = &method.error {
        let fits = protocol.decls.iter().any(|decl| {
            matches!(decl, Decl::Enum { name, base, bits: false, members, .. }
                if name == error
                    && base.unsigned_max() == Some(0xFFFF_FFFF)
                    && members.iter().all(|member| member.value < u64::from(super::CONTROL)))
        });
        if !fits || !context.types.contains_key(error) {
            return Err(Error::at(
                method.at,
                format!(
                    "{error} must be a u32 enum declared above, with values below {:#x}",
                    super::CONTROL
                ),
            ));
        }
    }
    Ok(())
}

fn enumeration(
    protocol: &Protocol,
    n: &str,
    base: Scalar,
    members: &[Member],
    bits: bool,
    at: Position,
) -> Result<(), Error> {
    let max = base.unsigned_max().unwrap_or(0);
    let mut seen = BTreeSet::new();
    let mut values = BTreeSet::new();
    let mut mask = 0_u64;
    if members.is_empty() {
        return Err(Error::at(at, format!("{n} has no members")));
    }
    default(protocol, n, members[0].since, at)?;
    for member in members {
        name(member.at, &member.name, is_snake(&member.name), "member")?;
        since(protocol, member.at, member.since)?;
        if !seen.insert(camel(&member.name)) {
            return Err(Error::at(
                member.at,
                format!("{} is declared twice", member.name),
            ));
        }
        if member.value > max {
            return Err(Error::at(
                member.at,
                format!("{} does not fit in {}", member.name, base.rust()),
            ));
        }
        if bits {
            if member.value == 0 || member.value & mask != 0 {
                return Err(Error::at(
                    member.at,
                    format!("{} must be nonzero and share no bit", member.name),
                ));
            }
            if member.name == "all" {
                return Err(Error::at(member.at, "`all` is kept for every bit".into()));
            }
            mask |= member.value;
        } else if !values.insert(member.value) {
            return Err(Error::at(
                member.at,
                format!("{} repeats a value", member.name),
            ));
        }
    }
    Ok(())
}

fn union(
    protocol: &Protocol,
    context: &Context,
    n: &str,
    variants: &[Variant],
    at: Position,
) -> Result<Shape, Error> {
    if variants.is_empty() {
        return Err(Error::at(at, format!("{n} has no variants")));
    }
    default(protocol, n, variants[0].since, at)?;
    let mut seen = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut shape = Shape {
        borrows: false,
        max: 0,
    };
    for variant in variants {
        name(
            variant.at,
            &variant.name,
            is_snake(&variant.name),
            "variant",
        )?;
        since(protocol, variant.at, variant.since)?;
        ty(context, variant.at, &variant.ty)?;
        if u32::try_from(variant.ordinal).is_err() || !tags.insert(variant.ordinal) {
            return Err(Error::at(
                variant.at,
                format!("{} needs its own u32 ordinal", variant.name),
            ));
        }
        if !seen.insert(camel(&variant.name)) {
            return Err(Error::at(
                variant.at,
                format!("{} is declared twice", variant.name),
            ));
        }
        let inner = context.shape(&variant.ty);
        shape.borrows |= inner.borrows;
        shape.max = shape.max.max(inner.max);
    }
    shape.max = shape.max.saturating_add(4);
    Ok(shape)
}

/// The first member or variant is the default, so every level must have it.
fn default(protocol: &Protocol, n: &str, since: Option<u64>, at: Position) -> Result<(), Error> {
    if since.is_some_and(|since| since > protocol.since) {
        return Err(Error::at(
            at,
            format!(
                "the first entry of {n} is its default and must exist from level {}",
                protocol.since
            ),
        ));
    }
    Ok(())
}
