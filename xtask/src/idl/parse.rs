//! Lexer and recursive-descent parser for `.adl` files.

use super::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scalar {
    Bool,
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl Scalar {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "bool" => Self::Bool,
            "u8" => Self::U8,
            "u16" => Self::U16,
            "u32" => Self::U32,
            "u64" => Self::U64,
            "i8" => Self::I8,
            "i16" => Self::I16,
            "i32" => Self::I32,
            "i64" => Self::I64,
            "f32" => Self::F32,
            "f64" => Self::F64,
            _ => return None,
        })
    }

    pub const fn size(self) -> u64 {
        match self {
            Self::Bool | Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    pub const fn rust(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    /// The largest value of an unsigned base type of an enum or bits.
    pub const fn unsigned_max(self) -> Option<u64> {
        match self {
            Self::U8 => Some(0xFF),
            Self::U16 => Some(0xFFFF),
            Self::U32 => Some(0xFFFF_FFFF),
            Self::U64 => Some(u64::MAX),
            _ => None,
        }
    }
}

/// A size, written as a number or as the name of a constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Size {
    Number(u64),
    Const(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Scalar(Scalar),
    Text(Size),
    Bytes(Size),
    List(Box<Type>, Size),
    Handle,
    Named(String),
    Optional(Box<Type>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub docs: Vec<String>,
    pub name: String,
    pub ty: Type,
    pub since: Option<u64>,
    pub at: Position,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub docs: Vec<String>,
    pub name: String,
    pub value: u64,
    pub since: Option<u64>,
    pub at: Position,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub docs: Vec<String>,
    pub ordinal: u64,
    pub name: String,
    pub ty: Type,
    pub since: Option<u64>,
    pub at: Position,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method {
    pub docs: Vec<String>,
    pub ordinal: u64,
    pub name: String,
    pub params: Vec<Field>,
    /// `None` for one-way methods and events.
    pub reply: Option<Vec<Field>>,
    pub error: Option<String>,
    pub event: bool,
    pub since: Option<u64>,
    pub at: Position,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decl {
    Const {
        docs: Vec<String>,
        name: String,
        value: u64,
        at: Position,
    },
    Enum {
        docs: Vec<String>,
        name: String,
        base: Scalar,
        members: Vec<Member>,
        bits: bool,
        at: Position,
    },
    Struct {
        docs: Vec<String>,
        name: String,
        fields: Vec<Field>,
        at: Position,
    },
    Union {
        docs: Vec<String>,
        name: String,
        variants: Vec<Variant>,
        at: Position,
    },
    Method(Method),
    /// The methods whose calls may also travel on a lane.
    Lane {
        docs: Vec<String>,
        methods: Vec<(String, Position)>,
        at: Position,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protocol {
    pub docs: Vec<String>,
    pub name: String,
    pub id: u64,
    pub since: u64,
    pub decls: Vec<Decl>,
    pub at: Position,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Number(u64),
    Doc(String),
    Punct(&'static str),
    End,
}

const PUNCTUATION: [&str; 14] = [
    "->", "{", "}", "(", ")", "<", ">", ";", ":", ",", "=", "@", "?", "!",
];

fn lex(source: &str) -> Result<Vec<(Token, Position)>, Error> {
    let mut tokens = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let mut rest = line;
        loop {
            let trimmed = rest.trim_start();
            let at = Position {
                line: index + 1,
                column: line.len() - trimmed.len() + 1,
            };
            rest = trimmed;
            if rest.is_empty() {
                break;
            }
            if let Some(doc) = rest.strip_prefix("///") {
                tokens.push((
                    Token::Doc(doc.strip_prefix(' ').unwrap_or(doc).to_owned()),
                    at,
                ));
                break;
            }
            if rest.starts_with("//") {
                break;
            }
            if let Some(punct) = PUNCTUATION.iter().find(|punct| rest.starts_with(**punct)) {
                tokens.push((Token::Punct(punct), at));
                rest = &rest[punct.len()..];
                continue;
            }
            let len = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            if len == 0 {
                let found = rest.chars().next().unwrap_or(' ');
                return Err(Error::at(at, format!("unexpected character {found:?}")));
            }
            let word = &rest[..len];
            rest = &rest[len..];
            if word.starts_with(|c: char| c.is_ascii_digit()) {
                tokens.push((Token::Number(number(word, at)?), at));
            } else {
                tokens.push((Token::Word(word.to_owned()), at));
            }
        }
    }
    let end = Position {
        line: source.lines().count() + 1,
        column: 1,
    };
    tokens.push((Token::End, end));
    Ok(tokens)
}

fn number(word: &str, at: Position) -> Result<u64, Error> {
    let digits = word.replace('_', "");
    let parsed = match digits.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => digits.parse(),
    };
    parsed.map_err(|_| Error::at(at, format!("bad number {word}")))
}

struct Parser {
    tokens: Vec<(Token, Position)>,
    next: usize,
}

pub fn parse(source: &str) -> Result<Protocol, Error> {
    let mut parser = Parser {
        tokens: lex(source)?,
        next: 0,
    };
    let protocol = parser.protocol()?;
    match parser.peek() {
        Token::End => Ok(protocol),
        _ => Err(parser.unexpected("the end of the file")),
    }
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.tokens[self.next.min(self.tokens.len() - 1)].0
    }

    fn at(&self) -> Position {
        self.tokens[self.next.min(self.tokens.len() - 1)].1
    }

    fn bump(&mut self) -> Token {
        let token = self.peek().clone();
        if self.next < self.tokens.len() - 1 {
            self.next += 1;
        }
        token
    }

    fn unexpected(&self, wanted: &str) -> Error {
        let found = match self.peek() {
            Token::Word(word) => format!("`{word}`"),
            Token::Number(number) => format!("`{number}`"),
            Token::Doc(_) => "a doc comment".to_owned(),
            Token::Punct(punct) => format!("`{punct}`"),
            Token::End => "the end of the file".to_owned(),
        };
        Error::at(self.at(), format!("expected {wanted}, found {found}"))
    }

    fn eat(&mut self, punct: &str) -> bool {
        if matches!(self.peek(), Token::Punct(found) if *found == punct) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, punct: &str) -> Result<(), Error> {
        if self.eat(punct) {
            Ok(())
        } else {
            Err(self.unexpected(&format!("`{punct}`")))
        }
    }

    fn keyword(&mut self, word: &str) -> bool {
        if matches!(self.peek(), Token::Word(found) if found == word) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn word(&mut self) -> Result<String, Error> {
        match self.peek() {
            Token::Word(word) => {
                let word = word.clone();
                self.bump();
                Ok(word)
            }
            _ => Err(self.unexpected("a name")),
        }
    }

    fn number(&mut self) -> Result<u64, Error> {
        match *self.peek() {
            Token::Number(number) => {
                self.bump();
                Ok(number)
            }
            _ => Err(self.unexpected("a number")),
        }
    }

    fn docs(&mut self) -> Vec<String> {
        let mut docs = Vec::new();
        while let Token::Doc(doc) = self.peek() {
            docs.push(doc.clone());
            self.bump();
        }
        docs
    }

    /// `@since(N)`, if present.
    fn since(&mut self) -> Result<Option<u64>, Error> {
        let start = self.next;
        if self.eat("@") {
            if self.keyword("since") {
                self.expect("(")?;
                let level = self.number()?;
                self.expect(")")?;
                return Ok(Some(level));
            }
            self.next = start;
        }
        Ok(None)
    }

    fn protocol(&mut self) -> Result<Protocol, Error> {
        let docs = self.docs();
        let at = self.at();
        if !self.keyword("protocol") {
            return Err(self.unexpected("`protocol`"));
        }
        let name = self.word()?;
        self.expect("=")?;
        let id = self.number()?;
        let since = self
            .since()?
            .ok_or_else(|| self.unexpected("`@since(<level>)` on the protocol"))?;
        self.expect("{")?;
        let mut decls = Vec::new();
        while !self.eat("}") {
            decls.push(self.decl()?);
        }
        Ok(Protocol {
            docs,
            name,
            id,
            since,
            decls,
            at,
        })
    }

    fn decl(&mut self) -> Result<Decl, Error> {
        let docs = self.docs();
        let at = self.at();
        if self.keyword("const") {
            return self.constant(docs, at);
        }
        let bits = self.keyword("bits");
        if bits || self.keyword("enum") {
            let name = self.word()?;
            self.expect(":")?;
            let base = self.word()?;
            let base = Scalar::from_name(&base)
                .filter(|base| base.unsigned_max().is_some())
                .ok_or_else(|| Error::at(at, format!("{name} needs an unsigned base type")))?;
            self.expect("{")?;
            let mut members = Vec::new();
            while !self.eat("}") {
                let docs = self.docs();
                let at = self.at();
                let name = self.word()?;
                self.expect("=")?;
                let value = self.number()?;
                let since = self.since()?;
                if !self.eat(",") && *self.peek() != Token::Punct("}") {
                    return Err(self.unexpected("`,` or `}`"));
                }
                members.push(Member {
                    docs,
                    name,
                    value,
                    since,
                    at,
                });
            }
            return Ok(Decl::Enum {
                docs,
                name,
                base,
                members,
                bits,
                at,
            });
        }
        if self.keyword("struct") {
            let name = self.word()?;
            self.expect("{")?;
            let mut fields = Vec::new();
            while !self.eat("}") {
                fields.push(self.field()?);
                self.expect(";")?;
            }
            return Ok(Decl::Struct {
                docs,
                name,
                fields,
                at,
            });
        }
        if self.keyword("union") {
            let name = self.word()?;
            self.expect("{")?;
            let mut variants = Vec::new();
            while !self.eat("}") {
                let docs = self.docs();
                let at = self.at();
                self.expect("@")?;
                let ordinal = self.number()?;
                let name = self.word()?;
                self.expect(":")?;
                let ty = self.ty()?;
                let since = self.since()?;
                self.expect(";")?;
                variants.push(Variant {
                    docs,
                    ordinal,
                    name,
                    ty,
                    since,
                    at,
                });
            }
            return Ok(Decl::Union {
                docs,
                name,
                variants,
                at,
            });
        }
        if self.keyword("lane") {
            return self.lane(docs, at);
        }
        if *self.peek() == Token::Punct("@") {
            return self.method(docs, at).map(Decl::Method);
        }
        Err(self.unexpected("a declaration"))
    }

    fn constant(&mut self, docs: Vec<String>, at: Position) -> Result<Decl, Error> {
        let name = self.word()?;
        self.expect("=")?;
        let value = self.number()?;
        self.expect(";")?;
        Ok(Decl::Const {
            docs,
            name,
            value,
            at,
        })
    }

    fn lane(&mut self, docs: Vec<String>, at: Position) -> Result<Decl, Error> {
        self.expect("{")?;
        let mut methods = Vec::new();
        while !self.eat("}") {
            let at = self.at();
            methods.push((self.word()?, at));
            if !self.eat(",") {
                self.expect("}")?;
                break;
            }
        }
        Ok(Decl::Lane { docs, methods, at })
    }

    fn method(&mut self, docs: Vec<String>, at: Position) -> Result<Method, Error> {
        self.expect("@")?;
        let ordinal = self.number()?;
        let event = self.keyword("event");
        let name = self.word()?;
        let params = self.params()?;
        let reply = if !event && self.eat("->") {
            Some(self.params()?)
        } else {
            None
        };
        let error = if reply.is_some() && self.eat("!") {
            Some(self.word()?)
        } else {
            None
        };
        let since = self.since()?;
        self.expect(";")?;
        Ok(Method {
            docs,
            ordinal,
            name,
            params,
            reply,
            error,
            event,
            since,
            at,
        })
    }

    fn params(&mut self) -> Result<Vec<Field>, Error> {
        self.expect("(")?;
        let mut params = Vec::new();
        while !self.eat(")") {
            params.push(self.field()?);
            if !self.eat(",") && *self.peek() != Token::Punct(")") {
                return Err(self.unexpected("`,` or `)`"));
            }
        }
        Ok(params)
    }

    fn field(&mut self) -> Result<Field, Error> {
        let docs = self.docs();
        let at = self.at();
        let name = self.word()?;
        self.expect(":")?;
        let ty = self.ty()?;
        let since = self.since()?;
        Ok(Field {
            docs,
            name,
            ty,
            since,
            at,
        })
    }

    fn size(&mut self) -> Result<Size, Error> {
        match self.peek() {
            Token::Number(_) => self.number().map(Size::Number),
            Token::Word(_) => self.word().map(Size::Const),
            _ => Err(self.unexpected("a size")),
        }
    }

    fn ty(&mut self) -> Result<Type, Error> {
        let word = self.word()?;
        let ty = match word.as_str() {
            "string" | "bytes" => {
                self.expect("<")?;
                let size = self.size()?;
                self.expect(">")?;
                if word == "string" {
                    Type::Text(size)
                } else {
                    Type::Bytes(size)
                }
            }
            "vec" => {
                self.expect("<")?;
                let item = self.ty()?;
                self.expect(",")?;
                let size = self.size()?;
                self.expect(">")?;
                Type::List(Box::new(item), size)
            }
            "handle" => Type::Handle,
            _ => Scalar::from_name(&word).map_or(Type::Named(word), Type::Scalar),
        };
        if self.eat("?") {
            return Ok(Type::Optional(Box::new(ty)));
        }
        Ok(ty)
    }
}
