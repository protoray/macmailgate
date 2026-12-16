use crate::error::{ImapError, Result};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A single segment of a raw IMAP line before tokenization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawPart {
    Text(Vec<u8>),
    Literal(Vec<u8>),
}

/// Complete IMAP wire message (line + any inline `{N}` / `{N+}` literals).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawImapLine {
    pub parts: Vec<RawPart>,
}

impl RawImapLine {
    pub fn from_text(line: impl AsRef<[u8]>) -> Self {
        Self {
            parts: vec![RawPart::Text(line.as_ref().to_vec())],
        }
    }

    /// Serializes this line back into IMAP wire format ending with `\r\n`.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, part) in self.parts.iter().enumerate() {
            match part {
                RawPart::Text(bytes) => {
                    let trimmed = trim_trailing_crlf(bytes);
                    out.extend_from_slice(trimmed);
                    // If next part is a literal, append `{len}\r\n` before literal data.
                    if let Some(RawPart::Literal(lit)) = self.parts.get(idx + 1) {
                        out.extend_from_slice(format!("{{{}}}\r\n", lit.len()).as_bytes());
                    }
                }
                RawPart::Literal(lit) => {
                    out.extend_from_slice(lit);
                }
            }
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    /// Returns a human-readable single-line summary without dumping literal payloads.
    pub fn summary_for_log(&self) -> String {
        let mut s = String::new();
        for part in &self.parts {
            match part {
                RawPart::Text(t) => s.push_str(&String::from_utf8_lossy(trim_trailing_crlf(t))),
                RawPart::Literal(l) => s.push_str(&format!("<literal:{}B>", l.len())),
            }
        }
        s
    }
}

/// Reads an IMAP command line from a client, handling both `{N}` (with `+` continuation)
/// and `{N+}` (`LITERAL+`) non-synchronizing literals.
pub async fn read_client_command_line<R, W>(
    reader: &mut R,
    continuation_writer: Option<&mut W>,
) -> Result<Option<RawImapLine>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    read_imap_line_inner(reader, continuation_writer, true).await
}

/// Reads an IMAP response line from a server, consuming any `{N}\r\n` literal blocks.
pub async fn read_server_response_line<R>(reader: &mut R) -> Result<Option<RawImapLine>>
where
    R: AsyncBufRead + Unpin,
{
    let no_writer: Option<&mut tokio::io::Sink> = None;
    read_imap_line_inner(reader, no_writer, false).await
}

async fn read_imap_line_inner<R, W>(
    reader: &mut R,
    mut continuation_writer: Option<&mut W>,
    is_client_stream: bool,
) -> Result<Option<RawImapLine>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut parts = Vec::new();
    loop {
        let mut buf = Vec::new();
        let n = reader.read_until(b'\n', &mut buf).await?;
        if n == 0 {
            if parts.is_empty() {
                return Ok(None);
            }
            return Err(ImapError::Protocol(
                "unexpected EOF inside IMAP line/literal".into(),
            ));
        }

        let trimmed = trim_trailing_crlf(&buf);
        if let Some((prefix_len, lit_len, is_plus)) = parse_literal_suffix(trimmed) {
            parts.push(RawPart::Text(trimmed[..prefix_len].to_vec()));
            if is_client_stream && !is_plus {
                if let Some(w) = continuation_writer.as_deref_mut() {
                    w.write_all(b"+ Ready for literal data\r\n").await?;
                    w.flush().await?;
                }
            }
            if lit_len > 64 * 1024 * 1024 {
                return Err(ImapError::Protocol(format!(
                    "IMAP literal size {lit_len} exceeds 64 MiB safety limit"
                )));
            }
            let mut lit = vec![0u8; lit_len];
            reader.read_exact(&mut lit).await?;
            parts.push(RawPart::Literal(lit));
        } else {
            parts.push(RawPart::Text(trimmed.to_vec()));
            break;
        }
    }
    Ok(Some(RawImapLine { parts }))
}

fn trim_trailing_crlf(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    if end > 0 && bytes[end - 1] == b'\n' {
        end -= 1;
    }
    if end > 0 && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    &bytes[..end]
}

/// Checks whether a line (without trailing CRLF) ends with `{N}` or `{N+}`.
/// Returns `(prefix_len_before_brace, literal_len, is_literal_plus)`.
fn parse_literal_suffix(line: &[u8]) -> Option<(usize, usize, bool)> {
    if !line.ends_with(b"}") {
        return None;
    }
    let open = line.iter().rposition(|&b| b == b'{')?;
    let inside = &line[open + 1..line.len() - 1];
    if inside.is_empty() {
        return None;
    }
    let (digits, is_plus) = if let Some(rest) = inside.strip_suffix(b"+") {
        (rest, true)
    } else {
        (inside, false)
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len_str = std::str::from_utf8(digits).ok()?;
    let lit_len = len_str.parse::<usize>().ok()?;
    Some((open, lit_len, is_plus))
}

/// Parsed IMAP AST value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImapValue {
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    List(Vec<ImapValue>),
    Nil,
}

impl ImapValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ImapValue::Atom(s) | ImapValue::Quoted(s) => Some(s.as_str()),
            ImapValue::Literal(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    pub fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            ImapValue::Atom(s) | ImapValue::Quoted(s) => Some(s.into_bytes()),
            ImapValue::Literal(b) => Some(b),
            ImapValue::Nil => None,
            ImapValue::List(_) => None,
        }
    }

    pub fn as_u32(&self) -> Option<u32> {
        self.as_str()?.parse::<u32>().ok()
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_str()?.parse::<u64>().ok()
    }

    pub fn as_list(&self) -> Option<&[ImapValue]> {
        match self {
            ImapValue::List(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Serializes this value back to IMAP wire syntax.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_wire(&mut out);
        out
    }

    pub fn write_wire(&self, out: &mut Vec<u8>) {
        match self {
            ImapValue::Nil => out.extend_from_slice(b"NIL"),
            ImapValue::Atom(s) => out.extend_from_slice(s.as_bytes()),
            ImapValue::Quoted(s) => {
                out.push(b'"');
                for &b in s.as_bytes() {
                    if b == b'"' || b == b'\\' {
                        out.push(b'\\');
                    }
                    out.push(b);
                }
                out.push(b'"');
            }
            ImapValue::Literal(bytes) => {
                out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
                out.extend_from_slice(bytes);
            }
            ImapValue::List(items) => {
                out.push(b'(');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b' ');
                    }
                    item.write_wire(out);
                }
                out.push(b')');
            }
        }
    }
}

/// Formats a Rust string as an IMAP quoted string or literal if it contains CR/LF/NUL/non-ASCII.
pub fn format_imap_string(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let safe_quoted = bytes
        .iter()
        .all(|&b| (0x20..0x7f).contains(&b) && b != b'\r' && b != b'\n');
    if safe_quoted {
        ImapValue::Quoted(s.to_string()).to_wire_bytes()
    } else {
        ImapValue::Literal(bytes.to_vec()).to_wire_bytes()
    }
}

/// Formats a mailbox name as an IMAP astring (atom if simple, else quoted/literal).
pub fn format_mailbox_arg(name: &str) -> String {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        name.to_string()
    } else {
        String::from_utf8_lossy(&format_imap_string(name)).into_owned()
    }
}

/// Tokenizes a [`RawImapLine`] into a top-level vector of [`ImapValue`]s.
pub fn parse_imap_values(line: &RawImapLine) -> Result<Vec<ImapValue>> {
    let mut cursor = PartCursor::new(&line.parts);
    parse_value_list(&mut cursor, false)
}

struct PartCursor<'a> {
    parts: &'a [RawPart],
    part_idx: usize,
    byte_idx: usize,
}

impl<'a> PartCursor<'a> {
    fn new(parts: &'a [RawPart]) -> Self {
        Self {
            parts,
            part_idx: 0,
            byte_idx: 0,
        }
    }

    fn peek_part(&self) -> Option<&'a RawPart> {
        self.parts.get(self.part_idx)
    }

    fn skip_spaces(&mut self) {
        while let Some(RawPart::Text(bytes)) = self.peek_part() {
            while self.byte_idx < bytes.len() && bytes[self.byte_idx] == b' ' {
                self.byte_idx += 1;
            }
            if self.byte_idx >= bytes.len() {
                self.part_idx += 1;
                self.byte_idx = 0;
            } else {
                break;
            }
        }
    }

    fn peek_byte(&mut self) -> Option<u8> {
        loop {
            match self.peek_part()? {
                RawPart::Text(bytes) => {
                    if self.byte_idx < bytes.len() {
                        return Some(bytes[self.byte_idx]);
                    }
                    self.part_idx += 1;
                    self.byte_idx = 0;
                }
                RawPart::Literal(_) => return None,
            }
        }
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek_byte()?;
        self.byte_idx += 1;
        Some(b)
    }

    fn take_literal(&mut self) -> Option<Vec<u8>> {
        match self.peek_part()? {
            RawPart::Literal(bytes) => {
                let cloned = bytes.clone();
                self.part_idx += 1;
                self.byte_idx = 0;
                Some(cloned)
            }
            RawPart::Text(_) => None,
        }
    }
}

fn parse_value_list(cursor: &mut PartCursor<'_>, stop_on_rparen: bool) -> Result<Vec<ImapValue>> {
    let mut items = Vec::new();
    loop {
        cursor.skip_spaces();
        if let Some(lit) = cursor.take_literal() {
            items.push(ImapValue::Literal(lit));
            continue;
        }
        let Some(b) = cursor.peek_byte() else {
            if stop_on_rparen {
                return Err(ImapError::Protocol("unclosed '(' in IMAP response".into()));
            }
            break;
        };
        if b == b')' {
            if stop_on_rparen {
                cursor.next_byte();
                break;
            } else {
                return Err(ImapError::Protocol("unexpected ')' in IMAP line".into()));
            }
        }
        items.push(parse_single_value(cursor)?);
    }
    Ok(items)
}

fn parse_single_value(cursor: &mut PartCursor<'_>) -> Result<ImapValue> {
    cursor.skip_spaces();
    if let Some(lit) = cursor.take_literal() {
        return Ok(ImapValue::Literal(lit));
    }
    let Some(b) = cursor.peek_byte() else {
        return Err(ImapError::Protocol("unexpected end of IMAP tokens".into()));
    };
    match b {
        b'(' => {
            cursor.next_byte();
            let list = parse_value_list(cursor, true)?;
            Ok(ImapValue::List(list))
        }
        b'"' => {
            cursor.next_byte();
            let mut s = Vec::new();
            let mut escaped = false;
            loop {
                let Some(ch) = cursor.next_byte() else {
                    return Err(ImapError::Protocol("unterminated quoted string".into()));
                };
                if escaped {
                    s.push(ch);
                    escaped = false;
                } else if ch == b'\\' {
                    escaped = true;
                } else if ch == b'"' {
                    break;
                } else {
                    s.push(ch);
                }
            }
            Ok(ImapValue::Quoted(String::from_utf8_lossy(&s).into_owned()))
        }
        _ => {
            // Atom (preserving `[...]` section specifiers like `BODY[HEADER.FIELDS (FROM TO)]<0.512>`).
            let mut atom = Vec::new();
            let mut bracket_depth = 0usize;
            while let Some(ch) = cursor.peek_byte() {
                if bracket_depth == 0 {
                    if ch == b' ' || ch == b'(' || ch == b')' {
                        break;
                    }
                    if ch == b'[' {
                        bracket_depth += 1;
                    }
                    atom.push(ch);
                    cursor.next_byte();
                } else {
                    if ch == b'[' {
                        bracket_depth += 1;
                    } else if ch == b']' {
                        bracket_depth -= 1;
                    }
                    atom.push(ch);
                    cursor.next_byte();
                }
            }
            let s = String::from_utf8_lossy(&atom).into_owned();
            if s.eq_ignore_ascii_case("NIL") {
                Ok(ImapValue::Nil)
            } else {
                Ok(ImapValue::Atom(s))
            }
        }
    }
}

/// Parsed IMAP client command.
#[derive(Debug, Clone)]
pub struct ClientCommand {
    pub tag: String,
    pub name: String,
    pub args: Vec<ImapValue>,
    pub raw: RawImapLine,
}

impl ClientCommand {
    pub fn parse(raw: RawImapLine) -> Result<Self> {
        let mut values = parse_imap_values(&raw)?;
        if values.len() < 2 {
            return Err(ImapError::Protocol(format!(
                "IMAP command missing tag or name: {}",
                raw.summary_for_log()
            )));
        }
        let tag = values
            .remove(0)
            .as_str()
            .ok_or_else(|| ImapError::Protocol("IMAP command tag must be an atom".into()))?
            .to_string();
        let name = values
            .remove(0)
            .as_str()
            .ok_or_else(|| ImapError::Protocol("IMAP command name must be an atom".into()))?
            .to_ascii_uppercase();
        Ok(Self {
            tag,
            name,
            args: values,
            raw,
        })
    }

    /// Returns `(uppercase_command_name, is_uid_prefixed, command_args)`.
    pub fn effective_command(&self) -> (&str, bool, &[ImapValue]) {
        if self.name == "UID" {
            if let Some(ImapValue::Atom(sub)) = self.args.first() {
                return (sub.as_str(), true, &self.args[1..]);
            }
        }
        (self.name.as_str(), false, &self.args)
    }
}

/// Status code on tagged or untagged `OK` / `NO` / `BAD` / `BYE` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Ok,
    No,
    Bad,
    Bye,
    Preauth,
}

/// Bracketed IMAP response code `[CODE ...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseCode {
    UidValidity(u32),
    UidNext(u32),
    Capability(Vec<String>),
    ReadOnly,
    ReadWrite,
    CopyUid {
        uidvalidity: u32,
        src_uids: String,
        dst_uids: String,
    },
    AppendUid {
        uidvalidity: u32,
        uid: u32,
    },
    TryCreate,
    Other(String),
}

/// Individual attribute inside `* <seq> FETCH (...)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchAttr {
    Uid(u32),
    Flags(Vec<String>),
    InternalDate(String),
    Rfc822Size(u64),
    Envelope(ImapValue),
    BodyStructure(ImapValue),
    Body(ImapValue),
    BodySection {
        section: String,
        origin: Option<u32>,
        data: Option<Vec<u8>>,
    },
    Other {
        name: String,
        value: ImapValue,
    },
}

/// Untagged IMAP server response variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UntaggedResponse {
    Capability(Vec<String>),
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    Flags(Vec<String>),
    List {
        flags: Vec<String>,
        delimiter: Option<String>,
        mailbox: String,
    },
    Lsub {
        flags: Vec<String>,
        delimiter: Option<String>,
        mailbox: String,
    },
    Status {
        mailbox: String,
        items: Vec<(String, u64)>,
    },
    Search(Vec<u32>),
    Fetch {
        seq: u32,
        items: Vec<FetchAttr>,
    },
    StatusResponse {
        kind: StatusKind,
        code: Option<ResponseCode>,
        text: String,
    },
    Other(Vec<ImapValue>),
}

/// Top-level parsed IMAP server response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerResponse {
    Continuation(String),
    Untagged(UntaggedResponse),
    Tagged {
        tag: String,
        kind: StatusKind,
        code: Option<ResponseCode>,
        text: String,
    },
}

/// Parses a raw server response line into a structured [`ServerResponse`].
pub fn parse_server_response(raw: &RawImapLine) -> Result<ServerResponse> {
    // Fast check for `+ ...` continuation before full tokenization.
    if let Some(RawPart::Text(first)) = raw.parts.first() {
        let s = String::from_utf8_lossy(first);
        if s == "+" || s.starts_with("+ ") {
            let rest = s.strip_prefix('+').unwrap_or("").trim().to_string();
            return Ok(ServerResponse::Continuation(rest));
        }
    }

    let values = parse_imap_values(raw)?;
    if values.is_empty() {
        return Err(ImapError::Protocol("empty IMAP server response".into()));
    }

    let first_str = values[0].as_str().unwrap_or("");
    if first_str == "*" {
        return Ok(ServerResponse::Untagged(parse_untagged(&values[1..], raw)?));
    }

    let tag = first_str.to_string();
    let kind_str = values
        .get(1)
        .and_then(|v| v.as_str())
        .ok_or_else(|| ImapError::Protocol("tagged response missing status".into()))?;
    let kind = parse_status_kind(kind_str)
        .ok_or_else(|| ImapError::Protocol(format!("unexpected tagged status '{kind_str}'")))?;
    let (code, text) = extract_code_and_text_from_raw(raw, 2);
    Ok(ServerResponse::Tagged {
        tag,
        kind,
        code,
        text,
    })
}

fn parse_status_kind(s: &str) -> Option<StatusKind> {
    if s.eq_ignore_ascii_case("OK") {
        Some(StatusKind::Ok)
    } else if s.eq_ignore_ascii_case("NO") {
        Some(StatusKind::No)
    } else if s.eq_ignore_ascii_case("BAD") {
        Some(StatusKind::Bad)
    } else if s.eq_ignore_ascii_case("BYE") {
        Some(StatusKind::Bye)
    } else if s.eq_ignore_ascii_case("PREAUTH") {
        Some(StatusKind::Preauth)
    } else {
        None
    }
}

fn parse_untagged(rest: &[ImapValue], raw: &RawImapLine) -> Result<UntaggedResponse> {
    if rest.is_empty() {
        return Ok(UntaggedResponse::Other(Vec::new()));
    }

    // Check `<num> EXISTS / RECENT / EXPUNGE / FETCH`
    if let Some(num) = rest[0].as_u32() {
        if let Some(kw) = rest.get(1).and_then(|v| v.as_str()) {
            if kw.eq_ignore_ascii_case("EXISTS") {
                return Ok(UntaggedResponse::Exists(num));
            }
            if kw.eq_ignore_ascii_case("RECENT") {
                return Ok(UntaggedResponse::Recent(num));
            }
            if kw.eq_ignore_ascii_case("EXPUNGE") {
                return Ok(UntaggedResponse::Expunge(num));
            }
            if kw.eq_ignore_ascii_case("FETCH") {
                let list = rest
                    .get(2)
                    .and_then(|v| v.as_list())
                    .ok_or_else(|| ImapError::Protocol("FETCH missing attribute list".into()))?;
                let items = parse_fetch_attrs(list)?;
                return Ok(UntaggedResponse::Fetch { seq: num, items });
            }
        }
    }

    let kw = rest[0].as_str().unwrap_or("");
    if let Some(kind) = parse_status_kind(kw) {
        let (code, text) = extract_code_and_text_from_raw(raw, 2);
        return Ok(UntaggedResponse::StatusResponse { kind, code, text });
    }

    if kw.eq_ignore_ascii_case("CAPABILITY") {
        let caps = rest[1..]
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        return Ok(UntaggedResponse::Capability(caps));
    }

    if kw.eq_ignore_ascii_case("FLAGS") {
        let flags = rest
            .get(1)
            .and_then(|v| v.as_list())
            .map(|l| {
                l.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        return Ok(UntaggedResponse::Flags(flags));
    }

    if kw.eq_ignore_ascii_case("SEARCH") || kw.eq_ignore_ascii_case("ESEARCH") {
        let uids = rest[1..].iter().filter_map(|v| v.as_u32()).collect();
        return Ok(UntaggedResponse::Search(uids));
    }

    if kw.eq_ignore_ascii_case("LIST") || kw.eq_ignore_ascii_case("LSUB") {
        let flags = rest
            .get(1)
            .and_then(|v| v.as_list())
            .map(|l| {
                l.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let delimiter = rest.get(2).and_then(|v| match v {
            ImapValue::Nil => None,
            _ => v.as_str().map(str::to_string),
        });
        let mailbox = rest
            .get(3)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        return if kw.eq_ignore_ascii_case("LIST") {
            Ok(UntaggedResponse::List {
                flags,
                delimiter,
                mailbox,
            })
        } else {
            Ok(UntaggedResponse::Lsub {
                flags,
                delimiter,
                mailbox,
            })
        };
    }

    if kw.eq_ignore_ascii_case("STATUS") {
        let mailbox = rest
            .get(1)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let mut items = Vec::new();
        if let Some(list) = rest.get(2).and_then(|v| v.as_list()) {
            let mut idx = 0;
            while idx + 1 < list.len() {
                if let (Some(k), Some(v)) = (list[idx].as_str(), list[idx + 1].as_u64()) {
                    items.push((k.to_ascii_uppercase(), v));
                }
                idx += 2;
            }
        }
        return Ok(UntaggedResponse::Status { mailbox, items });
    }

    Ok(UntaggedResponse::Other(rest.to_vec()))
}

fn parse_fetch_attrs(list: &[ImapValue]) -> Result<Vec<FetchAttr>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < list.len() {
        let name = list[i]
            .as_str()
            .ok_or_else(|| ImapError::Protocol("FETCH attribute name must be atom".into()))?;
        let upper = name.to_ascii_uppercase();
        let val = &list[i + 1];
        i += 2;

        if upper == "UID" {
            if let Some(uid) = val.as_u32() {
                out.push(FetchAttr::Uid(uid));
            }
        } else if upper == "FLAGS" {
            let flags = val
                .as_list()
                .map(|l| {
                    l.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            out.push(FetchAttr::Flags(flags));
        } else if upper == "INTERNALDATE" {
            out.push(FetchAttr::InternalDate(
                val.as_str().unwrap_or_default().to_string(),
            ));
        } else if upper == "RFC822.SIZE" {
            if let Some(sz) = val.as_u64() {
                out.push(FetchAttr::Rfc822Size(sz));
            }
        } else if upper == "ENVELOPE" {
            out.push(FetchAttr::Envelope(val.clone()));
        } else if upper == "BODYSTRUCTURE" {
            out.push(FetchAttr::BodyStructure(val.clone()));
        } else if upper == "BODY" {
            out.push(FetchAttr::Body(val.clone()));
        } else if upper.starts_with("BODY[")
            || upper == "RFC822"
            || upper == "RFC822.HEADER"
            || upper == "RFC822.TEXT"
        {
            let (section, origin) = parse_section_and_origin(name);
            let data = val.clone().into_bytes();
            out.push(FetchAttr::BodySection {
                section,
                origin,
                data,
            });
        } else {
            out.push(FetchAttr::Other {
                name: upper,
                value: val.clone(),
            });
        }
    }
    Ok(out)
}

fn parse_section_and_origin(token: &str) -> (String, Option<u32>) {
    if let Some(lt) = token.rfind('<') {
        if token.ends_with('>') && lt > token.rfind(']').unwrap_or(0) {
            let origin = token[lt + 1..token.len() - 1].parse::<u32>().ok();
            return (token[..lt].to_string(), origin);
        }
    }
    (token.to_string(), None)
}

fn extract_code_and_text_from_raw(
    raw: &RawImapLine,
    skip_tokens: usize,
) -> (Option<ResponseCode>, String) {
    let text_part = raw
        .parts
        .iter()
        .map(|p| match p {
            RawPart::Text(t) => String::from_utf8_lossy(t).into_owned(),
            RawPart::Literal(l) => format!("<{} bytes>", l.len()),
        })
        .collect::<Vec<_>>()
        .join("");

    // Skip `skip_tokens` whitespace-delimited tokens (`* OK` or `A001 OK`).
    let mut rest = text_part.trim();
    for _ in 0..skip_tokens {
        if let Some(idx) = rest.find(' ') {
            rest = rest[idx + 1..].trim_start();
        } else {
            rest = "";
            break;
        }
    }

    if rest.starts_with('[') {
        if let Some(end) = rest.find(']') {
            let code_str = &rest[1..end];
            let trailing = rest[end + 1..].trim_start().to_string();
            return (Some(parse_response_code(code_str)), trailing);
        }
    }
    (None, rest.to_string())
}

fn parse_response_code(code_str: &str) -> ResponseCode {
    let parts: Vec<&str> = code_str.split_whitespace().collect();
    if parts.is_empty() {
        return ResponseCode::Other(String::new());
    }
    let head = parts[0].to_ascii_uppercase();
    match head.as_str() {
        "UIDVALIDITY" => parts
            .get(1)
            .and_then(|s| s.parse::<u32>().ok())
            .map(ResponseCode::UidValidity)
            .unwrap_or_else(|| ResponseCode::Other(code_str.to_string())),
        "UIDNEXT" => parts
            .get(1)
            .and_then(|s| s.parse::<u32>().ok())
            .map(ResponseCode::UidNext)
            .unwrap_or_else(|| ResponseCode::Other(code_str.to_string())),
        "CAPABILITY" => {
            ResponseCode::Capability(parts[1..].iter().map(|s| (*s).to_string()).collect())
        }
        "READ-ONLY" => ResponseCode::ReadOnly,
        "READ-WRITE" => ResponseCode::ReadWrite,
        "TRYCREATE" => ResponseCode::TryCreate,
        "COPYUID" if parts.len() >= 4 => {
            if let Ok(uv) = parts[1].parse::<u32>() {
                ResponseCode::CopyUid {
                    uidvalidity: uv,
                    src_uids: parts[2].to_string(),
                    dst_uids: parts[3].to_string(),
                }
            } else {
                ResponseCode::Other(code_str.to_string())
            }
        }
        "APPENDUID" if parts.len() >= 3 => {
            if let (Ok(uv), Ok(uid)) = (parts[1].parse::<u32>(), parts[2].parse::<u32>()) {
                ResponseCode::AppendUid {
                    uidvalidity: uv,
                    uid,
                }
            } else {
                ResponseCode::Other(code_str.to_string())
            }
        }
        _ => ResponseCode::Other(code_str.to_string()),
    }
}

/// Serializes a `* <seq> FETCH (...)` response line with valid IMAP literals.
pub fn serialize_fetch_response(seq: u32, items: &[FetchAttr]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        match item {
            FetchAttr::Uid(uid) => {
                out.extend_from_slice(format!("UID {uid}").as_bytes());
            }
            FetchAttr::Flags(flags) => {
                out.extend_from_slice(b"FLAGS (");
                out.extend_from_slice(flags.join(" ").as_bytes());
                out.push(b')');
            }
            FetchAttr::InternalDate(dt) => {
                out.extend_from_slice(b"INTERNALDATE ");
                out.extend_from_slice(&format_imap_string(dt));
            }
            FetchAttr::Rfc822Size(sz) => {
                out.extend_from_slice(format!("RFC822.SIZE {sz}").as_bytes());
            }
            FetchAttr::Envelope(val) => {
                out.extend_from_slice(b"ENVELOPE ");
                val.write_wire(&mut out);
            }
            FetchAttr::BodyStructure(val) => {
                out.extend_from_slice(b"BODYSTRUCTURE ");
                val.write_wire(&mut out);
            }
            FetchAttr::Body(val) => {
                out.extend_from_slice(b"BODY ");
                val.write_wire(&mut out);
            }
            FetchAttr::BodySection {
                section,
                origin,
                data,
            } => {
                out.extend_from_slice(section.as_bytes());
                if let Some(off) = origin {
                    out.extend_from_slice(format!("<{off}>").as_bytes());
                }
                out.push(b' ');
                match data {
                    Some(bytes) => {
                        out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
                        out.extend_from_slice(bytes);
                    }
                    None => out.extend_from_slice(b"NIL"),
                }
            }
            FetchAttr::Other { name, value } => {
                out.extend_from_slice(name.as_bytes());
                out.push(b' ');
                value.write_wire(&mut out);
            }
        }
    }
    out.extend_from_slice(b")\r\n");
    out
}

/// Checks whether a UID/sequence set specification (e.g. `"1,3:5,10:*"`) contains `id`.
pub fn sequence_set_contains(spec: &str, id: u32, max_id: u32) -> bool {
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once(':') {
            let lo = parse_seq_num(a, max_id);
            let hi = parse_seq_num(b, max_id);
            let (min_v, max_v) = if lo <= hi { (lo, hi) } else { (hi, lo) };
            if id >= min_v && id <= max_v {
                return true;
            }
        } else if parse_seq_num(part, max_id) == id {
            return true;
        }
    }
    false
}

fn parse_seq_num(tok: &str, max_id: u32) -> u32 {
    if tok.trim() == "*" {
        max_id
    } else {
        tok.trim().parse::<u32>().unwrap_or(0)
    }
}

/// Formats sorted or unsorted UIDs into a compact RFC 3501 sequence set (`1:3,5,7:8`).
pub fn format_uid_set(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut sorted = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut end = sorted[0];
    for &u in &sorted[1..] {
        if u == end + 1 {
            end = u;
        } else {
            ranges.push(if start == end {
                start.to_string()
            } else {
                format!("{start}:{end}")
            });
            start = u;
            end = u;
        }
    }
    ranges.push(if start == end {
        start.to_string()
    } else {
        format!("{start}:{end}")
    });
    ranges.join(",")
}

/// Strips `CONDSTORE`, `QRESYNC`, `HIGHESTMODSEQ`, and unwanted auth caps from a capability list.
pub fn sanitize_capabilities(upstream_caps: &[String], allow_auth_plain: bool) -> Vec<String> {
    let mut out = Vec::new();
    let required = ["IMAP4rev1", "IDLE", "UIDPLUS", "MOVE", "LITERAL+"];
    for req in required {
        out.push(req.to_string());
    }
    if allow_auth_plain {
        out.push("AUTH=PLAIN".to_string());
    }
    for cap in upstream_caps {
        let up = cap.to_ascii_uppercase();
        if up == "CONDSTORE"
            || up == "QRESYNC"
            || up.starts_with("HIGHESTMODSEQ")
            || up.starts_with("AUTH=")
            || up == "STARTTLS"
            || up == "LOGINDISABLED"
            || up == "IMAP4REV1"
            || up == "IDLE"
            || up == "UIDPLUS"
            || up == "MOVE"
            || up == "LITERAL+"
        {
            continue;
        }
        if !out.iter().any(|c| c.eq_ignore_ascii_case(cap)) {
            out.push(cap.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn reads_client_command_with_synchronizing_and_plus_literals() {
        let wire = b"A1 LOGIN \"alice\" {6+}\r\nsecret\r\nA2 APPEND INBOX {5}\r\nhello\r\n";
        let mut reader = BufReader::new(&wire[..]);
        let mut cont_out = Vec::new();

        let cmd1 = read_client_command_line(&mut reader, Some(&mut cont_out))
            .await
            .unwrap()
            .unwrap();
        assert!(cont_out.is_empty(), "LITERAL+ must not emit continuation");
        let parsed1 = ClientCommand::parse(cmd1).unwrap();
        assert_eq!(parsed1.tag, "A1");
        assert_eq!(parsed1.name, "LOGIN");
        assert_eq!(parsed1.args[0].as_str(), Some("alice"));
        assert_eq!(parsed1.args[1].as_str(), Some("secret"));

        let cmd2 = read_client_command_line(&mut reader, Some(&mut cont_out))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&cont_out).starts_with("+ "),
            "synchronizing literal must emit continuation"
        );
        let parsed2 = ClientCommand::parse(cmd2).unwrap();
        assert_eq!(parsed2.name, "APPEND");
        assert_eq!(parsed2.args[1].as_str(), Some("hello"));
    }

    #[tokio::test]
    async fn parses_complex_fetch_and_status_responses() {
        let hdr = b"From: a@b.com\r\nSubject: Hi\r\n\r\n";
        let body = b"From: a@b.com\r\nSubject: Hi\r\n\r\nBody";
        let wire = format!(
            "* 1 FETCH (UID 42 FLAGS (\\Seen) RFC822.SIZE {} BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" 4 1) BODY[HEADER.FIELDS (FROM SUBJECT)] {{{}}}\r\n{} BODY[] {{{}}}\r\n{})\r\nA1 OK [UIDVALIDITY 99] Fetch done\r\n",
            body.len(),
            hdr.len(),
            std::str::from_utf8(hdr).unwrap(),
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let mut reader = BufReader::new(wire.as_bytes());
        let line1 = read_server_response_line(&mut reader)
            .await
            .unwrap()
            .unwrap();
        let resp1 = parse_server_response(&line1).unwrap();
        match resp1 {
            ServerResponse::Untagged(UntaggedResponse::Fetch { seq, items }) => {
                assert_eq!(seq, 1);
                assert!(items.contains(&FetchAttr::Uid(42)));
                assert!(items.contains(&FetchAttr::Rfc822Size(body.len() as u64)));
                assert!(items.iter().any(|it| matches!(
                    it,
                    FetchAttr::BodySection { section, data: Some(d), .. }
                    if section == "BODY[HEADER.FIELDS (FROM SUBJECT)]" && d.len() == hdr.len()
                )));
                assert!(items.iter().any(|it| matches!(
                    it,
                    FetchAttr::BodySection { section, data: Some(d), .. }
                    if section == "BODY[]" && d == body
                )));
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let line2 = read_server_response_line(&mut reader)
            .await
            .unwrap()
            .unwrap();
        let resp2 = parse_server_response(&line2).unwrap();
        assert!(matches!(
            resp2,
            ServerResponse::Tagged {
                kind: StatusKind::Ok,
                code: Some(ResponseCode::UidValidity(99)),
                ..
            }
        ));
    }

    #[test]
    fn sequence_set_and_cap_sanitization() {
        assert_eq!(format_uid_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
        assert!(sequence_set_contains("1,3:5,10:*", 4, 20));
        assert!(sequence_set_contains("1,3:5,10:*", 15, 20));
        assert!(!sequence_set_contains("1,3:5,10:*", 8, 20));

        let caps = sanitize_capabilities(
            &[
                "IMAP4rev1".into(),
                "CONDSTORE".into(),
                "QRESYNC".into(),
                "HIGHESTMODSEQ".into(),
                "NAMESPACE".into(),
            ],
            true,
        );
        assert!(!caps.iter().any(|c| c == "CONDSTORE" || c == "QRESYNC"));
        assert!(caps.iter().any(|c| c == "MOVE"));
        assert!(caps.iter().any(|c| c == "NAMESPACE"));
    }
}
