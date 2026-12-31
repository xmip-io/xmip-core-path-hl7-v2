#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads the content a Party sent: a length or offset that does not fit is \
                  refused, never a panic; a test indexes what it checked, and its panic is \
                  its failure"
    )
)]

//! The hl7-v2 path technology — a technology of `xmip-core-path`.
//!
//! [`Hl7v2Language`] is the [`PathLanguage`] `hl7-v2`: a field, component
//! or subcomponent of an HL7 v2 message in ER7, read for promote, route
//! and process and written for demote, a value read and written through
//! HL7's escaping.
//!
//! A path is HL7's own notation, every number from 1:
//! `SEG[#N]-FIELD[[REPETITION]][-COMPONENT[-SUBCOMPONENT]]` — `PID-5-2` is
//! the given name, `OBX#2-5` the value of the second `OBX`, `PID-3[2]-1`
//! the first component of the second identifier.
//!
//! A read walks the Stream's own text a segment at a time — the
//! Foundation's one segment walk, `message::segment`, given the encoding
//! characters by the contract technology's reader
//! (`xmip-core-contract-hl7-v2`, `er7::Message::walk`) — and cuts only the
//! field the path names, of the segment it names; past it the walk goes on
//! to the end, cutting nothing, so a malformed message is refused wherever
//! it is, in the reader's words. It never reads the message into a tree. A
//! write needs the whole message: it replaces one value in the reader's
//! fields and writes the message again, segments ended by CR as HL7 v2
//! ends them, a new Stream (ADR-0013).

use contract::{ContractError, ValidationIssue};
use hl7::er7::{Encoding, Message};
use path::{CompiledExpression, Content, Editable, Namespaces, PathLanguage, Rewriting};
use xcore::ScalarValue;

/// The language `hl7-v2`.
#[derive(Debug)]
pub struct Hl7v2Language;

impl PathLanguage for Hl7v2Language {
    fn language(&self) -> &'static str {
        "hl7-v2"
    }

    fn compile(
        &self,
        expression: &str,
        namespaces: &Namespaces,
    ) -> Result<Box<dyn CompiledExpression>, ContractError> {
        namespaces.unused_by(self.language())?;
        Ok(Box::new(Address::parse(expression)?))
    }
}

/// Where a path points: the field as numbered, `MSH-1` 1, and which
/// segment of its name and where in the field, from 0.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Address {
    segment: String,
    occurrence_at: usize,
    field: usize,
    repetition_at: usize,
    component_at: usize,
    subcomponent_at: usize,
}

impl Address {
    fn parse(expression: &str) -> Result<Self, ContractError> {
        let refuse = || {
            ContractError::new(format!(
                "{expression:?} is not SEG[#N]-FIELD[[REPETITION]][-COMPONENT[-SUBCOMPONENT]], \
                 counted from 1"
            ))
        };
        let number = |text: &str| text.trim().parse::<usize>().ok().filter(|n| *n > 0);
        let position = |text: &str| number(text)?.checked_sub(1);
        let mut parts = expression.trim().split('-');
        let head = parts.next().ok_or_else(refuse)?;
        let (segment, occurrence_at) = match head.split_once('#') {
            Some((segment, n)) => (segment, position(n).ok_or_else(refuse)?),
            None => (head, 0),
        };
        let field = parts.next().ok_or_else(refuse)?;
        let (field, repetition_at) = match field.split_once('[') {
            Some((field, rest)) => (
                field,
                rest.strip_suffix(']')
                    .and_then(position)
                    .ok_or_else(refuse)?,
            ),
            None => (field, 0),
        };
        let field = number(field).ok_or_else(refuse)?;
        let component_at = parts.next().map_or(Some(0), position).ok_or_else(refuse)?;
        let subcomponent_at = parts.next().map_or(Some(0), position).ok_or_else(refuse)?;
        let sound = segment.len() == 3 && segment.bytes().all(|b| b.is_ascii_alphanumeric());
        if parts.next().is_some() || !sound {
            return Err(refuse());
        }
        Ok(Self {
            segment: segment.to_string(),
            occurrence_at,
            field,
            repetition_at,
            component_at,
            subcomponent_at,
        })
    }
}

/// The one refusal of a text that is not an HL7 v2 message, in the
/// reader's words.
fn refused(issue: ValidationIssue) -> ContractError {
    let ValidationIssue { message, .. } = issue;
    ContractError::new(format!("not an HL7 v2 message: {message}"))
}

/// Where a value lies in a field: repetition, component, subcomponent, its
/// escapes read back.
fn value(encoding: Encoding, field: &str, address: &Address) -> Option<String> {
    let e = encoding;
    let repetition = field.split(e.repetition).nth(address.repetition_at)?;
    let component = repetition.split(e.component).nth(address.component_at)?;
    let sub = component
        .split(e.subcomponent)
        .nth(address.subcomponent_at)?;
    Some(e.unescape(sub).into_owned())
}

/// A message's segments, each its fields as written, `MSH-1` at index 1:
/// what a write edits.
struct Segments {
    encoding: Encoding,
    segments: Vec<Vec<String>>,
}

impl Segments {
    fn read(text: &str) -> Result<Self, ContractError> {
        let message = Message::parse(text).map_err(refused)?;
        Ok(Self {
            encoding: message.encoding,
            segments: message
                .segments
                .iter()
                .map(|fields| fields.iter().map(|field| (*field).to_string()).collect())
                .collect(),
        })
    }

    fn index(&self, address: &Address) -> Option<usize> {
        self.segments
            .iter()
            .enumerate()
            .filter(|(_, fields)| fields.first() == Some(&address.segment))
            .nth(address.occurrence_at)
            .map(|(at, _)| at)
    }

    /// The message written into one text, each segment ended by CR.
    fn written(&self) -> String {
        let separator = self.encoding.field;
        let mut text = String::new();
        for fields in &self.segments {
            let fields = if fields.first().is_some_and(|name| name == "MSH") {
                // MSH-1 is the separator itself, put back where it stands.
                text.push_str("MSH");
                text.push(separator);
                fields.get(2..).unwrap_or_default()
            } else {
                fields.as_slice()
            };
            for (at, field) in fields.iter().enumerate() {
                if at > 0 {
                    text.push(separator);
                }
                text.push_str(field);
            }
            text.push('\r');
        }
        text
    }
}

impl Editable for Segments {
    const MEDIA_TYPE: &'static str = "x-application/hl7-v2+er7";

    fn open(bytes: &[u8]) -> Result<Self, ContractError> {
        let text = std::str::from_utf8(bytes)
            .map_err(|error| ContractError::new(format!("not UTF-8 text: {error}")))?;
        Self::read(text)
    }

    fn into_bytes(self) -> Result<Vec<u8>, ContractError> {
        Ok(self.written().into_bytes())
    }
}

impl CompiledExpression for Address {
    /// Walk the whole message, cutting only the field this path names,
    /// never reading the message into a tree.
    fn read(&self, content: &Content<'_>) -> Result<Option<ScalarValue>, ContractError> {
        let (encoding, walk) = Message::walk(content.text()?).map_err(refused)?;
        let mut left = Some(self.occurrence_at);
        let mut found = None;
        for lying in walk {
            let lying = lying.map_err(refused)?;
            if lying.identifier() != self.segment {
                continue;
            }
            match left {
                Some(0) => {
                    found = lying
                        .field(self.field)
                        .and_then(|field| value(encoding, field, self));
                    left = None;
                }
                Some(more) => left = more.checked_sub(1),
                None => {}
            }
        }
        Ok(found
            .filter(|value| !value.is_empty())
            .map(|found| ScalarValue::Text(found.into())))
    }

    /// Replace one value. A segment the message does not hold is refused;
    /// a field, repetition, component or subcomponent past the end is
    /// added, padded with empty ones. `MSH-1` and `MSH-2`, the encoding
    /// characters, are not written.
    fn write(&self, rewriting: &mut Rewriting, value: ScalarValue) -> Result<(), ContractError> {
        if self.segment == "MSH" && self.field <= 2 {
            return Err(ContractError::new(
                "MSH-1 and MSH-2 are the encoding characters",
            ));
        }
        let written = match value {
            ScalarValue::Null => String::new(),
            other => other
                .text()
                .ok_or_else(|| ContractError::new("binary has no text form in HL7 v2"))?
                .into_owned(),
        };
        let segments = rewriting.form_mut::<Segments>()?;
        let e = segments.encoding;
        let missing = || ContractError::new(format!("the message holds no {}", self.segment));
        let at = segments.index(self).ok_or_else(missing)?;
        let fields = segments.segments.get_mut(at).ok_or_else(missing)?;
        while fields.len() <= self.field {
            fields.push(String::new());
        }
        let Some(field) = fields.get_mut(self.field) else {
            return Err(missing());
        };
        let escaped = e.escape(&written);
        let mut out =
            String::with_capacity(field.len().checked_add(escaped.len()).unwrap_or_default());
        let levels = [
            (e.repetition, self.repetition_at),
            (e.component, self.component_at),
            (e.subcomponent, self.subcomponent_at),
        ];
        replaced(&mut out, field, &levels, &escaped);
        *field = out;
        Ok(())
    }
}

/// `text` written onto `out` with the value at `levels` — each a separator
/// and a position counted from 0, cut level by level — replaced by
/// `value`, padded with empty parts where it is short.
fn replaced(out: &mut String, text: &str, levels: &[(char, usize)], value: &str) {
    let Some((&(separator, at), inner)) = levels.split_first() else {
        out.push_str(value);
        return;
    };
    let mut parts = text.split(separator);
    for index in 0..=at {
        if index > 0 {
            out.push(separator);
        }
        let part = parts.next().unwrap_or_default();
        if index == at {
            replaced(out, part, inner, value);
        } else {
            out.push_str(part);
        }
    }
    for part in parts {
        out.push(separator);
        out.push_str(part);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contract::fixture::stream;
    use xcore::XmipStreamId;

    const ADT: &str = "MSH|^~\\&|LAB|HOSP|EMR|CLINIC|20260908103000||ADT^A01|MSG0001|P|2.5\r\
PID|1||123456^^^HOSP^MR~654321^^^LAB^PI||DOE^JOHN||19800101|M\r\
OBX|1|ST|NOTE||first\rOBX|2|ST|NOTE||a \\F\\ b\r";

    fn read(path: &str) -> Option<ScalarValue> {
        read_from(path, ADT)
    }

    fn text(value: &str) -> ScalarValue {
        ScalarValue::Text(xcore::Word::given(value))
    }

    #[test]
    fn a_field_component_and_repetition_are_read_in_hl7_notation() {
        assert_eq!(read("MSH-9-2"), Some(text("A01")));
        assert_eq!(read("MSH-10"), Some(text("MSG0001")));
        assert_eq!(read("PID-5-2"), Some(text("JOHN")));
        assert_eq!(read("PID-3[2]-4"), Some(text("LAB")));
        assert_eq!(
            read("OBX#2-5"),
            Some(text("a | b")),
            "escaping is read back"
        );
        assert_eq!(read("PID-30"), None);
        for wrong in ["PID", "PID-0", "pid5", "PID-5-a", "PID-3[0]", "PID-1-1-1-1"] {
            assert!(
                Hl7v2Language.compile(wrong, &Namespaces::new()).is_err(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_value_is_written_escaped_into_a_new_stream() {
        let mut rewriting = Rewriting::of(&stream(ADT), XmipStreamId::new(2));
        let mut write = |path: &str, value: &str| {
            Hl7v2Language
                .compile(path, &Namespaces::new())
                .and_then(|compiled| {
                    compiled.write(&mut rewriting, ScalarValue::Text(xcore::Word::given(value)))
                })
        };
        write("PID-5-2", "JANE").expect("the path should write");
        write("OBX-5", "x^y").expect("the value should be written escaped");
        write("PID-12-2", "late").expect("a write past the end should be padded");
        assert!(write("MSH-2", "x").is_err());
        assert!(write("ZZZ-1", "x").is_err());
        let written = rewriting.finish().expect("the rewriting should finish");
        let text = String::from_utf8_lossy(written.load().expect("the new Stream should be held"));
        assert!(text.starts_with("MSH|^~\\&|LAB|"), "{text}");
        assert!(text.contains("|DOE^JANE|"), "{text}");
        assert!(text.contains("OBX|1|ST|NOTE||x\\S\\y\r"), "{text}");
        assert!(text.contains("|M||||^late\r"), "{text}");
    }

    /// Why `path` cannot be read from `text`, in the reader's words.
    fn refusal(path: &str, text: &str) -> Option<String> {
        let stream = stream(text);
        Hl7v2Language
            .compile(path, &Namespaces::new())
            .expect("the path should compile")
            .read(&Content::of(&stream))
            .expect_err("the path should be refused")
            .message
            .strip_prefix("not an HL7 v2 message: ")
            .map(str::to_string)
    }

    #[test]
    fn a_malformed_message_is_refused_in_the_reader_s_words_wherever_it_is_malformed() {
        // The head is refused in the shape's words, as the shape reads it.
        let head = Some("no MSH at the head".to_string());
        assert_eq!(refusal("MSH-9", "<xml/>"), head);
        let repeated = "an MSH with an encoding character that is its field separator";
        assert_eq!(refusal("MSH-9", "MSH|^~|&|A\r"), Some(repeated.to_string()));
        // A read walks on past its answer to the end, so what is malformed
        // after it is refused too, as the whole message read was.
        let bad = format!("{ADT}BAD SEGMENT|x\r");
        let said = Some("\"BAD SEGMENT\" is not a segment identifier".to_string());
        for path in ["MSH-9-2", "PID-5-2", "OBX#2-5", "ZZZ-1"] {
            assert_eq!(refusal(path, &bad), said, "{path}");
        }
        let bare = Some("an MSH segment lacks its separator".to_string());
        assert_eq!(refusal("MSH-9", &format!("{ADT}MSH\r")), bare);
    }

    #[test]
    fn every_path_reads_by_the_walk_what_the_whole_message_holds() {
        let tree = Segments::read(ADT).expect("the message should read");
        for (at, fields) in tree.segments.iter().enumerate() {
            let id = &fields[0];
            let before = tree.segments[..at].iter().filter(|s| &s[0] == id).count();
            for field in 1..=fields.len() {
                for (repetition, component) in [(1, 1), (1, 2), (2, 1), (1, 9)] {
                    let path = format!("{id}#{}-{field}[{repetition}]-{component}", before + 1);
                    let address = Address::parse(&path).expect("the path should be an address");
                    let expected = fields
                        .get(field)
                        .and_then(|held| value(tree.encoding, held, &address))
                        .filter(|value| !value.is_empty())
                        .map(|found| ScalarValue::Text(found.into()));
                    assert_eq!(read_from(&path, ADT), expected, "{path}");
                }
            }
        }
    }

    fn read_from(path: &str, text: &str) -> Option<ScalarValue> {
        let stream = stream(text);
        Hl7v2Language
            .compile(path, &Namespaces::new())
            .expect("the path should compile")
            .read(&Content::of(&stream))
            .expect("the path should read")
    }
}
