//! YAML as a JSON tree in which every number is the text from the file.
//!
//! An unquoted password such as `0123`, `0x1F` or `1e5` is a YAML number, and its value no
//! longer tells how it was written. The first pass finds the shape of the document, the second
//! one reads each number again as text.
use serde::de::{
    Deserialize, DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde_json::{Map, Value};
use serde_saphyr::options::NonFiniteFloatPolicy;
use std::fmt;

/// `None` for an invalid document.
pub(super) fn parse(input: &str) -> Option<Value> {
    // `12e456` is infinite as a number and still a valid REALITY short ID.
    let options =
        serde_saphyr::options! { non_finite_float_policy: NonFiniteFloatPolicy::PassThrough };
    let Shape(mut doc) = serde_saphyr::from_str_with_options(input, options).ok()?;
    serde_saphyr::with_deserializer_from_str(input, |yaml| Text(&mut doc).deserialize(yaml))
        .ok()?;
    Some(doc)
}

/// The document with a placeholder for each number. `Value` itself refuses numbers above 64 bits.
struct Shape(Value);

impl<'de> Deserialize<'de> for Shape {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Any;
        impl<'de> Visitor<'de> for Any {
            type Value = Shape;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a YAML value")
            }
            fn visit_unit<E: Error>(self) -> Result<Shape, E> {
                Ok(Shape(Value::Null))
            }
            fn visit_bool<E: Error>(self, value: bool) -> Result<Shape, E> {
                Ok(Shape(value.into()))
            }
            fn visit_str<E: Error>(self, value: &str) -> Result<Shape, E> {
                Ok(Shape(value.into()))
            }
            fn visit_i64<E: Error>(self, _: i64) -> Result<Shape, E> {
                Ok(Shape(0.into()))
            }
            fn visit_i128<E: Error>(self, _: i128) -> Result<Shape, E> {
                Ok(Shape(0.into()))
            }
            fn visit_u64<E: Error>(self, _: u64) -> Result<Shape, E> {
                Ok(Shape(0.into()))
            }
            fn visit_u128<E: Error>(self, _: u128) -> Result<Shape, E> {
                Ok(Shape(0.into()))
            }
            fn visit_f64<E: Error>(self, _: f64) -> Result<Shape, E> {
                Ok(Shape(0.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Shape, A::Error> {
                let mut list = Vec::new();
                while let Some(Shape(value)) = seq.next_element()? {
                    list.push(value);
                }
                Ok(Shape(list.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Shape, A::Error> {
                let mut fields = Map::new();
                while let Some((key, Shape(value))) = map.next_entry::<String, Shape>()? {
                    fields.insert(key, value);
                }
                Ok(Shape(fields.into()))
            }
        }
        deserializer.deserialize_any(Any)
    }
}

/// Replaces the placeholders with the text of the same document.
struct Text<'a>(&'a mut Value);

impl<'de> DeserializeSeed<'de> for Text<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        match self.0 {
            Value::Number(_) => *self.0 = String::deserialize(deserializer)?.into(),
            Value::Array(_) => deserializer.deserialize_seq(self)?,
            Value::Object(_) => deserializer.deserialize_map(self)?,
            _ => drop(IgnoredAny::deserialize(deserializer)?),
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for Text<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the same YAML value")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        for value in self.0.as_array_mut().into_iter().flatten() {
            seq.next_element_seed(Text(value))?;
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            match self.0.get_mut(&key) {
                Some(value) => map.next_value_seed(Text(value))?,
                None => drop(map.next_value::<IgnoredAny>()?),
            }
        }
        Ok(())
    }
}
