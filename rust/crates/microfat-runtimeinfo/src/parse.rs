//! Strict, side-effect-free parsers matching Go `runtimeinfo/parse.go`.

use std::ffi::OsString;

use microfat_stub_core::sha256::{decode_hex_digest, encode_hex_lower};

use crate::{Field, Status};

pub fn text_field<F>(lookup: &F, key: &'static str) -> Field<String>
where
    F: Fn(&str) -> Option<String>,
{
    text_field_os(&|k| lookup(k).map(OsString::from), key)
}

pub(crate) fn text_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
) -> Field<String> {
    match lookup(key) {
        Some(os) => match os.into_string() {
            Ok(raw) => Field {
                value: Some(raw.clone()),
                raw: Some(raw),
                status: Status::Present,
                source: key,
            },
            Err(_) => Field {
                value: None,
                raw: None,
                status: Status::Invalid,
                source: key,
            },
        },
        None => Field {
            value: None,
            raw: None,
            status: Status::Missing,
            source: key,
        },
    }
}

pub fn enum_field<F>(lookup: &F, key: &'static str, supported: &[&str]) -> Field<String>
where
    F: Fn(&str) -> Option<String>,
{
    enum_field_os(&|k| lookup(k).map(OsString::from), key, supported)
}

pub(crate) fn enum_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
    supported: &[&str],
) -> Field<String> {
    let mut field = text_field_os(lookup, key);
    if field.status != Status::Present {
        return field;
    }
    if field
        .raw
        .as_deref()
        .is_some_and(|raw| supported.contains(&raw))
    {
        return field;
    }
    field.value = None;
    field.status = Status::Unsupported;
    field
}

pub fn digest_field<F>(lookup: &F, key: &'static str) -> Field<String>
where
    F: Fn(&str) -> Option<String>,
{
    digest_field_os(&|k| lookup(k).map(OsString::from), key)
}

pub(crate) fn digest_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
) -> Field<String> {
    let mut field = text_field_os(lookup, key);
    if field.status != Status::Present {
        return field;
    }
    match field
        .raw
        .as_deref()
        .and_then(|s| decode_hex_digest(s.as_bytes()))
    {
        Some(bytes) => {
            let lower = encode_hex_lower(&bytes);
            field.value = Some(lower.into_iter().map(char::from).collect());
            field
        }
        None => {
            field.value = None;
            field.status = Status::Invalid;
            field
        }
    }
}

pub fn integer_field<F>(lookup: &F, key: &'static str, minimum: i64) -> Field<i64>
where
    F: Fn(&str) -> Option<String>,
{
    integer_field_os(&|k| lookup(k).map(OsString::from), key, minimum)
}

pub(crate) fn integer_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
    minimum: i64,
) -> Field<i64> {
    let Some(os) = lookup(key) else {
        return Field {
            value: None,
            raw: None,
            status: Status::Missing,
            source: key,
        };
    };
    let Ok(raw) = os.into_string() else {
        return Field {
            value: None,
            raw: None,
            status: Status::Invalid,
            source: key,
        };
    };
    if is_decimal_digits(&raw) {
        if let Ok(val) = raw.parse::<i64>() {
            if val >= minimum {
                return Field {
                    value: Some(val),
                    raw: Some(raw),
                    status: Status::Present,
                    source: key,
                };
            }
        }
    }
    Field {
        value: None,
        raw: Some(raw),
        status: Status::Invalid,
        source: key,
    }
}

pub fn gc_field<F>(lookup: &F, key: &'static str) -> Field<i64>
where
    F: Fn(&str) -> Option<String>,
{
    gc_field_os(&|k| lookup(k).map(OsString::from), key)
}

pub(crate) fn gc_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
) -> Field<i64> {
    let mut field = integer_field_os(lookup, key, 0);
    if field.raw.as_deref() == Some("off") {
        field.value = Some(-1);
        field.status = Status::Present;
    }
    field
}

pub fn quota_field<F>(lookup: &F, key: &'static str) -> Field<f64>
where
    F: Fn(&str) -> Option<String>,
{
    quota_field_os(&|k| lookup(k).map(OsString::from), key)
}

pub(crate) fn quota_field_os(
    lookup: &dyn Fn(&str) -> Option<OsString>,
    key: &'static str,
) -> Field<f64> {
    let Some(os) = lookup(key) else {
        return Field {
            value: None,
            raw: None,
            status: Status::Missing,
            source: key,
        };
    };
    let Ok(raw) = os.into_string() else {
        return Field {
            value: None,
            raw: None,
            status: Status::Invalid,
            source: key,
        };
    };
    let valid_syntax = match raw.split_once('.') {
        Some((whole, frac)) => is_decimal_digits(whole) && is_decimal_digits(frac),
        None => is_decimal_digits(&raw),
    };
    if valid_syntax {
        if let Ok(val) = raw.parse::<f64>() {
            if val.is_finite() {
                return Field {
                    value: Some(val),
                    raw: Some(raw),
                    status: Status::Present,
                    source: key,
                };
            }
        }
    }
    Field {
        value: None,
        raw: Some(raw),
        status: Status::Invalid,
        source: key,
    }
}

#[inline]
pub fn is_decimal_digits(raw: &str) -> bool {
    !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single(val: Option<&'static str>) -> impl Fn(&str) -> Option<String> {
        move |_| val.map(str::to_string)
    }

    #[test]
    fn parses_integers_with_strict_ascii_digits() {
        assert_eq!(integer_field(&single(None), "K", 0).status, Status::Missing);
        assert_eq!(integer_field(&single(Some("42")), "K", 1).value, Some(42));
        for bad in [
            "",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1e3",
            "0",
            "99999999999999999999999",
        ] {
            let f = integer_field(&single(Some(bad)), "K", 1);
            assert_eq!(f.status, Status::Invalid, "input={bad:?}");
            assert_eq!(f.value, None);
            assert_eq!(f.raw.as_deref(), Some(bad));
        }
    }

    #[test]
    fn parses_gc_field_and_off_sentinel() {
        assert_eq!(gc_field(&single(None), "G").status, Status::Missing);
        assert_eq!(gc_field(&single(Some("0")), "G").value, Some(0));
        assert_eq!(gc_field(&single(Some("off")), "G").value, Some(-1));
        assert_eq!(gc_field(&single(Some("off")), "G").status, Status::Present);
        assert_eq!(gc_field(&single(Some("100")), "G").value, Some(100));
        assert_eq!(gc_field(&single(Some("OFF")), "G").status, Status::Invalid);
    }

    #[test]
    fn parses_text_and_quota_field_edge_cases() {
        let present = text_field(&single(Some("demo")), "T");
        assert_eq!(present.status, Status::Present);
        assert_eq!(present.value.as_deref(), Some("demo"));
        assert_eq!(text_field(&single(None), "T").status, Status::Missing);
        assert_eq!(
            enum_field(&single(None), "E", &["ok"]).status,
            Status::Missing
        );
        assert_eq!(quota_field(&single(None), "C").status, Status::Missing);
        assert_eq!(quota_field(&single(Some("0.00")), "C").value, Some(0.0));
        assert_eq!(quota_field(&single(Some("3")), "C").value, Some(3.0));
        assert_eq!(quota_field(&single(Some("1.75")), "C").value, Some(1.75));
        let overflow = "9".repeat(400);
        assert_eq!(
            quota_field(&|_| Some(overflow.clone()), "C").status,
            Status::Invalid
        );
        for bad in ["", ".5", "1.", "1.2.3", "-1.0", "NaN", "inf", "1e2"] {
            assert_eq!(
                quota_field(&single(Some(bad)), "C").status,
                Status::Invalid,
                "input={bad:?}"
            );
        }
    }

    #[test]
    fn parses_digest_field_case_insensitively() {
        assert_eq!(digest_field(&single(None), "H").status, Status::Missing);
        let ok = digest_field(&single(Some("0A1B")), "H");
        assert_eq!(ok.status, Status::Invalid);
        let full = "0a1b".repeat(16);
        let upper = full.to_uppercase();
        let valid = digest_field(&|_| Some(upper.clone()), "H");
        assert_eq!(valid.status, Status::Present);
        assert_eq!(valid.value.as_deref(), Some(full.as_str()));
        assert_eq!(
            enum_field(&single(Some("ok")), "E", &["ok"]).status,
            Status::Present
        );
        assert_eq!(
            enum_field(&single(Some("bad")), "E", &["ok"]).status,
            Status::Unsupported
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_env_values_report_status_invalid_with_none_raw_across_helpers() {
        use std::os::unix::ffi::OsStringExt;
        let bad = |_: &str| Some(OsString::from_vec(vec![0xff, 0xfe]));

        let tf = text_field_os(&bad, "T");
        assert_eq!(tf.status, Status::Invalid);
        assert_eq!(tf.value, None);
        assert_eq!(tf.raw, None);

        let ef = enum_field_os(&bad, "E", &["memfd"]);
        assert_eq!(ef.status, Status::Invalid);
        assert_eq!(ef.value, None);
        assert_eq!(ef.raw, None);

        let df = digest_field_os(&bad, "D");
        assert_eq!(df.status, Status::Invalid);
        assert_eq!(df.value, None);
        assert_eq!(df.raw, None);

        let intf = integer_field_os(&bad, "I", 0);
        assert_eq!(intf.status, Status::Invalid);
        assert_eq!(intf.value, None);
        assert_eq!(intf.raw, None);

        let gcf = gc_field_os(&bad, "G");
        assert_eq!(gcf.status, Status::Invalid);
        assert_eq!(gcf.value, None);
        assert_eq!(gcf.raw, None);

        let qf = quota_field_os(&bad, "Q");
        assert_eq!(qf.status, Status::Invalid);
        assert_eq!(qf.value, None);
        assert_eq!(qf.raw, None);
    }
}
