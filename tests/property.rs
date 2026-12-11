use docklet_driver_api::Value;
use docklet_ext_postgres::{
    decode_pg_bytea, decode_pg_text, decode_pg_trigger_type, is_read_sql, parse_pg_index_col,
    quote_ident, strip_check_condition, transaction_control,
};

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn range(&mut self, n: usize) -> usize { (self.next_u64() as usize) % n }
    fn pick<'a, T>(&mut self, s: &'a [T]) -> &'a T { &s[self.range(s.len())] }
}

#[test]
fn prop_pg_classifier_nested_comments_dollar_quotes_and_smuggling() {
    let mut rng = Rng(0x9057_0001);
    let prefixes = ["", "\u{FEFF}", "-- c\n", "/* a /* b */ c */ "];
    let dmls = ["DROP TABLE t", "DELETE FROM t", "INSERT INTO t VALUES (1)", "UPDATE t SET a = 1"];
    let tags = ["", "body", "tag_1", "fn"];
    for _ in 0..150 {
        let p = *rng.pick(&prefixes);
        let dml = *rng.pick(&dmls);
        let tag = *rng.pick(&tags);
        assert!(!is_read_sql(&format!("/* /* */ SELECT */ {dml}")));
        assert!(!is_read_sql(&format!("{p}SELECT 1; {dml}")));
        assert!(!is_read_sql(&format!("{p}WITH d AS ({dml} RETURNING *) SELECT * FROM d")));
        assert!(!is_read_sql(&format!("{p}EXPLAIN ANALYZE SELECT 1")));
        assert!(!is_read_sql(&format!("{p}EXPLAIN ANALYSE SELECT 1")));
        assert!(!is_read_sql(&format!("{p}SELECT * INTO tmp_t FROM users")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR UPDATE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR NO KEY UPDATE")));
        assert!(!is_read_sql(&format!("{p}SELECT * FROM users FOR SHARE")));
        // Strings (regular, E'...', and $tag$...$tag$) containing `; DROP TABLE` must remain Read.
        assert!(is_read_sql(&format!("{p}SELECT ${tag}${dml}; DROP TABLE x${tag}$")));
        assert!(is_read_sql(&format!("{p}SELECT E'a\\'b; {dml}'")));
        assert_eq!(transaction_control(&format!("{p}ROLLBACK\tTO\tsp1")), None);
        assert_eq!(transaction_control(&format!("{p}COMMIT; {dml}")), None);
        assert_eq!(transaction_control(&format!("{p}END TRANSACTION;")), Some("commit"));
        assert_eq!(transaction_control(&format!("{p}ROLLBACK WORK")), Some("rollback"));
    }
}

#[test]
fn prop_pg_bytea_hex_and_escape_exact_roundtrip() {
    let mut rng = Rng(0x9057_0002);
    for _ in 0..200 {
        let len = rng.range(256);
        let raw: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        // Hex format (both lower and upper case)
        let hex_lower: String = format!("\\x{}", raw.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let hex_upper: String = format!("\\x{}", raw.iter().map(|b| format!("{b:02X}")).collect::<String>());
        assert_eq!(decode_pg_bytea(&hex_lower), raw);
        assert_eq!(decode_pg_bytea(&hex_upper), raw);

        // Escape format (`\\` for backslash, `\ooo` octal for non-printable/high bytes)
        let mut esc = String::with_capacity(len * 4);
        for &b in &raw {
            if b == b'\\' { esc.push_str("\\\\"); }
            else if (0x20..=0x7e).contains(&b) { esc.push(b as char); }
            else { esc.push_str(&format!("\\{b:03o}")); }
        }
        assert_eq!(decode_pg_bytea(&esc), raw);
    }
}

#[test]
fn prop_pg_text_decoding_and_non_finite_floats() {
    let mut rng = Rng(0x9057_0003);
    assert_eq!(decode_pg_text(None, "int4"), Value::Null);
    assert_eq!(decode_pg_text(Some("t"), "bool"), Value::Bool(true));
    assert_eq!(decode_pg_text(Some("f"), "bool"), Value::Bool(false));
    for _ in 0..100 {
        let n = rng.next_u64() as i64;
        assert_eq!(decode_pg_text(Some(&n.to_string()), "int8"), Value::Int(n));
    }
    for s in ["NaN", "Infinity", "-Infinity"] {
        let v = decode_pg_text(Some(s), "float8");
        assert_eq!(v, Value::Text(s.into()));
    }
    assert_eq!(decode_pg_text(Some("\\xdeadbeef"), "bytea"), Value::Bytes(vec![0xde, 0xad, 0xbe, 0xef]));
}

#[test]
fn prop_pg_strip_check_condition_preserves_inner_parens() {
    let mut rng = Rng(0x9057_0004);
    let cols = ["a", "b", "price", "qty", "status"];
    for _ in 0..100 {
        let c1 = *rng.pick(&cols);
        let c2 = *rng.pick(&cols);
        let inner = format!("({c1} > 0) AND ({c2} < 100)");
        let def = format!("CHECK ({inner})");
        assert_eq!(strip_check_condition(&def), inner, "must preserve balanced inner parens");
        // Unwrapped compound expression must NOT lose outer parens of different subexpressions.
        assert_eq!(strip_check_condition(&inner), inner);
    }
}

#[test]
fn prop_pg_trigger_bitmask_index_parser_and_quote_ident() {
    // Exhaustive timing x non-empty event combinations on pg_trigger.tgtype
    let timings = [(2i16, "BEFORE"), (0i16, "AFTER"), (64i16, "INSTEAD OF")];
    for (t_bit, t_name) in timings {
        for mask in 1i16..16 {
            let mut tgtype = t_bit;
            let mut expected = Vec::new();
            if mask & 1 != 0 { tgtype |= 4; expected.push("INSERT"); }
            if mask & 2 != 0 { tgtype |= 16; expected.push("UPDATE"); }
            if mask & 4 != 0 { tgtype |= 8; expected.push("DELETE"); }
            if mask & 8 != 0 { tgtype |= 32; expected.push("TRUNCATE"); }
            let (got_t, got_e) = decode_pg_trigger_type(tgtype);
            assert_eq!(got_t, t_name);
            assert_eq!(got_e, expected.join(" OR "));
        }
    }

    // parse_pg_index_col handles DESC NULLS LAST, quoted identifiers with "", and expressions
    let c1 = parse_pg_index_col("\"weird\"\"col\" DESC NULLS LAST");
    assert_eq!((c1.name.as_str(), c1.descending, c1.expression), ("weird\"col", true, false));
    let c2 = parse_pg_index_col("lower(email) ASC NULLS FIRST");
    assert_eq!((c2.name.as_str(), c2.descending, c2.expression), ("lower(email)", false, true));
    let c3 = parse_pg_index_col("created_at DESC");
    assert_eq!((c3.name.as_str(), c3.descending, c3.expression), ("created_at", true, false));

    let mut rng = Rng(0x9057_0005);
    for _ in 0..100 {
        let raw: String = (0..1 + rng.range(16)).map(|_| *rng.pick(&['a', '"', ' ', 'Z', '_'])).collect();
        let q = quote_ident(&raw);
        assert!(q.starts_with('"') && q.ends_with('"'));
        assert_eq!(q[1..q.len() - 1].replace("\"\"", "\""), raw);
    }
}
