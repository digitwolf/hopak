//! The policy text (DESIGN.md section 8.1): what parses, what each form means as a value, and what every
//! kind of fault is reported as, with its line and its key.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::panic_in_result_fn,
    reason = "workspace member integration test"
)]

mod common;

use std::error::Error;

use hopak_policy::{
    Fault, IcmpMessage, Kind, Place, Policy, PolicyError, PortError, PortRange, PortSpec, Ports, Position,
    Selector, SelectorError, TargetError, TestTarget, ValueKind,
};
use hopak_proto::SyntaxError;
use proptest::prelude::*;

use common::{DESIGN_EXAMPLE, EVERY_FORM, damaged};

type TestResult = Result<(), Box<dyn Error>>;

const FIRST_RULE: Place = Place::Allow { index: 0 };
const FIRST_TEST: Place = Place::Test { index: 0 };

fn range(first: u16, last: u16) -> PortRange {
    PortRange::new(first, last).expect("a test range")
}

fn ports(entries: &[&str]) -> Ports {
    let specs = entries.iter().map(|entry| entry.parse::<PortSpec>());
    specs.collect::<Result<_, _>>().expect("test ports")
}

/// The line, the table and the fault of a text that is TOML and no policy.
fn invalid(text: &str) -> (usize, Place, Fault) {
    match Policy::parse(text) {
        Err(PolicyError::Invalid { line, place, fault }) => (line, place, fault),
        other => panic!("{other:?}\n{text}"),
    }
}

/// A policy with one rule whose three lists are given as TOML, each on a line of its own: `src` on line 3,
/// `dst` on line 4 and `ports` on line 5.
fn rule(src: &str, dst: &str, ports: &str) -> String {
    format!("version = 1\n[[allow]]\nsrc = {src}\ndst = {dst}\nports = {ports}\n")
}

/// A policy with one test: `src` on line 3 and `allow` on line 4.
fn test(src: &str, allow: &str) -> String {
    format!("version = 1\n[[test]]\nsrc = {src}\nallow = {allow}\n")
}

// What parses --------------------------------------------------------------------------------------------

#[test]
fn the_example_the_tests_read_is_the_example_of_the_design_document() {
    // DESIGN.md is the specification. The tests and the fuzz corpus read a copy of its example, and
    // `Policy::INIT` is that example's two rules: this is what ties the copy to the document, byte for byte.
    let design = include_str!("../../../DESIGN.md");
    let (_, section) = design
        .split_once("\n### 8.1 Model\n")
        .expect("DESIGN.md has section 8.1");
    let (_, block) = section
        .split_once("```toml\n")
        .expect("section 8.1 opens with the example");
    let (example, _) = block.split_once("```").expect("the example ends");
    assert_eq!(example, DESIGN_EXAMPLE);
    let rules_only = example.split_once("[[test]]").expect("the example has a test").0;
    assert_eq!(rules_only.trim_end(), Policy::INIT.trim_end());
}

#[test]
fn the_example_of_the_design_parses_into_two_rules_and_one_test() -> TestResult {
    let policy = Policy::parse(DESIGN_EXAMPLE)?;
    let [nodes, spokes] = policy.rules() else {
        panic!("{policy:?}");
    };
    assert_eq!(nodes.src().collect::<Vec<_>>(), [&Selector::Kind(Kind::Node)]);
    assert_eq!(nodes.dst().collect::<Vec<_>>(), [&Selector::Any]);
    assert_eq!(nodes.ports(), [PortSpec::Any]);
    assert_eq!(spokes.src().collect::<Vec<_>>(), [&Selector::Kind(Kind::Spoke)]);
    assert_eq!(spokes.dst().collect::<Vec<_>>(), [&Selector::Any]);
    assert_eq!(spokes.ports(), [PortSpec::Any]);
    assert_eq!((nodes.line(), spokes.line()), (3, 8));

    let [case] = policy.tests() else {
        panic!("{policy:?}");
    };
    assert_eq!((case.line(), case.src().as_str()), (13, "phone-stock"));
    let allow: Vec<String> = case.allow().map(ToString::to_string).collect();
    assert_eq!(allow, ["box2:tcp/22"]);
    assert_eq!(case.deny().len(), 0);
    Ok(())
}

#[test]
fn the_policy_of_init_is_the_two_rules_of_the_design_example() -> TestResult {
    let init = Policy::parse(Policy::INIT)?;
    assert_eq!(init.rules(), Policy::parse(DESIGN_EXAMPLE)?.rules());
    assert_eq!(init.tests(), []);
    assert_eq!(Policy::INIT.parse::<Policy>()?, init);
    Ok(())
}

#[test]
fn a_policy_with_a_version_and_nothing_else_has_no_rule() -> TestResult {
    let policy = Policy::parse("version = 1\n")?;
    assert_eq!(policy.rules(), []);
    assert_eq!(policy.tests(), []);
    // Empty arrays of tables are the same policy.
    assert_eq!(Policy::parse("version = 1\nallow = []\ntest = []\n")?, policy);
    Ok(())
}

#[test]
fn every_selector_form_parses_and_is_written_back_as_it_was() -> TestResult {
    let forms = [
        ("*", Selector::Any),
        ("box2", Selector::Name("box2".parse()?)),
        ("phone-stock", Selector::Name("phone-stock".parse()?)),
        ("tag:server", Selector::Tag("server".parse()?)),
        ("kind:node", Selector::Kind(Kind::Node)),
        ("kind:spoke", Selector::Kind(Kind::Spoke)),
        // The words of the language are names where a name stands: only the colon makes a form.
        ("tag", Selector::Name("tag".parse()?)),
        ("kind", Selector::Name("kind".parse()?)),
        ("node", Selector::Name("node".parse()?)),
        ("tag:kind", Selector::Tag("kind".parse()?)),
    ];
    for (text, selector) in forms {
        assert_eq!(text.parse::<Selector>()?, selector, "{text}");
        assert_eq!(selector.to_string(), text);
    }
    Ok(())
}

#[test]
fn every_ports_form_parses_and_is_written_back_as_it_was() -> TestResult {
    let forms = [
        ("*", PortSpec::Any),
        ("icmp", PortSpec::Icmp),
        ("tcp/22", PortSpec::Tcp(range(22, 22))),
        ("udp/53", PortSpec::Udp(range(53, 53))),
        ("tcp/8000-8100", PortSpec::Tcp(range(8000, 8100))),
        ("udp/60000-61000", PortSpec::Udp(range(60_000, 61_000))),
        ("tcp/1", PortSpec::Tcp(range(1, 1))),
        ("udp/65535", PortSpec::Udp(range(65_535, 65_535))),
        ("tcp/1-65535", PortSpec::Tcp(PortRange::ALL)),
    ];
    for (text, spec) in forms {
        assert_eq!(text.parse::<PortSpec>()?, spec, "{text}");
        assert_eq!(spec.to_string(), text);
    }
    // A range of one port is that port.
    assert_eq!("tcp/22-22".parse::<PortSpec>()?, PortSpec::Tcp(range(22, 22)));
    Ok(())
}

#[test]
fn the_lists_of_a_rule_keep_the_order_of_the_text() -> TestResult {
    let text = rule(
        "[\n  \"phone-stock\",\n  \"tag:mobile\",\n]",
        "[\"box2\", \"nas\"]",
        "[\"icmp\", \"tcp/22\", \"udp/60000-61000\"]",
    );
    let policy = Policy::parse(&text)?;
    let [rule] = policy.rules() else {
        panic!("{policy:?}");
    };
    let src: Vec<String> = rule.src().map(ToString::to_string).collect();
    let dst: Vec<String> = rule.dst().map(ToString::to_string).collect();
    let listed: Vec<String> = rule.ports().iter().map(ToString::to_string).collect();
    assert_eq!(src, ["phone-stock", "tag:mobile"]);
    assert_eq!(dst, ["box2", "nas"]);
    assert_eq!(listed, ["icmp", "tcp/22", "udp/60000-61000"]);
    Ok(())
}

#[test]
fn inline_tables_are_the_same_policy_as_table_headers() -> TestResult {
    let inline = concat!(
        "version = 1\n",
        "allow = [{ src = [\"kind:node\"], dst = [\"*\"], ports = [\"*\"] }]\n",
        "test = [{ src = \"phone-stock\", deny = [\"box2:udp/53\"] }]\n",
    );
    let policy = Policy::parse(inline)?;
    let headers = Policy::parse(&rule("[\"kind:node\"]", "[\"*\"]", "[\"*\"]"))?;
    let (inline_rule, header_rule) = (&policy.rules()[0], &headers.rules()[0]);
    assert_eq!(
        inline_rule.src().collect::<Vec<_>>(),
        header_rule.src().collect::<Vec<_>>()
    );
    assert_eq!(inline_rule.ports(), header_rule.ports());
    let case = &policy.tests()[0];
    assert_eq!(case.allow().len(), 0);
    let deny: Vec<&TestTarget> = case.deny().collect();
    assert_eq!(deny.len(), 1);
    assert_eq!(
        (deny[0].dst().as_str(), deny[0].ports()),
        ("box2", PortSpec::Udp(range(53, 53)))
    );
    Ok(())
}

#[test]
fn the_text_is_read_as_toml_1_1() -> TestResult {
    // DESIGN.md section 8.1 names the version of TOML, because a text that two releases read differently
    // would be two policies. An inline table over several lines with a comma after its last key, and the
    // escape `\x2A`, are TOML 1.1 and no TOML 1.0. A parser that refuses them, or one that reads forms of a
    // later TOML, changes the policy language: that is a decision for the design, not for a dependency.
    let text = concat!(
        "version = 1\n",
        "allow = [{\n",
        "  src = [\"hub\"],\n",
        "  dst = [\"\\x2A\"],\n",
        "  ports = [\"tcp/22\"],\n",
        "}]\n",
    );
    let policy = Policy::parse(text)?;
    let [rule] = policy.rules() else {
        panic!("{policy:?}");
    };
    assert_eq!(rule.line(), 2);
    assert_eq!(rule.dst().collect::<Vec<_>>(), [&Selector::Any]);
    assert_eq!(rule.ports(), [PortSpec::Tcp(range(22, 22))]);
    Ok(())
}

#[test]
fn a_test_takes_allow_and_deny_with_every_ports_form() -> TestResult {
    let text = concat!(
        "version = 1\n",
        "[[test]]\n",
        "src = \"laptop\"\n",
        "allow = [\"box2:*\", \"nas:icmp\"]\n",
        "deny = [\"hub:tcp/1-1023\"]\n",
    );
    let policy = Policy::parse(text)?;
    let case = &policy.tests()[0];
    let allow: Vec<String> = case.allow().map(ToString::to_string).collect();
    let deny: Vec<String> = case.deny().map(ToString::to_string).collect();
    assert_eq!(allow, ["box2:*", "nas:icmp"]);
    assert_eq!(deny, ["hub:tcp/1-1023"]);
    assert_eq!("box2:tcp/22".parse::<TestTarget>()?.to_string(), "box2:tcp/22");
    Ok(())
}

// Port sets ----------------------------------------------------------------------------------------------

#[test]
fn a_port_set_has_one_form_whatever_the_order_and_overlap_of_its_entries() {
    let set = ports(&["udp/53", "tcp/80-90", "tcp/22", "icmp", "tcp/85-100", "tcp/23"]);
    assert_eq!(set, ports(&["icmp", "tcp/22-23", "tcp/80-100", "udp/53"]));
    assert_eq!(set.to_string(), "icmp, tcp/22-23, tcp/80-100, udp/53");
    assert_eq!(format!("{set:?}"), "Ports(icmp, tcp/22-23, tcp/80-100, udp/53)");
    assert!(set.icmp() && !set.is_all() && !set.is_empty(), "{set}");
    assert_eq!(set.tcp(), [range(22, 23), range(80, 100)]);
    assert_eq!(set.udp(), [range(53, 53)]);
    let specs: Vec<String> = set.specs().map(|spec| spec.to_string()).collect();
    assert_eq!(specs, ["icmp", "tcp/22-23", "tcp/80-100", "udp/53"]);
}

#[test]
fn the_star_is_icmp_and_every_tcp_and_udp_port() {
    let all = Ports::from(PortSpec::Any);
    assert_eq!(all, Ports::all());
    assert!(all.is_all() && all.icmp(), "{all}");
    assert_eq!(all.tcp(), [PortRange::ALL]);
    assert_eq!(all.udp(), [PortRange::ALL]);
    assert_eq!(all.to_string(), "*");
    assert_eq!(all.specs().collect::<Vec<_>>(), [PortSpec::Any]);
    // The three parts together are the star, and the star with more is the star.
    assert_eq!(ports(&["icmp", "tcp/1-65535", "udp/1-65535"]), all);
    assert_eq!(ports(&["tcp/22", "*", "udp/53"]), all);
    // Two of the three are not, whichever one is missing or short of a port.
    let no_icmp = ports(&["tcp/1-65535", "udp/1-65535"]);
    assert!(!no_icmp.is_all() && !no_icmp.covers(PortSpec::Any), "{no_icmp}");
    assert_eq!(no_icmp.to_string(), "tcp/1-65535, udp/1-65535");
    for short in [
        ports(&["icmp", "udp/1-65535"]),
        ports(&["icmp", "tcp/1-65535"]),
        ports(&["icmp", "tcp/2-65535", "udp/1-65535"]),
        ports(&["icmp", "tcp/1-65535", "udp/1-65534"]),
        ports(&["icmp", "tcp/22", "udp/53"]),
    ] {
        assert!(!short.is_all() && !short.covers(PortSpec::Any), "{short}");
        assert_ne!(short.to_string(), "*");
    }
}

#[test]
fn icmp_lets_echo_requests_start_a_flow_and_nothing_else() {
    // DESIGN.md section 8.1: ICMP type 8 on IPv4 and ICMPv6 type 128 on IPv6, and no other message.
    assert_eq!(IcmpMessage::ALL, [IcmpMessage::EchoRequest]);
    assert_eq!(
        (
            IcmpMessage::EchoRequest.v4_type(),
            IcmpMessage::EchoRequest.v6_type()
        ),
        (8, 128)
    );
    for allowed in [ports(&["icmp"]), ports(&["*"]), ports(&["icmp", "tcp/22"])] {
        assert_eq!(allowed.icmp_messages(), [IcmpMessage::EchoRequest], "{allowed}");
    }
    for denied in [Ports::none(), ports(&["tcp/1-65535", "udp/1-65535"])] {
        assert_eq!(denied.icmp_messages(), [], "{denied}");
    }
}

#[test]
fn the_empty_set_allows_nothing_and_says_so() {
    let none = Ports::none();
    assert!(none.is_empty() && !none.icmp() && !none.is_all(), "{none}");
    assert_eq!(none.tcp(), []);
    assert_eq!(none.udp(), []);
    assert_eq!(none.to_string(), "nothing");
    assert_eq!(none.specs().count(), 0);
    assert_eq!(none, Ports::default());
    for spec in ["*", "icmp", "tcp/22", "udp/1-65535"] {
        assert!(!none.covers(spec.parse().expect("a test spec")), "{spec}");
    }
}

#[test]
fn covers_asks_for_every_port_of_a_range() -> TestResult {
    let set = ports(&["tcp/20-30", "tcp/32", "udp/53"]);
    for (spec, covered) in [
        ("tcp/20", true),
        ("tcp/30", true),
        ("tcp/22-28", true),
        ("tcp/20-30", true),
        ("tcp/32", true),
        ("tcp/19", false),
        ("tcp/31", false),
        ("tcp/30-32", false),
        ("tcp/19-20", false),
        ("udp/53", true),
        ("udp/22", false),
        ("icmp", false),
        ("*", false),
    ] {
        assert_eq!(set.covers(spec.parse()?), covered, "{spec}");
    }
    Ok(())
}

#[test]
fn a_port_range_is_checked_when_it_is_built() {
    assert_eq!(PortRange::new(0, 5), None);
    assert_eq!(PortRange::new(6, 5), None);
    assert_eq!(PortRange::single(0), None);
    let one = PortRange::single(443).expect("a port");
    assert_eq!((one.first(), one.last()), (443, 443));
    assert_eq!(one.to_string(), "443");
    let some = range(8000, 8100);
    assert!(some.contains(8000) && some.contains(8100), "{some}");
    assert!(!some.contains(7999) && !some.contains(8101), "{some}");
    assert_eq!(some.to_string(), "8000-8100");
    assert_eq!((PortRange::ALL.first(), PortRange::ALL.last()), (1, 65_535));
}

// What does not parse: the TOML --------------------------------------------------------------------------

#[test]
fn a_text_that_is_not_toml_is_a_syntax_error_with_line_and_column() {
    let text = "version = 1\n[[allow]]\nsrc = [\"kind:node\"\ndst = [\"*\"]\n";
    let error = Policy::parse(text).expect_err("the array is not closed");
    let PolicyError::Syntax { at, source } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(*at, Some(Position { line: 4, column: 1 }));
    assert_eq!(
        error.to_string(),
        "policy text is not valid TOML at line 4, column 1"
    );
    // The parser's words are the cause, on one line, and the top message does not repeat them.
    let cause = error.source().expect("the parser's error is the source");
    assert_eq!(cause.to_string(), source.to_string());
    assert_eq!(
        cause.to_string(),
        "missing comma between array elements, expected `,`"
    );
    assert!(cause.source().is_none());
}

#[test]
fn a_column_counts_characters_and_not_bytes() {
    // The fault follows two characters of two bytes each: a key may not hold them unquoted.
    let error = Policy::parse("version = 1\n\"éé\" = = 2\n").expect_err("two equals signs");
    let PolicyError::Syntax { at, .. } = error else {
        panic!("{error:?}");
    };
    // `"éé" = ` is seven characters and nine bytes; the second equals sign is the eighth character.
    assert_eq!(at, Some(Position { line: 2, column: 8 }));
}

#[test]
fn a_duplicate_key_is_a_syntax_error_at_the_second_key() {
    let error = Policy::parse("version = 1\nversion = 1\n").expect_err("a key stands twice");
    let PolicyError::Syntax { at, .. } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(*at, Some(Position { line: 2, column: 1 }));
    assert_eq!(
        error.source().map(ToString::to_string),
        Some("duplicate key".to_owned())
    );
}

#[test]
fn an_error_does_not_carry_the_policy_text() {
    let text = "version = 1\n# a-comment-that-is-nowhere-near-the-fault\n[[allow]]\nsrc = [\n";
    let error = Policy::parse(text).expect_err("the array is not closed");
    assert!(matches!(error, PolicyError::Syntax { .. }), "{error:?}");
    let shown = format!("{error} {error:?} {:?}", error.source());
    assert!(!shown.contains("nowhere-near"), "{shown}");
}

#[test]
fn a_text_over_the_limit_is_refused_before_it_is_parsed() {
    // The text is not TOML either: the length is judged first.
    let long = "=".repeat(Policy::MAX_LEN + 1);
    let error = Policy::parse(&long).expect_err("the text is too long");
    assert_eq!(error, PolicyError::TooLong { len: 131_073 });
    assert_eq!(
        error.to_string(),
        "policy text is 131073 bytes long, the limit is 131072"
    );
    // At the limit the text is read: this one is a version and a long comment.
    let mut text = String::from("version = 1\n#");
    text.push_str(&"x".repeat(Policy::MAX_LEN - text.len()));
    assert_eq!(text.len(), Policy::MAX_LEN);
    let _ok = Policy::parse(&text).expect("at MAX_LEN parses");
}

// What does not parse: the language ----------------------------------------------------------------------

#[test]
fn the_version_is_required_and_must_be_the_integer_1() {
    assert_eq!(invalid(""), (1, Place::Top, Fault::Missing { key: "version" }));
    assert_eq!(
        invalid("[[allow]]\n"),
        (1, Place::Top, Fault::Missing { key: "version" })
    );
    assert_eq!(
        invalid("\nversion = 2\n"),
        (2, Place::Top, Fault::Version { got: 2 })
    );
    assert_eq!(invalid("version = 0"), (1, Place::Top, Fault::Version { got: 0 }));
    let wrong = |found| Fault::Type {
        key: "version",
        expected: ValueKind::Integer,
        found,
    };
    assert_eq!(
        invalid("version = \"1\""),
        (1, Place::Top, wrong(ValueKind::String))
    );
    assert_eq!(invalid("version = 1.0"), (1, Place::Top, wrong(ValueKind::Float)));
    assert_eq!(
        invalid("version = true"),
        (1, Place::Top, wrong(ValueKind::Boolean))
    );
    assert_eq!(invalid("version = [1]"), (1, Place::Top, wrong(ValueKind::Array)));
    assert_eq!(
        invalid("version = 2026-11-27"),
        (1, Place::Top, wrong(ValueKind::Datetime))
    );
    assert_eq!(invalid("[version]\n"), (1, Place::Top, wrong(ValueKind::Table)));
    // Other spellings of the number one are the number one.
    let _ok = Policy::parse("version = +1").expect("+1 parses");
    let _ok = Policy::parse("version = 0x1").expect("0x1 parses");
}

#[test]
fn the_version_is_judged_before_anything_else() {
    // A later version may have keys and forms this one does not know: the text must read as "version 2".
    let text = "future = true\nversion = 2\n[[allow]]\nsrc = [\"role:relay\"]\nverdict = \"log\"\n";
    assert_eq!(invalid(text), (2, Place::Top, Fault::Version { got: 2 }));
    let error = Policy::parse(text).expect_err("version 2 is unknown");
    assert_eq!(
        error.to_string(),
        "policy line 2: version 2 is not supported: this release reads version 1"
    );
}

#[test]
fn an_unknown_key_is_an_error_wherever_it_stands() {
    let unknown = |key: &str| Fault::UnknownKey { key: key.to_owned() };
    assert_eq!(
        invalid("version = 1\ndefault = \"allow\"\n"),
        (2, Place::Top, unknown("default"))
    );
    // A table of another name is an unknown key too.
    assert_eq!(
        invalid("version = 1\n[deny]\nsrc = [\"*\"]\n"),
        (2, Place::Top, unknown("deny"))
    );
    assert_eq!(
        invalid("version = 1\n[[tests]]\nsrc = \"a\"\n"),
        (2, Place::Top, unknown("tests"))
    );
    // Of two unknown keys the first in the text is named, not the first in the alphabet.
    assert_eq!(
        invalid("version = 1\nzeta = 1\nalpha = 2\n"),
        (2, Place::Top, unknown("zeta"))
    );

    let misspelt = "version = 1\n[[allow]]\nsrc = [\"*\"]\ndst = [\"*\"]\nprots = [\"*\"]\n";
    assert_eq!(invalid(misspelt), (5, FIRST_RULE, unknown("prots")));
    let error = Policy::parse(misspelt).expect_err("`prots` is not a key");
    assert_eq!(
        error.to_string(),
        "policy line 5: allow[0]: unknown key \"prots\""
    );
    // An unknown key is named before a key the table lacks: it is probably that key, misspelt.
    let star = "[\"*\"]";
    let second = format!("{}[[allow]]\nsrc = {star}\ndeny = true\n", rule(star, star, star));
    assert_eq!(invalid(&second), (8, Place::Allow { index: 1 }, unknown("deny")));

    let extra = format!("{}expect = \"pass\"\n", test("\"box2\"", "[\"nas:icmp\"]"));
    assert_eq!(invalid(&extra), (5, FIRST_TEST, unknown("expect")));
}

#[test]
fn a_key_of_another_table_is_unknown_where_it_stands() {
    let unknown = |key: &str| Fault::UnknownKey { key: key.to_owned() };
    let star = "[\"*\"]";
    // The top level takes none of the keys of a rule or of a test.
    for key in ["src", "dst", "ports", "deny"] {
        let text = format!("version = 1\n{key} = {star}\n");
        assert_eq!(invalid(&text), (2, Place::Top, unknown(key)), "{key}");
    }
    // A rule takes neither the lists of a test, nor a version, nor tables of its own.
    for key in ["allow", "deny", "test", "version"] {
        let text = format!("{}{key} = {star}\n", rule(star, star, star));
        assert_eq!(invalid(&text), (6, FIRST_RULE, unknown(key)), "{key}");
    }
    // A test takes neither `dst` nor `ports`: each of its entries carries both.
    for key in ["dst", "ports", "test", "version"] {
        let text = format!("{}{key} = {star}\n", test("\"box2\"", "[\"nas:icmp\"]"));
        assert_eq!(invalid(&text), (5, FIRST_TEST, unknown(key)), "{key}");
    }
}

#[test]
fn a_long_unknown_key_is_quoted_in_part() {
    let key = "k".repeat(500);
    let (_, _, fault) = invalid(&format!("version = 1\n{key} = 1\n"));
    let Fault::UnknownKey { key: quoted } = fault else {
        panic!("{fault:?}");
    };
    assert_eq!(quoted, format!("{}…", "k".repeat(40)));
}

#[test]
fn every_key_of_a_rule_is_required() {
    let all = [("src", "[\"*\"]"), ("dst", "[\"*\"]"), ("ports", "[\"*\"]")];
    for missing in ["src", "dst", "ports"] {
        let kept = all.iter().filter(|(key, _)| *key != missing);
        let lines: Vec<String> = kept.map(|(key, value)| format!("{key} = {value}\n")).collect();
        let text = format!("version = 1\n\n[[allow]]\n{}", lines.concat());
        // The line is that of the table, which lacks the key.
        assert_eq!(invalid(&text), (3, FIRST_RULE, Fault::Missing { key: missing }));
    }
    let error = Policy::parse("version = 1\n[[allow]]\n").expect_err("an empty rule");
    assert_eq!(error.to_string(), "policy line 2: allow[0]: src is missing");
}

#[test]
fn a_list_of_a_rule_is_an_array_of_strings_with_at_least_one() {
    let star = "[\"*\"]";
    let wrong = |key, found| Fault::Type {
        key,
        expected: ValueKind::Array,
        found,
    };
    // A bare string is not a list of one.
    assert_eq!(
        invalid(&rule("\"*\"", star, star)),
        (3, FIRST_RULE, wrong("src", ValueKind::String))
    );
    assert_eq!(
        invalid(&rule(star, "7", star)),
        (4, FIRST_RULE, wrong("dst", ValueKind::Integer))
    );
    assert_eq!(
        invalid(&rule(star, star, "{}")),
        (5, FIRST_RULE, wrong("ports", ValueKind::Table))
    );
    assert_eq!(
        invalid("version = 1\n[[allow]]\nsrc.any = true\n"),
        (3, FIRST_RULE, wrong("src", ValueKind::Table))
    );

    let empty = |key| Fault::Empty { key };
    assert_eq!(invalid(&rule("[]", star, star)), (3, FIRST_RULE, empty("src")));
    assert_eq!(invalid(&rule(star, "[]", star)), (4, FIRST_RULE, empty("dst")));
    assert_eq!(invalid(&rule(star, star, "[]")), (5, FIRST_RULE, empty("ports")));

    let item = |key, item, found| Fault::ItemType {
        key,
        item,
        expected: ValueKind::String,
        found,
    };
    assert_eq!(
        invalid(&rule("[\"box2\", 22]", star, star)),
        (3, FIRST_RULE, item("src", 1, ValueKind::Integer))
    );
    assert_eq!(
        invalid(&rule(star, star, "[[\"tcp/22\"]]")),
        (5, FIRST_RULE, item("ports", 0, ValueKind::Array))
    );
    let error = Policy::parse(&rule(star, star, "[\"icmp\", 22]")).expect_err("a number is no ports entry");
    assert_eq!(
        error.to_string(),
        "policy line 5: allow[0]: ports[1] is an integer, expected a string"
    );
}

#[test]
fn allow_and_test_are_arrays_of_tables() {
    let wrong = |key, found| Fault::Type {
        key,
        expected: ValueKind::Array,
        found,
    };
    assert_eq!(
        invalid("version = 1\nallow = 3\n"),
        (2, Place::Top, wrong("allow", ValueKind::Integer))
    );
    // One table where the array of tables belongs: `[allow]` for `[[allow]]`.
    assert_eq!(
        invalid("version = 1\n[allow]\nsrc = [\"*\"]\n"),
        (2, Place::Top, wrong("allow", ValueKind::Table))
    );
    assert_eq!(
        invalid("version = 1\n[test]\n"),
        (2, Place::Top, wrong("test", ValueKind::Table))
    );
    let item = |key, item, found| Fault::ItemType {
        key,
        item,
        expected: ValueKind::Table,
        found,
    };
    assert_eq!(
        invalid("version = 1\nallow = [\"*\"]\n"),
        (2, Place::Top, item("allow", 0, ValueKind::String))
    );
    assert_eq!(
        invalid("version = 1\ntest = [{ src = \"a\", allow = [\"b:icmp\"] }, 4]\n"),
        (2, Place::Top, item("test", 1, ValueKind::Integer))
    );
    let error = Policy::parse("version = 1\nallow = [\"*\"]\n").expect_err("a string is no rule");
    assert_eq!(
        error.to_string(),
        "policy line 2: allow[0] is a string, expected a table"
    );
}

#[test]
fn an_entry_of_the_wrong_type_is_found_on_its_own_line() {
    let star = "[\"*\"]";
    let item = |key, item, expected, found| Fault::ItemType {
        key,
        item,
        expected,
        found,
    };
    // `src` stands on line 3, and its second entry on line 4.
    assert_eq!(
        invalid(&rule("[\"box2\",\n 22]", star, star)),
        (
            4,
            FIRST_RULE,
            item("src", 1, ValueKind::String, ValueKind::Integer)
        )
    );
    // The array of `allow` opens on line 2, and the entry that is no table stands on line 4.
    let text = "version = 1\nallow = [\n  { src = [\"*\"], dst = [\"*\"], ports = [\"*\"] },\n  4,\n]\n";
    assert_eq!(
        invalid(text),
        (
            4,
            Place::Top,
            item("allow", 1, ValueKind::Table, ValueKind::Integer)
        )
    );
}

#[test]
fn an_unknown_selector_is_an_error_and_never_a_rule_that_matches_nothing() {
    let name = |error| SelectorError::Name { error };
    let tag = |error| SelectorError::Tag { error };
    let at = |index| SyntaxError::Character { index };
    let cases = [
        ("group:admins", SelectorError::Form),
        ("role:relay", SelectorError::Form),
        ("Tag:server", SelectorError::Form),
        (":box2", SelectorError::Form),
        ("kind:relay", SelectorError::Kind),
        ("kind:", SelectorError::Kind),
        ("kind:Node", SelectorError::Kind),
        ("kind:node:x", SelectorError::Kind),
        ("tag:", tag(SyntaxError::Empty)),
        ("tag:Server", tag(at(0))),
        ("tag:a:b", tag(at(1))),
        ("tag:-x", tag(SyntaxError::Hyphen)),
        ("", name(SyntaxError::Empty)),
        ("Box2", name(at(0))),
        ("box 2", name(at(3))),
        ("box2.mesh.internal", name(at(4))),
        ("**", name(at(0))),
        ("*.box", name(at(0))),
        ("100.80.7.3", name(at(3))),
        (" *", name(at(0))),
    ];
    let star = "[\"*\"]";
    for (text, error) in cases {
        assert_eq!(text.parse::<Selector>(), Err(error), "{text:?}");
        let fault = |key| Fault::Selector { key, item: 1, error };
        // The entry at fault stands on the line after its key.
        let list = format!("[\"box2\",\n {text:?}]");
        assert_eq!(
            invalid(&rule(&list, star, star)),
            (4, FIRST_RULE, fault("src")),
            "{text:?}"
        );
        assert_eq!(
            invalid(&rule(star, &list, star)),
            (5, FIRST_RULE, fault("dst")),
            "{text:?}"
        );
    }
    let error = Policy::parse(&rule("[\"kind:relay\"]", star, star)).expect_err("no such kind");
    assert_eq!(
        error.to_string(),
        "policy line 3: allow[0]: src[0]: unknown kind: the kinds are `node` and `spoke`"
    );
    let error = Policy::parse(&rule(star, "[\"Box2\"]", star)).expect_err("an upper-case name");
    assert_eq!(
        error.to_string(),
        "policy line 4: allow[0]: dst[0]: not a node or spoke name: the character at offset 0 is not a \
         lower-case letter, a digit or a hyphen"
    );
}

#[test]
fn an_unknown_ports_form_is_an_error() {
    let cases = [
        ("", PortError::Form),
        ("tcp", PortError::Form),
        ("udp", PortError::Form),
        ("22", PortError::Form),
        ("ssh", PortError::Form),
        ("TCP/22", PortError::Form),
        ("sctp/22", PortError::Form),
        ("icmp/8", PortError::Form),
        ("icmpv6", PortError::Form),
        ("*/22", PortError::Form),
        ("tcp:22", PortError::Form),
        (" tcp/22", PortError::Form),
        ("**", PortError::Form),
        ("tcp/", PortError::Port),
        ("tcp/*", PortError::Port),
        ("tcp/0", PortError::Port),
        ("tcp/65536", PortError::Port),
        ("tcp/022", PortError::Port),
        ("tcp/+22", PortError::Port),
        ("tcp/-22", PortError::Port),
        ("tcp/22 ", PortError::Port),
        ("tcp/2２", PortError::Port),
        ("tcp/22-", PortError::Port),
        ("tcp/22-0", PortError::Port),
        ("tcp/0-22", PortError::Port),
        ("tcp/1-65536", PortError::Port),
        ("tcp/22-23-24", PortError::Port),
        ("tcp/22,80", PortError::Port),
        ("udp/ssh", PortError::Port),
        ("udp/99999999999999999999", PortError::Port),
        ("tcp/23-22", PortError::Backwards { first: 23, last: 22 }),
        (
            "udp/65535-1",
            PortError::Backwards {
                first: 65_535,
                last: 1,
            },
        ),
    ];
    let star = "[\"*\"]";
    for (text, error) in cases {
        assert_eq!(text.parse::<PortSpec>(), Err(error), "{text:?}");
        let fault = Fault::Ports {
            key: "ports",
            item: 2,
            error,
        };
        // The entry at fault stands on the line after its key.
        let list = format!("[\"icmp\", \"tcp/22\",\n{text:?}]");
        assert_eq!(
            invalid(&rule(star, star, &list)),
            (6, FIRST_RULE, fault),
            "{text:?}"
        );
    }
    let error = Policy::parse(&rule(star, star, "[\"tcp/23-22\"]")).expect_err("a backwards range");
    assert_eq!(
        error.to_string(),
        "policy line 5: allow[0]: ports[0]: the range 23-22 runs backwards"
    );
}

#[test]
fn a_test_names_its_source_and_asserts_something() {
    let targets = "[\"box2:tcp/22\"]";
    assert_eq!(
        invalid(&format!("version = 1\n[[test]]\nallow = {targets}\n")),
        (2, FIRST_TEST, Fault::Missing { key: "src" })
    );
    assert_eq!(
        invalid("version = 1\n\n[[test]]\nsrc = \"box2\"\n"),
        (3, FIRST_TEST, Fault::NoAssertion)
    );
    let error = Policy::parse("version = 1\n[[test]]\nsrc = \"box2\"\n").expect_err("an empty test");
    assert_eq!(
        error.to_string(),
        "policy line 2: test[0]: neither allow nor deny is given"
    );

    // The source is one name, not a list and not a selector.
    let wrong = Fault::Type {
        key: "src",
        expected: ValueKind::String,
        found: ValueKind::Array,
    };
    assert_eq!(invalid(&test("[\"box2\"]", targets)), (3, FIRST_TEST, wrong));
    for (src, error) in [
        ("*", SyntaxError::Character { index: 0 }),
        ("tag:server", SyntaxError::Character { index: 3 }),
        ("kind:node", SyntaxError::Character { index: 4 }),
        ("", SyntaxError::Empty),
    ] {
        let fault = Fault::Name { key: "src", error };
        assert_eq!(
            invalid(&test(&format!("{src:?}"), targets)),
            (3, FIRST_TEST, fault),
            "{src:?}"
        );
    }

    assert_eq!(
        invalid(&test("\"box2\"", "[]")),
        (4, FIRST_TEST, Fault::Empty { key: "allow" })
    );
    let empty_deny = format!("{}deny = []\n", test("\"box2\"", targets));
    assert_eq!(
        invalid(&empty_deny),
        (5, FIRST_TEST, Fault::Empty { key: "deny" })
    );
    let wrong = Fault::Type {
        key: "allow",
        expected: ValueKind::Array,
        found: ValueKind::String,
    };
    assert_eq!(invalid(&test("\"box2\"", "\"nas:icmp\"")), (4, FIRST_TEST, wrong));
}

#[test]
fn a_test_target_is_a_name_a_colon_and_one_ports_entry() {
    let name = |error| TargetError::Name { error };
    let listed = |error| TargetError::Ports { error };
    let backwards = PortError::Backwards { first: 23, last: 22 };
    let cases = [
        ("box2", TargetError::Form),
        ("", TargetError::Form),
        ("tcp/22", TargetError::Form),
        (":tcp/22", name(SyntaxError::Empty)),
        ("Box2:tcp/22", name(SyntaxError::Character { index: 0 })),
        ("*:tcp/22", name(SyntaxError::Character { index: 0 })),
        ("box2:", listed(PortError::Form)),
        ("box2:ssh", listed(PortError::Form)),
        ("box2:tcp/0", listed(PortError::Port)),
        ("box2:tcp/23-22", listed(backwards)),
        // A selector is no target: a test asks about one destination.
        ("tag:server:tcp/22", listed(PortError::Form)),
        ("box2:tcp/22:udp/53", listed(PortError::Port)),
    ];
    for (text, error) in cases {
        assert_eq!(text.parse::<TestTarget>(), Err(error), "{text:?}");
        let fault = |key| Fault::Target { key, item: 1, error };
        let list = format!("[\"nas:icmp\", {text:?}]");
        assert_eq!(
            invalid(&test("\"box2\"", &list)),
            (4, FIRST_TEST, fault("allow")),
            "{text:?}"
        );
        let deny = format!("version = 1\n[[test]]\nsrc = \"box2\"\ndeny = {list}\n");
        assert_eq!(invalid(&deny), (4, FIRST_TEST, fault("deny")), "{text:?}");
    }
    let error = Policy::parse(&test("\"box2\"", "[\"nas\"]")).expect_err("a target without ports");
    assert_eq!(
        error.to_string(),
        "policy line 4: test[0]: allow[0]: not written as name:ports, such as `box2:tcp/22`"
    );
}

#[test]
fn the_first_fault_in_the_order_of_the_tables_is_the_one_reported() {
    // Rules come before tests, and an earlier table before a later one, wherever they stand in the text.
    let text = concat!(
        "version = 1\n",
        "[[test]]\nsrc = \"Bad\"\nallow = [\"nas:icmp\"]\n",
        "[[allow]]\nsrc = [\"*\"]\ndst = [\"*\"]\nports = [\"*\"]\n",
        "[[allow]]\nsrc = [\"*\"]\ndst = [\"kind:hub\"]\nports = [\"nope\"]\n",
    );
    let fault = Fault::Selector {
        key: "dst",
        item: 0,
        error: SelectorError::Kind,
    };
    assert_eq!(invalid(text), (11, Place::Allow { index: 1 }, fault));
}

#[test]
fn a_fault_is_found_on_the_right_line_of_a_text_with_carriage_returns() {
    let text = "version = 1\r\n[[allow]]\r\nsrc = [\"*\"]\r\ndst = [\"*\"]\r\nports = [\"bogus\"]\r\n";
    let fault = Fault::Ports {
        key: "ports",
        item: 0,
        error: PortError::Form,
    };
    assert_eq!(invalid(text), (5, FIRST_RULE, fault));
}

// Arbitrary text -----------------------------------------------------------------------------------------

/// What holds for every text: it parses, or it fails with a place inside the text.
fn check_outcome(text: &str) -> Result<(), TestCaseError> {
    let lines = text.matches('\n').count() + 1;
    match Policy::parse(text) {
        Ok(policy) => {
            for rule in policy.rules() {
                prop_assert!((1..=lines).contains(&rule.line()));
                prop_assert!(rule.src().len() > 0 && rule.dst().len() > 0);
                prop_assert_ne!(rule.ports(), []);
            }
            for case in policy.tests() {
                prop_assert!((1..=lines).contains(&case.line()));
                prop_assert!(case.allow().len() + case.deny().len() > 0);
            }
        }
        Err(PolicyError::Invalid { line, .. }) => prop_assert!((1..=lines).contains(&line), "{line}"),
        Err(PolicyError::Syntax { at, .. }) => {
            if let Some(at) = at {
                prop_assert!((1..=lines).contains(&at.line) && at.column >= 1, "{at}");
            }
        }
        Err(PolicyError::TooLong { len }) => prop_assert!(len > Policy::MAX_LEN),
        Err(
            error @ (PolicyError::NotAMember { .. }
            | PolicyError::Address(_)
            | PolicyError::TooComplex { .. }),
        ) => {
            prop_assert!(false, "a text alone cannot fail with {error:?}");
        }
    }
    Ok(())
}

/// Pieces of TOML and of the policy language, to be strung together in any order.
fn token() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(vec![
        "version",
        "allow",
        "test",
        "src",
        "dst",
        "ports",
        "deny",
        " = ",
        "=",
        "1",
        "\n",
        "[[",
        "]]",
        "[",
        "]",
        "{",
        "}",
        ",",
        ".",
        "\"",
        "'",
        "\"*\"",
        "\"tcp/22\"",
        "\"box2:icmp\"",
        "\"kind:node\"",
        "#",
        "\\",
        "\"\"\"",
        "true",
        "1979-05-27",
        "0x",
        "\r\n",
        "\t",
        "é",
    ])
}

#[test]
fn the_fuzz_seeds_are_valid_policies() -> TestResult {
    let policy = Policy::parse(EVERY_FORM)?;
    assert_eq!((policy.rules().len(), policy.tests().len()), (2, 1));
    let policy = Policy::parse(DESIGN_EXAMPLE)?;
    assert_eq!((policy.rules().len(), policy.tests().len()), (2, 1));
    let policy = Policy::parse(include_str!("../fuzz/corpus/policy/inline"))?;
    assert_eq!((policy.rules().len(), policy.tests().len()), (1, 1));
    Ok(())
}

proptest! {
    // `(?s)` lets the dot stand for a line break too: a text of several lines is the usual one.
    #[test]
    fn any_text_parses_or_fails_without_a_panic(text in "(?s).{0,400}") {
        check_outcome(&text)?;
    }

    #[test]
    fn a_key_the_language_does_not_have_is_refused_in_every_table(key in "[a-z][a-z0-9_-]{0,11}") {
        let star = "[\"*\"]";
        let unknown = Fault::UnknownKey { key: key.clone() };
        let is_none_of = |known: &[&str]| !known.contains(&key.as_str());
        if is_none_of(&["version", "allow", "test"]) {
            let text = format!("version = 1\n{key} = 1\n");
            prop_assert_eq!(Policy::parse(&text), Err(PolicyError::Invalid {
                line: 2,
                place: Place::Top,
                fault: unknown.clone(),
            }));
        }
        if is_none_of(&["src", "dst", "ports"]) {
            let text = format!("{}{key} = 1\n", rule(star, star, star));
            prop_assert_eq!(Policy::parse(&text), Err(PolicyError::Invalid {
                line: 6,
                place: FIRST_RULE,
                fault: unknown.clone(),
            }));
        }
        if is_none_of(&["src", "allow", "deny"]) {
            let text = format!("{}{key} = 1\n", test("\"box2\"", "[\"nas:icmp\"]"));
            prop_assert_eq!(Policy::parse(&text), Err(PolicyError::Invalid {
                line: 5,
                place: FIRST_TEST,
                fault: unknown,
            }));
        }
    }

    #[test]
    fn any_string_of_toml_tokens_parses_or_fails_without_a_panic(
        tokens in proptest::collection::vec(token(), 0..60),
    ) {
        check_outcome(&tokens.concat())?;
    }

    #[test]
    fn a_damaged_policy_parses_or_fails_without_a_panic(text in damaged()) {
        check_outcome(&text)?;
    }

    #[test]
    fn a_ports_entry_is_accepted_exactly_when_its_ports_are_in_range_and_in_order(
        protocol in prop_oneof![Just("tcp"), Just("udp")],
        first in 0..=65_536_u32,
        last in proptest::option::of(0..=65_536_u32),
    ) {
        let text = match last {
            Some(last) => format!("{protocol}/{first}-{last}"),
            None => format!("{protocol}/{first}"),
        };
        let in_range = |port: u32| (1..=65_535).contains(&port);
        let valid = in_range(first) && last.is_none_or(|last| in_range(last) && first <= last);
        match text.parse::<PortSpec>() {
            Ok(spec) => {
                prop_assert!(valid, "{} is {}", text, spec);
                prop_assert_eq!(spec.to_string().parse::<PortSpec>(), Ok(spec));
                let (PortSpec::Tcp(range) | PortSpec::Udp(range)) = spec else {
                    return Err(TestCaseError::fail(format!("{text} is {spec}")));
                };
                prop_assert_eq!(matches!(spec, PortSpec::Tcp(_)), protocol == "tcp");
                prop_assert_eq!(u32::from(range.first()), first);
                prop_assert_eq!(u32::from(range.last()), last.unwrap_or(first));
            }
            Err(error) => prop_assert!(!valid, "{}: {}", text, error),
        }
    }
}
