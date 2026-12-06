//! The test runner of `policy check` (DESIGN.md section 8.2): which `[[test]]` entries hold, and what each
//! failure names as the rule, or the absence of a rule, that decided it.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "workspace member integration test"
)]

mod common;

use hopak_policy::{Cause, Expectation, Fault, Place, Policy, PolicyError, TestFailure, check};

use common::{DESIGN_EXAMPLE, Mesh, policy};

/// The failures of the home mesh under a policy text.
fn failures(text: &str) -> Vec<TestFailure> {
    check(&Mesh::home().roster(text)).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

/// The lines the failures are written as.
fn report(text: &str) -> Vec<String> {
    failures(text).iter().map(ToString::to_string).collect()
}

/// A policy of these rules followed by tests. The rules end on line `1 + 5 * rules`: the version, then a
/// blank line, the table header and three keys for each.
fn with_tests(rules: &[(&[&str], &[&str], &[&str])], tests: &str) -> String {
    format!("{}{tests}", policy(rules))
}

const ALL: &[&str] = &["*"];

#[test]
fn the_test_of_the_design_example_passes_under_the_policy_of_init() {
    assert_eq!(failures(DESIGN_EXAMPLE), []);
    // A policy without tests has no failure either.
    assert_eq!(failures(Policy::INIT), []);
    assert_eq!(failures("version = 1\n"), []);
}

#[test]
fn an_allow_entry_fails_when_no_rule_allows_it_and_says_so() {
    // The second rule of `init`, narrowed: spokes reach the hub's web port and nothing else.
    let text = with_tests(
        &[
            (&["kind:node"], ALL, ALL),
            (&["kind:spoke"], &["hub"], &["tcp/443"]),
        ],
        "\n[[test]]\nsrc   = \"phone-stock\"\nallow = [\"box2:tcp/22\"]\n",
    );
    let failed = failures(&text);
    let [failure] = failed.as_slice() else {
        panic!("{failed:?}");
    };
    assert_eq!((failure.test(), failure.line()), (0, 15));
    assert_eq!(
        (failure.src().as_str(), failure.dst().as_str()),
        ("phone-stock", "box2")
    );
    assert_eq!(failure.ports().to_string(), "tcp/22");
    assert_eq!(failure.expected(), Expectation::Allow);
    let Cause::NoRule { missing, allowed } = failure.cause() else {
        panic!("{failure:?}");
    };
    assert_eq!(missing.to_string(), "tcp/22");
    assert!(allowed.is_empty(), "{allowed}");
    assert_eq!(
        failure.to_string(),
        "test[0] line 15: phone-stock -> box2 tcp/22 must be allowed, but no rule allows tcp/22: \
         phone-stock reaches nothing on box2"
    );
}

#[test]
fn an_allow_entry_asks_for_every_port_it_names() {
    let rules: &[(&[&str], &[&str], &[&str])] = &[(&["phone-stock"], &["box2"], &["tcp/20-22", "udp/5353"])];
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"phone-stock\"\n",
        "allow = [\n",
        "  \"box2:tcp/22\",\n",
        "  \"box2:tcp/20-22\",\n",
        "  \"box2:udp/5353\",\n",
        "  \"box2:tcp/22-25\",\n",
        "  \"box2:icmp\",\n",
        "  \"box2:*\",\n",
        "]\n",
    );
    let failed = failures(&with_tests(rules, tests));
    let lines: Vec<usize> = failed.iter().map(TestFailure::line).collect();
    // The entries stand on lines 11 to 16, and the first three hold.
    assert_eq!(lines, [14, 15, 16]);
    let missing: Vec<String> = failed
        .iter()
        .map(|failure| match failure.cause() {
            Cause::NoRule { missing, allowed } => format!("{missing} of {allowed}"),
            Cause::Implicit { closed, .. } => format!("{closed} closed"),
            other => panic!("{other:?}"),
        })
        .collect();
    // The star names the ports that the implicit rule closes to a spoke, which is judged first.
    assert_eq!(
        missing,
        [
            "tcp/23-25 of tcp/20-22, udp/5353",
            "icmp of tcp/20-22, udp/5353",
            "tcp/53, tcp/8765-8767, udp/53, udp/8765-8767 closed",
        ]
    );
    assert_eq!(
        failed[0].to_string(),
        "test[0] line 14: phone-stock -> box2 tcp/22-25 must be allowed, but no rule allows tcp/23-25: \
         phone-stock reaches box2 on tcp/20-22, udp/5353 only"
    );
}

#[test]
fn the_star_in_an_allow_entry_holds_only_when_everything_is_allowed() {
    // A spoke destination has no node input DNS-53 drop, so `*` holds iff every port is allowed.
    let tests = "\n[[test]]\nsrc = \"laptop\"\nallow = [\"tablet-stock:*\"]\n";
    assert_eq!(
        failures(&with_tests(&[(&["laptop"], &["tablet-stock"], ALL)], tests)),
        []
    );
    let parts: &[&str] = &["icmp", "tcp/1-65535", "udp/1-65535"];
    assert_eq!(
        failures(&with_tests(&[(&["laptop"], &["tablet-stock"], parts)], tests)),
        []
    );
    // Two rules that add up to everything are everything.
    let split: &[(&[&str], &[&str], &[&str])] = &[
        (&["laptop"], &["tablet-stock"], &["icmp", "tcp/1-65535"]),
        (&["kind:node"], &["kind:spoke"], &["udp/1-65535"]),
    ];
    assert_eq!(failures(&with_tests(split, tests)), []);
    let short: &[&str] = &["icmp", "tcp/1-65535", "udp/1-65534"];
    assert_eq!(
        report(&with_tests(&[(&["laptop"], &["tablet-stock"], short)], tests)),
        [
            "test[0] line 10: laptop -> tablet-stock * must be allowed, but no rule allows udp/65535: \
             laptop reaches tablet-stock on icmp, tcp/1-65535, udp/1-65534 only"
        ]
    );
    // On a member destination, mesh-wide DNS port 53 is always closed by the implicit input rule (CRYPTO-15).
    let node_star = "\n[[test]]\nsrc = \"laptop\"\nallow = [\"nas:*\"]\n";
    assert_eq!(
        report(&with_tests(&[(&["laptop"], &["nas"], ALL)], node_star)),
        [
            "test[0] line 10: laptop -> nas * must be allowed, but the implicit rule that closes tcp/53, \
             udp/53 on every node to mesh peers before any allow rule closes tcp/53, udp/53 on nas \
             (DESIGN.md section 8.3)"
        ]
    );
}

#[test]
fn a_deny_entry_fails_when_a_rule_allows_it_and_names_that_rule() {
    let text = format!(
        "{}\n[[test]]\nsrc   = \"phone-stock\"\ndeny  = [\"box2:tcp/5432\"]\n",
        Policy::INIT
    );
    let failed = failures(&text);
    let [failure] = failed.as_slice() else {
        panic!("{failed:?}");
    };
    assert_eq!((failure.test(), failure.line()), (0, 15));
    assert_eq!(failure.expected(), Expectation::Deny);
    // The phone is a spoke: the rule that allows it is the second of `init`, on line 8.
    let Cause::Rule { rule, line, ports } = failure.cause() else {
        panic!("{failure:?}");
    };
    assert_eq!((*rule, *line, ports.to_string()), (1, 8, "tcp/5432".to_owned()));
    assert_eq!(
        failure.to_string(),
        "test[0] line 15: phone-stock -> box2 tcp/5432 must be denied, but allow[1] on line 8 allows \
         tcp/5432"
    );
}

#[test]
fn a_deny_entry_asks_that_no_port_it_names_is_allowed() {
    let rules: &[(&[&str], &[&str], &[&str])] = &[
        (&["laptop"], &["hub"], &["udp/5353"]),
        (&["phone-stock"], &["box2"], &["tcp/22", "udp/5353"]),
        (&["kind:spoke"], &["box2"], &["tcp/20-80"]),
    ];
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"phone-stock\"\n",
        "deny = [\n",
        "  \"box2:tcp/5432\",\n",
        "  \"box2:icmp\",\n",
        "  \"nas:*\",\n",
        "  \"box2:tcp/1-1023\",\n",
        "  \"box2:tcp/79-90\",\n",
        "  \"box2:*\",\n",
        "]\n",
    );
    // The entries stand on lines 21 to 26. The first three hold: the port is allowed by no rule, ICMP by
    // none, and nothing reaches the NAS. The others name the first rule, in the order of the text, that
    // allows part of them.
    assert_eq!(
        report(&with_tests(rules, tests)),
        [
            "test[0] line 24: phone-stock -> box2 tcp/1-1023 must be denied, but allow[1] on line 8 allows \
             tcp/22",
            "test[0] line 25: phone-stock -> box2 tcp/79-90 must be denied, but allow[2] on line 13 allows \
             tcp/79-80",
            "test[0] line 26: phone-stock -> box2 * must be denied, but allow[1] on line 8 allows tcp/22, \
             udp/5353",
        ]
    );
}

#[test]
fn failures_come_in_the_order_of_the_text_with_their_test_and_line() {
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"laptop\"\n",
        "deny = [\"box2:tcp/22\"]\n",
        "allow = [\"nas:tcp/22\", \"box2:tcp/22\"]\n",
        "\n[[test]]\n",
        "src = \"box2\"\n",
        "allow = [\"laptop:tcp/22\"]\n",
        "\n[[test]]\n",
        "src = \"nas\"\n",
        "allow = [\"box2:icmp\"]\n",
        "deny = [\"laptop:icmp\", \"box2:icmp\"]\n",
    );
    let text = with_tests(
        &[
            (&["laptop"], &["box2"], &["tcp/22"]),
            (&["nas"], &["box2"], &["icmp"]),
        ],
        tests,
    );
    let found: Vec<(usize, usize, Expectation, String)> = failures(&text)
        .iter()
        .map(|failure| {
            (
                failure.test(),
                failure.line(),
                failure.expected(),
                failure.dst().to_string(),
            )
        })
        .collect();
    // Within a test the `allow` entries are judged first, whichever key the text has first.
    assert_eq!(
        found,
        [
            (0, 16, Expectation::Allow, "nas".to_owned()),
            (0, 15, Expectation::Deny, "box2".to_owned()),
            (1, 20, Expectation::Allow, "laptop".to_owned()),
            (2, 25, Expectation::Deny, "box2".to_owned()),
        ]
    );
}

#[test]
fn a_spoke_never_reaches_the_dns_or_agent_ports_of_a_node_and_the_failure_names_the_implicit_rule() {
    // `init` lets spokes reach everything, and still the filter closes these ports to them before any rule
    // (DESIGN.md section 8.1; the outline of section 8.3 drops "anything else to 8765, 8766, 8767 or port
    // 53"). A test that says otherwise fails, and one that says so holds.
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"phone-stock\"\n",
        "allow = [\"hub:tcp/8767\", \"box2:udp/53\", \"hub:tcp/8000-9000\", \"box2:udp/8766\",\n",
        "  \"hub:tcp/8765\", \"box2:tcp/22\", \"hub:tcp/8764\", \"hub:tcp/8768\",\n",
        "  \"tv-stock:udp/53\", \"tv-stock:tcp/8767\"]\n",
        "deny = [\"hub:tcp/8767\", \"box2:udp/53\", \"hub:udp/8765-8767\"]\n",
    );
    let failed = failures(&format!("{}{tests}", Policy::INIT));
    let closed: Vec<(String, String)> = failed
        .iter()
        .map(|failure| match failure.cause() {
            Cause::Implicit { closed, reserved } => {
                assert_eq!(
                    reserved.to_string(),
                    "tcp/53, tcp/8765-8767, udp/53, udp/8765-8767"
                );
                (failure.to_string(), closed.to_string())
            }
            other => panic!("{other:?}"),
        })
        .map(|(line, closed)| (line.split(" must").next().unwrap_or_default().to_owned(), closed))
        .collect();
    // The ports around them, and the same ports on a spoke behind the gateway, are the rules' to judge.
    let entry = |line: usize, text: &str, closed: &str| {
        (
            format!("test[0] line {line}: phone-stock -> {text}"),
            closed.to_owned(),
        )
    };
    assert_eq!(
        closed,
        [
            entry(15, "hub tcp/8767", "tcp/8767"),
            entry(15, "box2 udp/53", "udp/53"),
            entry(15, "hub tcp/8000-9000", "tcp/8765-8767"),
            entry(15, "box2 udp/8766", "udp/8766"),
            entry(16, "hub tcp/8765", "tcp/8765"),
        ]
    );
    assert_eq!(
        failed[0].to_string(),
        "test[0] line 15: phone-stock -> hub tcp/8767 must be allowed, but the implicit rule that closes \
         tcp/53, tcp/8765-8767, udp/53, udp/8765-8767 of every node to spokes before any allow rule closes \
         tcp/8767 on hub (DESIGN.md section 8.1)"
    );
    // From a node, agent ports remain open to rules while DNS port 53 is implicitly closed mesh-wide
    // (CRYPTO-15), and a deny entry is judged past the closed ports.
    let tests = concat!(
        "\n[[test]]\nsrc = \"laptop\"\n",
        "allow = [\"hub:tcp/8767\", \"box2:udp/53\"]\ndeny = [\"box2:tcp/53\"]\n",
        "\n[[test]]\nsrc = \"phone-stock\"\ndeny = [\"box2:udp/50-60\"]\n",
    );
    assert_eq!(
        report(&format!("{}{tests}", Policy::INIT)),
        [
            "test[0] line 15: laptop -> box2 udp/53 must be allowed, but the implicit rule that closes \
             tcp/53, udp/53 on every node to mesh peers before any allow rule closes udp/53 on box2 \
             (DESIGN.md section 8.3)",
            "test[1] line 20: phone-stock -> box2 udp/50-60 must be denied, but allow[1] on line 8 allows \
             udp/50-52, udp/54-60",
        ]
    );
}

#[test]
fn a_test_judges_the_infra_tag_and_the_spokes_as_the_compiler_does() {
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"vps\"\n",
        "deny = [\"box2:*\", \"tablet-stock:*\"]\n",
        "\n[[test]]\n",
        "src = \"laptop\"\n",
        "deny = [\"vps:*\", \"hub:tcp/53\", \"hub:udp/53\"]\n",
        "allow = [\"tablet-stock:*\", \"hub:tcp/22\", \"hub:icmp\"]\n",
        "\n[[test]]\n",
        "src = \"tablet-stock\"\n",
        "allow = [\"phone-stock:tcp/1-65535\", \"nas:icmp\"]\n",
        "deny = [\"vps:icmp\"]\n",
    );
    assert_eq!(failures(&format!("{}{tests}", Policy::INIT)), []);
}

#[test]
fn nothing_is_a_flow_from_a_node_to_itself() {
    let tests = "\n[[test]]\nsrc = \"box2\"\ndeny = [\"box2:*\"]\n";
    assert_eq!(failures(&format!("{}{tests}", Policy::INIT)), []);
    let tests = "\n[[test]]\nsrc = \"box2\"\nallow = [\"box2:tcp/22\"]\n";
    assert_eq!(
        report(&format!("{}{tests}", Policy::INIT)),
        [
            "test[0] line 15: box2 -> box2 tcp/22 must be allowed, but no rule allows tcp/22: box2 reaches \
          nothing on box2"
        ]
    );
}

#[test]
fn an_open_invite_reaches_nothing_and_is_reached_by_nothing() {
    let tests = concat!(
        "\n[[test]]\n",
        "src = \"newbox\"\n",
        "allow = [\"nas:tcp/445\"]\n",
        "deny = [\"box2:*\"]\n",
        "\n[[test]]\n",
        "src = \"laptop\"\n",
        "allow = [\"newbox:tcp/22\"]\n",
        "deny = [\"newbox:icmp\"]\n",
    );
    let failed = failures(&format!("{}{tests}", Policy::INIT));
    // Both `allow` entries fail, though `init` lets every node reach every node; both `deny` entries hold.
    let causes: Vec<&Cause> = failed.iter().map(TestFailure::cause).collect();
    assert_eq!(causes.len(), 2);
    for cause in causes {
        assert!(
            matches!(cause, Cause::OpenInvite { name } if name.as_str() == "newbox"),
            "{cause:?}"
        );
    }
    assert_eq!(
        failed[0].to_string(),
        "test[0] line 15: newbox -> nas tcp/445 must be allowed, but newbox is an open invite and no node \
         yet"
    );
    assert_eq!(
        failed[1].to_string(),
        "test[1] line 20: laptop -> newbox tcp/22 must be allowed, but newbox is an open invite and no \
         node yet"
    );
}

#[test]
fn a_test_about_a_name_the_roster_does_not_hold_is_an_error_not_a_failure() {
    let unknown = |text: &str| match check(&Mesh::home().roster(text)) {
        Err(PolicyError::Invalid { line, place, fault }) => (line, place, fault),
        other => panic!("{other:?}"),
    };
    let first_test = Place::Test { index: 0 };

    let text = "version = 1\n[[test]]\nsrc = \"printer\"\ndeny = [\"nas:icmp\"]\n";
    let (line, place, fault) = unknown(text);
    assert_eq!((line, place), (3, first_test));
    assert!(
        matches!(&fault, Fault::UnknownName { key: "src", item: None, name } if name.as_str() == "printer"),
        "{fault:?}"
    );

    let text = "version = 1\n[[test]]\nsrc = \"nas\"\nallow = [\"box2:icmp\",\n \"printer:tcp/631\"]\n";
    let (line, place, fault) = unknown(text);
    assert_eq!((line, place), (5, first_test));
    assert!(
        matches!(
            &fault,
            Fault::UnknownName { key: "allow", item: Some(1), name } if name.as_str() == "printer"
        ),
        "{fault:?}"
    );

    let text = "version = 1\n[[test]]\nsrc = \"nas\"\ndeny = [\"printer:tcp/631\"]\n";
    let error = check(&Mesh::home().roster(text)).expect_err("the printer is in no roster");
    assert_eq!(
        error.to_string(),
        "policy line 4: test[0]: deny[0] names \"printer\", which the roster does not hold"
    );
}

#[test]
fn a_policy_that_cannot_be_used_is_an_error_whatever_its_tests_say() {
    let roster = Mesh::home().roster("version = 3\n[[test]]\nsrc = \"nas\"\ndeny = [\"box2:icmp\"]\n");
    let error = check(&roster).expect_err("version 3 is unknown");
    assert!(
        matches!(
            error,
            PolicyError::Invalid {
                line: 1,
                fault: Fault::Version { got: 3 },
                ..
            }
        ),
        "{error:?}"
    );
    let unknown_rule_name = with_tests(
        &[(&["printer"], ALL, ALL)],
        "\n[[test]]\nsrc = \"nas\"\ndeny = [\"box2:icmp\"]\n",
    );
    let error = check(&Mesh::home().roster(&unknown_rule_name)).expect_err("the printer is in no roster");
    assert!(
        matches!(
            error,
            PolicyError::Invalid {
                place: Place::Allow { index: 0 },
                ..
            }
        ),
        "{error:?}"
    );
}
