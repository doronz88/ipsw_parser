from pathlib import Path
from typing import Any, Optional

import pytest

from ipsw_parser.sandbox import Graph, GraphNode, GraphProfile, Sandbox, sandbox
from ipsw_parser.sandbox.query import Condition, Query, contains, disjoint, match_text, merge, read_argument


class Builder:
    """Builds a decision graph out of tests and decisions, returning the index of each node."""

    def __init__(self) -> None:
        self.nodes: dict[int, GraphNode] = {}
        self.profiles: list[GraphProfile] = []

    def decision(self, decision: str, *modifiers: str, message_filters: Optional[list[tuple[str, int]]] = None) -> int:
        index = len(self.nodes)
        self.nodes[index] = GraphNode(
            index, decision=decision, modifiers=list(modifiers), message_filters=message_filters or []
        )
        return index

    def test(self, name: str, arguments: list[str], match: int, unmatch: int) -> int:
        index = len(self.nodes)
        self.nodes[index] = GraphNode(index, name, arguments, match, unmatch)
        return index

    def profile(self, name: str, operations: dict[str, int], parent: Optional[str] = None, flags: Any = ()) -> None:
        self.profiles.append(GraphProfile(name, parent, list(flags), operations))

    @property
    def graph(self) -> Graph:
        return Graph(self.profiles, self.nodes)


def _ways(outcome: Any) -> list[list[tuple[str, bool]]]:
    return [[(condition.arguments[0], condition.matches) for condition in way] for way in outcome.conditions]


@pytest.mark.parametrize(
    ("kind", "pattern", "value", "expected"),
    [
        ("literal", "/a/b", "/a/b", True),
        ("literal", "/a/b", "/a/B", False),
        ("prefix", "/a/b", "/a/bc", True),
        ("subpath", "/a", "/a", True),
        ("subpath", "/a", "/a/b", True),
        ("subpath", "/a", "/ab", False),
        ("subpath", "/", "/anything", True),
        # The end of a regex is open unless it is anchored, and so is its start
        ("regex", "^/a/[^/]+$", "/a/b", True),
        ("regex", "^/a/[^/]+$", "/a/b/c", False),
        ("regex", r"\.txt$", "/a/b.txt", True),
        ("regex", "^/a(/|$)", "/ab", False),
        # A dot is any character, a slash included
        ("regex", "^/a.b$", "/a/b", True),
        # What Python may read otherwise is not evaluated
        ("regex", "^/a[[:alnum:]]$", "/ab", None),
        ("regex", r"^/a\d$", "/a1", None),
        ("regex", "^/a{2}$", "/aa", None),
        # A variable which is not given leaves the answer open, unless the text before it rules the value out
        ("subpath", "${HOME}/Library", "/private/var/mobile/Library/x", None),
        ("literal", "/private/var/${X}/a", "/private/var/m/a", None),
        ("literal", "/private/var/${X}/a", "/usr/lib/a", False),
        ("regex", "^${HOME}/a$", "/h/a", None),
    ],
)
def test_match_text(kind: str, pattern: str, value: str, expected: Optional[bool]) -> None:
    assert match_text(kind, pattern, value, {}) is expected


def test_match_text_replaces_the_variables_it_is_given() -> None:
    assert match_text("subpath", "${HOME}/Library", "/private/var/mobile/Library/x", {"HOME": "/private/var/mobile"})
    assert (
        match_text("subpath", "${HOME}/Library", "/private/var/root/Library/x", {"HOME": "/private/var/mobile"})
        is False
    )


def test_read_argument() -> None:
    assert read_argument('(literal "/a \\"b\\"\\\\")') == ("literal", [("string", '/a "b"\\')])
    assert read_argument('(regex #"^/a\\.b\\"$")') == ("regex", [("regex", '^/a\\.b"$')])
    assert read_argument("(vnode-type REGULAR-FILE SYMLINK)") == (
        "vnode-type",
        [("symbol", "REGULAR-FILE"), ("symbol", "SYMLINK")],
    )
    assert read_argument("com.apple.key") == ("", [("symbol", "com.apple.key")])


def test_a_value_decides_the_tests_of_its_filter() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny", "(with no-report)")
    below = b.test("path", ['(subpath "/a")', '(literal "/c")'], allow, deny)
    root = b.test("path", ['(literal "/a/secret")'], deny, below)
    b.profile("p", {"file-read-data": root})

    def verdict(path: str) -> str:
        return Query(b.graph, {"path": [path]}).check("p", "file-read-data").verdict

    assert [verdict(path) for path in ("/a/b", "/c", "/a/secret", "/d")] == ["allow", "allow", "deny", "deny"]
    result = Query(b.graph, {"path": ["/d"]}).check("p", "file-read-data")
    assert [(o.decision, o.modifiers, o.profile, o.conditions) for o in result.outcomes] == [
        ("deny", ["(with no-report)"], "p", [[]])
    ]


def test_a_test_which_is_not_decided_is_a_condition() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    extension = b.test("extension", ['(extension "com.apple.app-sandbox.read")'], allow, deny)
    root = b.test(
        "global-name", ['(global-name "com.apple.a")', '(global-name-prefix "com.apple.b.")'], allow, extension
    )
    b.profile("p", {"mach-lookup": root})

    assert Query(b.graph, {"global-name": ["com.apple.b.c"]}).check("p", "mach-lookup").verdict == "allow"
    result = Query(b.graph, {"global-name": ["com.apple.z"]}).check("p", "mach-lookup")
    assert result.verdict == "conditional"
    assert {o.decision: _ways(o) for o in result.outcomes} == {
        "allow": [[('(extension "com.apple.app-sandbox.read")', True)]],
        "deny": [[('(extension "com.apple.app-sandbox.read")', False)]],
    }
    # Nothing is told about the name: only the arguments which may still match are conditions
    result = Query(b.graph).check("p", "mach-lookup")
    assert result.outcomes[0].conditions[0] == [
        Condition("global-name", ('(global-name "com.apple.a")', '(global-name-prefix "com.apple.b.")'), True)
    ]
    # A process holding no extension
    assert (
        Query(b.graph, {"global-name": ["com.apple.z"]}, filters={"extension": False}).check("p", "mach-lookup").verdict
        == "deny"
    )
    # An argument which is assumed
    assumed = Query(b.graph, {"global-name": ["com.apple.z"]}, {'(extension "com.apple.app-sandbox.read")': True})
    assert assumed.check("p", "mach-lookup").verdict == "allow"


def test_a_test_leading_to_the_same_decision_either_way_is_no_condition() -> None:
    b = Builder()
    allow = b.decision("allow")
    root = b.test("extension", ['(extension "a")'], allow, b.test("extension", ['(extension "b")'], allow, allow))
    b.profile("p", {"default": root})

    result = Query(b.graph).check("p", "default")
    assert result.verdict == "allow" and result.outcomes[0].conditions == [[]]


def test_a_constant_is_not_compared_with_its_number() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    b.profile("p", {"syscall-unix": b.test("syscall-number", ["(syscall-number SYS_read 400)"], allow, deny)})

    def verdict(value: str) -> str:
        return Query(b.graph, {"syscall-number": [value]}).check("p", "syscall-unix").verdict

    assert [verdict(value) for value in ("SYS_read", "400", "SYS_write", "3")] == [
        "allow",
        "allow",
        "conditional",
        "conditional",
    ]


def test_only_the_filters_testing_a_single_value_take_one() -> None:
    with pytest.raises(ValueError, match="process-attribute"):
        Query(Builder().graph, {"process-attribute": ["is-sandboxed"]})


def test_a_delegated_decision_is_the_one_of_the_parent() -> None:
    b = Builder()
    allow, deny, delegate = b.decision("allow"), b.decision("deny"), b.decision("delegate")
    flagged = b.test("profile-flag", ['(profile-flag "common-rules")'], allow, deny)
    b.profile("baseline", {"mach-lookup": b.test("global-name", ['(global-name "com.apple.shared")'], flagged, deny)})
    own = b.test("global-name", ['(global-name "com.apple.own")'], allow, delegate)
    b.profile("with-flag", {"mach-lookup": own}, parent="baseline", flags=["common-rules"])
    b.profile("without-flag", {"mach-lookup": own}, parent="baseline")
    b.profile("other", {"mach-lookup": deny}, flags=["unrelated"])

    def check(profile: str, name: str) -> tuple[str, str]:
        result = Query(b.graph, {"global-name": [name]}).check(profile, "mach-lookup")
        return result.verdict, result.outcomes[0].profile

    assert check("with-flag", "com.apple.own") == ("allow", "with-flag")
    # The rules of the parent are asked with the flags of the profile itself
    assert check("with-flag", "com.apple.shared") == ("allow", "baseline")
    assert check("without-flag", "com.apple.shared") == ("deny", "baseline")
    assert check("with-flag", "com.apple.none") == ("deny", "baseline")
    # A flag which no profile enables is set some other way
    b.nodes[flagged].arguments = ['(profile-flag "disable-enforcement")']
    assert check("with-flag", "com.apple.shared")[0] == "conditional"


def test_the_entitlements_of_a_process_decide_the_tests_about_them() -> None:
    b = Builder()
    allow, deny, container = (
        b.decision("allow"),
        b.decision("deny"),
        b.decision("allow", '(with default-sandbox "container")'),
    )
    present = b.test("%entitlement-is-present", ['(%entitlement-is-present "com.apple.present")'], allow, deny)
    boolean = b.test("%entitlement-is-bool-true", ['(require-entitlement "com.apple.bool")'], allow, present)
    string = b.test("%entitlement-string", ['(entitlement-value-prefix "com.apple.")'], container, boolean)
    true = b.test("%entitlement-boolean", ["(entitlement-value #t)"], container, string)
    b.profile("p", {"default": b.test("%entitlement-load", ["com.apple.required"], true, boolean)})

    def check(entitlements: Optional[dict[str, Any]]) -> tuple[str, list[str]]:
        result = Query(b.graph, entitlements=entitlements).check("p", "default")
        return result.verdict, result.outcomes[0].modifiers

    assert check(None)[0] == "conditional"
    assert check({}) == ("deny", [])
    assert check({"com.apple.required": True}) == ("allow", ['(with default-sandbox "container")'])
    assert check({"com.apple.required": "com.apple.app"}) == ("allow", ['(with default-sandbox "container")'])
    assert check({"com.apple.required": False, "com.apple.bool": True}) == ("allow", [])
    assert check({"com.apple.bool": "yes", "com.apple.present": 1}) == ("allow", [])
    # A process which is told to have none of the entitlements
    assert Query(b.graph, filters={"%entitlement": False}).check("p", "default").verdict == "deny"


def test_the_ways_of_an_answer_are_limited() -> None:
    b = Builder()
    node = b.decision("deny")
    for i in range(10):
        node = b.test("extension", [f'(extension "{i}")'], b.decision("allow", f"(with report {i})"), node)
    b.profile("p", {"default": node})

    result = Query(b.graph, limit=4).check("p", "default")
    assert result.truncated and result.verdict == "conditional"
    assert sum(len(outcome.conditions) for outcome in result.outcomes) == 4
    assert not Query(b.graph).check("p", "default").truncated


def test_a_deep_graph_is_walked() -> None:
    b = Builder()
    node = b.decision("deny")
    allow = b.decision("allow")
    for i in range(5000):
        node = b.test("global-name", [f'(global-name "com.apple.{i}")'], allow, node)
    b.profile("p", {"mach-lookup": node})

    assert Query(b.graph, {"global-name": ["com.apple.0"]}).check("p", "mach-lookup").verdict == "allow"
    assert Query(b.graph, {"global-name": ["com.apple.x"]}).check("p", "mach-lookup").verdict == "deny"


def test_message_filters_are_part_of_the_decision() -> None:
    b = Builder()
    deny = b.decision("deny")
    filtered = b.test("message-number", ["(message-number 3 4)"], b.decision("allow"), deny)
    allow = b.decision("allow", message_filters=[("iokit-external-method", filtered)])
    b.profile("p", {"iokit-open-user-client": allow})

    (outcome,) = Query(b.graph, {"message-number": ["4"]}).check("p", "iokit-open-user-client").outcomes
    assert [o.decision for o in outcome.message_filters["iokit-external-method"]] == ["allow"]
    (outcome,) = Query(b.graph, {"message-number": ["5"]}).check("p", "iokit-open-user-client").outcomes
    assert [o.decision for o in outcome.message_filters["iokit-external-method"]] == ["deny"]


def test_who_can() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    b.profile("always", {"mach-lookup": allow})
    b.profile("never", {"mach-lookup": deny})
    b.profile("named", {"mach-lookup": b.test("global-name", ['(global-name "com.apple.a")'], allow, deny)})
    b.profile("extended", {"mach-lookup": b.test("extension", ['(extension "x")'], allow, deny)})

    def who(name: str, **kwargs: Any) -> dict[str, str]:
        return {r.profile: r.verdict for r in Query(b.graph, {"global-name": [name]}, **kwargs).who_can("mach-lookup")}

    assert who("com.apple.a") == {"always": "allow", "named": "allow", "extended": "conditional"}
    assert who("com.apple.b", filters={"extension": False}) == {"always": "allow"}


def test_the_extensions_a_process_holds_decide_the_tests_about_them() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    held = b.test("extension", ['(extension "com.apple.sandbox.container")'], allow, deny)
    b.profile("p", {"default": b.test("extension", ['(extension "com.apple.other")'], allow, held)})
    of_class = b.test("extension-class", ['(extension-class-prefix "com.apple.sandbox.")'], allow, deny)
    b.profile("classes", {"default": of_class})

    def verdict(profile: str, extensions: list[str]) -> str:
        return Query(b.graph, extensions=extensions).check(profile, "default").verdict

    assert verdict("p", ["com.apple.sandbox.container"]) == "allow"
    assert verdict("p", []) == "deny"
    assert verdict("p", ["com.apple.unrelated"]) == "deny"
    # Which extension a class is tested on is not known, unless none of them is of the class
    assert verdict("classes", ["com.apple.sandbox.container"]) == "conditional"
    assert verdict("classes", ["com.apple.unrelated"]) == "deny"


def test_an_answer_tells_what_would_settle_it() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    extension = b.test("extension", ['(extension "x")'], allow, deny)
    home = b.test("path", ['(subpath "${HOME}/a")'], extension, deny)
    b.profile("p", {"file-read-data": b.test("vnode-type", ["(vnode-type REGULAR-FILE)"], home, deny)})

    assert Query(b.graph).check("p", "file-read-data").unsettled == [
        "vnode-type=",
        "path=",
        "${HOME}",
        '(extension "x")',
    ]
    given = Query(b.graph, {"path": ["/h/a/b"], "vnode-type": ["REGULAR-FILE"]}, variables={"HOME": "/h"})
    assert given.check("p", "file-read-data").unsettled == ['(extension "x")']
    # Nothing is unsettled once every way leads to the same decision
    assert Query(b.graph, filters={"extension": False}).check("p", "file-read-data").unsettled == []


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        ('(literal "/dev/null")', '(subpath "/private/var")', True),
        ('(literal "/private/var/a")', '(subpath "/private/var")', False),
        ('(subpath "/private/var")', '(subpath "/private/var/mobile")', False),
        ('(subpath "/usr")', '(prefix "/private/")', True),
        ('(regex #"^/private/var/[^/]+/Documents")', '(subpath "/usr")', True),
        ('(regex #"^/private/var/[^/]+/Documents")', '(subpath "/private/var/mobile")', False),
        # What a regex may start with otherwise
        ('(regex #"^/usr|^/private")', '(subpath "/private")', False),
        ('(regex #"^/usr?")', '(subpath "/us")', False),
        ('(regex #"/usr")', '(subpath "/private")', False),
        ('(regex #"^/a\\(|/b")', '(subpath "/b")', False),
        # A variable which is not given is anything
        ('(subpath "${HOME}")', '(subpath "/usr")', False),
        ('(subpath "${HOME}")', '(subpath "/usr")', False),
    ],
)
def test_disjoint(first: str, second: str, expected: bool) -> None:
    assert disjoint("path", first, second, {}) is expected
    assert disjoint("path", second, first, {}) is expected


def test_a_class_has_several_names() -> None:
    first, second = '(iokit-registry-entry-class "IOService")', '(iokit-registry-entry-class "IOSurfaceRoot")'
    assert not disjoint("iokit-registry-entry-class", first, second, {})
    assert disjoint("global-name", '(global-name "a")', '(global-name "b")', {})


def test_a_way_no_value_can_take_is_left_out() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    # The compiled graph may test another name after one matched
    second = b.test("global-name", ['(global-name "com.apple.b")'], allow, b.decision("allow", "(with report)"))
    under = b.test("global-name", ['(global-name-prefix "com.apple.")'], deny, allow)
    b.profile("p", {"mach-lookup": b.test("global-name", ['(global-name "com.apple.a")'], second, under)})

    result = Query(b.graph).check("p", "mach-lookup")
    ways = {(o.decision, tuple(o.modifiers)): _ways(o) for o in result.outcomes}
    assert ways == {
        ("allow", ("(with report)",)): [
            [('(global-name "com.apple.a")', True), ('(global-name "com.apple.b")', False)]
        ],
        ("deny", ()): [[('(global-name "com.apple.a")', False), ('(global-name-prefix "com.apple.")', True)]],
        # Not through a name being both com.apple.a and com.apple.b
        ("allow", ()): [[('(global-name "com.apple.a")', False), ('(global-name-prefix "com.apple.")', False)]],
    }


def test_contains() -> None:
    assert contains("path", '(prefix "/private/var/")', '(regex #"^/private/var/mobile/[^/]+$")', {})
    assert contains("path", '(subpath "/private/var")', '(literal "/private/var")', {})
    assert not contains("path", '(subpath "/private/var")', '(prefix "/private/var")', {})
    assert contains("path", '(subpath "${HOME}")', '(subpath "/h/a")', {"HOME": "/h"})
    assert not contains("path", '(subpath "${HOME}")', '(subpath "/h/a")', {})
    assert contains("global-name", '(global-name-prefix "com.apple.")', '(global-name "com.apple.a")', {})


def test_a_compact_answer_leaves_out_what_its_other_tests_tell() -> None:
    b = Builder()
    allow, deny = b.decision("allow"), b.decision("deny")
    documents = b.test("path", ['(regex #"^/private/var/mobile/[^/]+/Documents(/|$)")'], allow, deny)
    var = b.test("path", ['(prefix "/private/var/")'], documents, deny)
    inbox = b.test("path", ['(subpath "/private/var/mobile/a/Documents/Inbox")'], deny, var)
    b.profile("p", {"file-write-data": b.test("path", ['(literal "/dev/null")'], allow, inbox)})

    def allowed(compact: bool) -> list[list[tuple[str, bool]]]:
        result = Query(b.graph, compact=compact).check("p", "file-write-data", "allow")
        return [way for outcome in result.outcomes for way in _ways(outcome)]

    assert allowed(True) == [
        [('(literal "/dev/null")', True)],
        [
            ('(subpath "/private/var/mobile/a/Documents/Inbox")', False),
            ('(regex #"^/private/var/mobile/[^/]+/Documents(/|$)")', True),
        ],
    ]
    assert len(allowed(False)[1]) == 4


def test_sandbox_is_asked_by_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allow, deny = GraphNode(0, decision="allow"), GraphNode(1, decision="deny")
    lookup = GraphNode(2, "global-name", ['(global-name "com.apple.a")'], 0, 1)
    profile = GraphProfile("daemon", None, [], {"default": 1, "mach-lookup": 2})
    graph = Graph([profile], {0: allow, 1: deny, 2: lookup})
    monkeypatch.setattr(sandbox, "load_graphs", lambda data, names: dict.fromkeys(names, graph))
    monkeypatch.setattr(sandbox, "find_sandbox_data", lambda kernel: None)
    kernel = tmp_path / "kernelcache"
    kernel.write_bytes(b"\xcf\xfa\xed\xfe kernel")

    opened = Sandbox.open(kernel)
    assert (opened.name, opened.root, opened.profiles()) == ("kernelcache", None, ["daemon"])
    answers = opened.check("mach-lookup", {"global-name": "com.apple.a"}, profile="daemon", platform=False)
    assert {collection: result.verdict for collection, result in answers.items()} == {"builtin": "allow"}
    assert [result.verdict for result in opened.who_can("mach-lookup", {"global-name": "com.apple.b"})] == []
    # What is wrongly asked tells what may be asked
    with pytest.raises(LookupError, match="did you mean mach-lookup"):
        opened.check("mach-lookupp", profile="daemon")
    with pytest.raises(LookupError, match="extracted IPSW"):
        opened.check("mach-lookup", process="daemon")
    with pytest.raises(FileNotFoundError):
        Sandbox.open(tmp_path / "missing")
    # Where it is allowed: the names it is allowed for
    (result,) = opened.where("mach-lookup", profile="daemon", platform=False, of="global-name").values()
    assert [(o.decision, _ways(o)) for o in result.outcomes] == [("allow", [[('(global-name "com.apple.a")', True)]])]
    assert result.unsettled == []
    with pytest.raises(ValueError, match="is what is asked about"):
        opened.where("mach-lookup", {"global-name": "com.apple.a"}, profile="daemon", of="global-name")
    with pytest.raises(ValueError, match="no extension"):
        opened.check("mach-lookup", profile="daemon", no_extension=True, extensions=["x"])


def test_ways_differing_by_a_test_which_must_match_are_merged() -> None:
    a, b, c = (Condition("path", (f'(subpath "/{name}")',), True) for name in "abc")
    not_c = Condition("path", c.arguments, False)
    merged = merge([[a, c], [b, c], [a, not_c], [c]])
    assert merged == [[Condition("path", (*a.arguments, *b.arguments), True), c], [a, not_c], [c]]
    # Tests which must not match are not merged: either way is "not (a and b)", which no single test says
    assert merge([[not_c, a], [Condition("path", b.arguments, False), a]]) == [
        [not_c, a],
        [Condition("path", b.arguments, False), a],
    ]


def test_a_lookup_has_one_kind_of_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allow, deny = GraphNode(0, decision="allow"), GraphNode(1, decision="deny")
    lookup = GraphNode(2, "global-name", ['(global-name "com.apple.a")'], 0, 1)
    local = GraphNode(3, "local-name", ['(local-name "com.apple.b")'], 0, 2)
    profile = GraphProfile("daemon", None, [], {"default": 1, "mach-lookup": 3})
    graph = Graph([profile], {0: allow, 1: deny, 2: lookup, 3: local})
    monkeypatch.setattr(sandbox, "load_graphs", lambda data, names: dict.fromkeys(names, graph))
    monkeypatch.setattr(sandbox, "find_sandbox_data", lambda kernel: None)
    kernel = tmp_path / "kernelcache"
    kernel.write_bytes(b"\xcf\xfa\xed\xfe kernel")
    opened = Sandbox.open(kernel)

    assert sandbox.exclusive(["global-name"]) == ["local-name", "xpc-service-name"]
    # A global name is no local name
    (result,) = opened.check("mach-lookup", {"global-name": "com.apple.a"}, profile="daemon", platform=False).values()
    assert result.verdict == "allow"
    (result,) = opened.where("mach-lookup", profile="daemon", platform=False, of="global-name").values()
    assert [_ways(o) for o in result.outcomes] == [[[('(global-name "com.apple.a")', True)]]]


def test_a_compact_answer_leaves_out_the_arguments_another_test_rules_out() -> None:
    graph = Graph([], {})
    under = Condition("path", ('(subpath "${HOME}")',), True)
    either = Condition("path", ('(subpath "/private/var/logs")', '(subpath "${HOME}/Library/Logs")'), True)
    query = Query(graph, variables={"HOME": "/private/var/mobile"}, compact=True)
    # /private/var/logs is not under the home: the other argument is the one which matches, and it tells the first
    assert query._simplify([under, either]) == [Condition("path", ('(subpath "${HOME}/Library/Logs")',), True)]
    # Nor has it to rule out a value which is not under the home
    not_either = Condition("path", either.arguments, False)
    assert query._simplify([under, not_either]) == [
        under,
        Condition("path", ('(subpath "${HOME}/Library/Logs")',), False),
    ]
