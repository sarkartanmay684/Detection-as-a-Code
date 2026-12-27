"""Fixture tests for this repository's Sigma subset. Run with pytest or unittest.

The YAML supplies the selectors, condition expressions, correlation references,
keys, time windows and thresholds. Only the fixture expectations live in tests.
This is not a SIEM: timestamps use rolling windows, not backend time buckets.
"""
import ast
import re
import unittest
from bisect import bisect_left
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import yaml

TESTS = Path(__file__).resolve().parent
RULES = TESTS.parent / "rules"
PAM = TESTS / "negative" / "pam_format_regression.log"
FIELDS = {"message", "user", "src_ip", "service", "product"}

# These are log parsing patterns, not rule selectors.
ISO = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?")
SYSLOG = re.compile(r"^([A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d)\b")
AUDIT = re.compile(r"\baudit\((\d{10}(?:\.\d+)?)")
SOURCE = re.compile(r"\b(?:rhost=|addr=|from\s+)((?:\d{1,3}\.){3}\d{1,3})(?=\s|;|$)", re.I)
ACCOUNT = re.compile(
    r'\b(?:user=|acct="|for\s+(?:invalid user\s+)?(?=\S+\s+from\b))([^\s;"]+)', re.I
)
SERVICE = re.compile(r"(?:^|\s)([A-Za-z_][\w.-]*)(?:\([^)]*\))?(?:\[\d+\])?:(?=\s|$)")


def timestamp(line):
    if match := SYSLOG.search(line):
        # A fixed leap year is sufficient for the yearless samples in this lab.
        return datetime.strptime("2000 " + match[1], "%Y %b %d %H:%M:%S")
    if match := ISO.search(line):
        dt = datetime.fromisoformat(match[0])
        return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt
    if match := AUDIT.search(line):
        return datetime.fromtimestamp(float(match[1]), timezone.utc).replace(tzinfo=None)
    raise ValueError(f"Unrecognized timestamp: {line[:45]!r}")


def parse_event(line):
    def field(pattern):
        found = pattern.search(line)
        return found[1] if found else None

    return {
        "message": line,
        "timestamp": timestamp(line),
        "product": "linux",
        "service": field(SERVICE),
        "src_ip": field(SOURCE),
        "user": field(ACCOUNT),
    }


def events(path):
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    sample = [parse_event(line.strip()) for line in lines if line.strip()]
    if not sample:
        raise ValueError(f"No log events in {path}")
    return sample


def condition_test(expression, selections):
    """Compile only named selections, 1/all of, parentheses, and/or/not."""

    def expand(match):
        count, pattern = match.groups()
        names = [n for n in selections if pattern == "them" or fnmatchcase(n, pattern)]
        if not names:
            raise ValueError(f"No selection matches {pattern!r}")
        joiner = " or " if count == "1" else " and "
        return "(" + joiner.join(names) + ")"

    expression = re.sub(r"\b(1|all)\s+of\s+([\w*]+)", expand, expression.strip())

    def build(node):
        if isinstance(node, ast.Name) and node.id in selections:
            return selections[node.id]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            child = build(node.operand)
            return lambda event: not child(event)
        if isinstance(node, ast.BoolOp):
            children = [build(part) for part in node.values]
            combine = all if isinstance(node.op, ast.And) else any
            return lambda event: combine(child(event) for child in children)
        raise ValueError(f"Unknown selection or unsupported condition: {expression}")

    # Read a syntax tree; never execute YAML as Python code.
    return build(ast.parse(expression, mode="eval").body)


def field_test(key, expected):
    name, _, modifier = key.partition("|")
    if name not in FIELDS:
        raise ValueError(f"Unsupported event field: {name}")
    if modifier not in {"", "contains"}:
        raise ValueError(f"Unsupported modifier: {key}")
    values = expected if isinstance(expected, list) else [expected]
    if not values or not all(isinstance(v, str) and not re.search(r"[*?\\]", v) for v in values):
        raise ValueError(f"Expected literal strings for {key}: {expected!r}")
    needles = tuple(v.casefold() for v in values)

    def check(event):
        if event.get(name) is None:
            return False
        actual = event[name].casefold()
        if modifier == "contains":
            return any(needle in actual for needle in needles)
        return actual in needles

    return check


def selection_test(mapping):
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError(f"Expected a non-empty field map, got {mapping!r}")
    checks = [field_test(key, value) for key, value in mapping.items()]
    return lambda event: all(check(event) for check in checks)


def detection_test(doc):
    source = {k: v for k, v in doc["logsource"].items() if k != "definition"}
    source_ok = selection_test(source)
    detection = dict(doc["detection"])
    condition = detection.pop("condition")
    selectors = {name: selection_test(mapping) for name, mapping in detection.items()}
    match = condition_test(condition, selectors)
    return lambda event: source_ok(event) and match(event)


def correlate(config, streams):
    """Return one hit per qualifying input time. A nested hit carries its group fields."""
    extra = set(config) - {"type", "rules", "group-by", "timespan", "condition", "generate"}
    if extra:
        raise ValueError(f"Unsupported correlation keys: {extra}")
    kind = config["type"]
    keys = config["group-by"]
    if not isinstance(keys, list) or not keys or not set(keys) <= FIELDS:
        raise ValueError(f"Unsupported group-by: {keys}")
    span = re.fullmatch(r"([1-9]\d*)([smhd])", str(config["timespan"]))
    if not span:
        raise ValueError(f"Invalid timespan: {config['timespan']}")
    unit = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[span[2]]
    duration = timedelta(**{unit: int(span[1])})

    if kind == "temporal_ordered":
        # Project subset: two steps, both required, strictly increasing event time.
        if "condition" in config or len(streams) != 2:
            raise ValueError("Expected two ordered steps and no optional condition")
        first, second = config["rules"]
        starts = defaultdict(list)
        for event in streams[first]:
            group = tuple(event.get(k) for k in keys)
            if all(group):
                starts[group].append(event["timestamp"])
        for times in starts.values():
            times.sort()
        for event in sorted(streams[second], key=lambda e: e["timestamp"]):
            group = tuple(event.get(k) for k in keys)
            now = event["timestamp"]
            times = starts.get(group, ())
            # Ignore ties, but keep an earlier qualifying hit if there is one.
            previous = bisect_left(times, now) - 1
            if previous >= 0 and now - times[previous] <= duration:
                yield {"timestamp": now, **dict(zip(keys, group))}
        return

    # For temporal, count different referenced rules, never raw failures.
    distinct = None
    if kind == "temporal":
        if "condition" in config or len(streams) < 2:
            raise ValueError("Only unordered temporal with all references is supported")
        threshold = len(streams)
    elif kind in ("event_count", "value_count"):
        condition = dict(config["condition"])
        if kind == "value_count":
            distinct = condition.pop("field")
            if distinct not in FIELDS:
                raise ValueError(f"Unsupported value_count field: {distinct}")
        threshold = condition.get("gte")
        if set(condition) != {"gte"} or type(threshold) is not int or threshold < 1:
            raise ValueError("This project supports only positive integer gte thresholds")
        if len(streams) != 1:
            raise ValueError("Count rules require one reference in this project")
    else:
        raise ValueError(f"Unsupported correlation type: {kind}")

    timeline = [(e["timestamp"], name, e) for name, stream in streams.items() for e in stream]
    windows = defaultdict(deque)
    counts = defaultdict(Counter)
    for now, name, event in sorted(timeline, key=lambda row: row[0]):
        group = tuple(event.get(k) for k in keys)
        value = event.get(distinct) if distinct else name
        if not all(group) or not value:
            continue  # Never combine unparsed users or addresses into one group.
        window, seen = windows[group], counts[group]
        while window and now - window[0][0] > duration:
            _, old = window.popleft()
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
        window.append((now, value))
        seen[value] += 1
        count = len(window) if kind == "event_count" else len(seen)
        if count >= threshold:
            yield {"timestamp": now, **dict(zip(keys, group))}


class RuleSet:
    """Resolve names across files, including references to other correlations."""

    def __init__(self, directory=RULES):
        self.files = {}
        self.index = {}
        for path in sorted(directory.glob("*.yml")):
            with path.open(encoding="utf-8-sig") as stream:
                docs = [doc for doc in yaml.safe_load_all(stream) if doc is not None]
            if not docs:
                raise ValueError(f"No YAML documents in {path}")
            self.files[path.name] = docs
            for doc in docs:
                if ("detection" in doc) == ("correlation" in doc):
                    raise ValueError(f"Expected one detection or correlation: {path}")
                for key in ("id", "name"):
                    if key in doc:
                        name = str(doc[key])
                        if name in self.index:
                            raise ValueError(f"Duplicate rule identifier: {name}")
                        self.index[name] = doc

    def hits(self, name, sample, trail=()):
        if name in trail:
            raise ValueError(f"Circular correlation reference: {trail + (name,)}")
        if name not in self.index:
            raise ValueError(f"Unknown rule reference: {name}")
        doc = self.index[name]
        if "detection" in doc:
            match = detection_test(doc)
            return [event for event in sample if match(event)]
        config = doc["correlation"]
        refs = config["rules"]
        if not isinstance(refs, list) or not refs or len(set(refs)) != len(refs):
            raise ValueError(f"Expected distinct rule references: {refs!r}")
        streams = {ref: self.hits(ref, sample, trail + (name,)) for ref in refs}
        return list(correlate(config, streams))

    def matches(self, filename, sample):
        # Helper selections must not count as final alerts on their own.
        docs = self.files[filename]
        outputs = [doc for doc in docs if "correlation" in doc] or docs
        if len(outputs) != 1:
            raise ValueError(f"Expected one final detection in {filename}")
        return bool(self.hits(str(outputs[0]["id"]), sample))


# Use standard unittest methods so the same tests run with pytest and unittest.
# This mixin has no rule-specific detection logic. The file mapping is the oracle.
class RuleChecks:
    def setUp(self):
        self.rules = RuleSet()
        self.filename = self.stem + ".yml"

    def test_rule_metadata(self):
        for doc in self.rules.files[self.filename]:
            UUID(str(doc["id"]))
            self.assertIn(self.technique, doc["tags"])
            self.assertTrue(doc["falsepositives"])
            self.assertIn(doc["level"], {"informational", "low", "medium", "high", "critical"})

    def test_positive(self):
        sample = events(TESTS / "positive" / (self.stem + ".log"))
        self.assertTrue(self.rules.matches(self.filename, sample), self.filename)

    def check_negative(self, fixture):
        sample = events(TESTS / "negative" / fixture)
        self.assertFalse(self.rules.matches(self.filename, sample), (self.filename, fixture))

    def test_negative_normal_login(self):
        self.check_negative("normal_successful_login.log")

    def test_negative_sudo(self):
        self.check_negative("sudo_usage.log")

    def test_negative_cron(self):
        self.check_negative("cron_authentication.log")


class TestBruteForce(RuleChecks, unittest.TestCase):
    stem, technique = "ssh_brute_force", "attack.t1110.001"


class TestPasswordSpray(RuleChecks, unittest.TestCase):
    stem, technique = "ssh_password_spray", "attack.t1110.003"


class TestLoginCorrelation(RuleChecks, unittest.TestCase):
    stem, technique = "successful_auth_after_failures", "attack.t1078"


class TestDirectRoot(RuleChecks, unittest.TestCase):
    stem, technique = "root_login_attempt", "attack.t1078.003"


class TestUserCreation(RuleChecks, unittest.TestCase):
    stem, technique = "user_account_created", "attack.t1136.001"


class TestRegressions(unittest.TestCase):
    brute = "ssh_brute_force.yml"
    spray = "ssh_password_spray.yml"
    login = "successful_auth_after_failures.yml"

    def setUp(self):
        # Mutable documents are private to each test. Do not edit repository YAML.
        self.rules = RuleSet()

    def test_uuids_are_unique(self):
        ids = [UUID(str(doc["id"])) for docs in self.rules.files.values() for doc in docs]
        self.assertEqual(len(ids), len(set(ids)))

    def test_pam_format_regression(self):
        sample = events(PAM)
        self.assertEqual(len(sample), 1)
        self.assertIn("pam_unix(sshd:auth)", sample[0]["message"])
        # Prove that the base event was recognized, not silently discarded.
        self.assertEqual(self.rules.hits("linux_ssh_failed_authentication", sample), sample)
        for filename in self.rules.files:
            self.assertFalse(self.rules.matches(filename, sample), filename)

    def test_pam_fields(self):
        record, = events(PAM)
        self.assertEqual(record["user"], "spray01")
        self.assertEqual(record["src_ip"], "192.168.126.129")
        self.assertEqual(record["service"], "sshd")

    def test_yaml_threshold_change(self):
        # These are test inputs, NOT thresholds used by the evaluator.
        docs = self.rules.files[self.brute]
        sample = events(TESTS / "positive" / "ssh_brute_force.log")[:10]
        self.assertEqual(len(sample), 10)
        with TemporaryDirectory() as temp:
            path = Path(temp) / self.brute
            for limit in (5, 10):
                docs[-1]["correlation"]["condition"]["gte"] = limit
                path.write_text(yaml.safe_dump_all(docs), encoding="utf-8")
                loaded = RuleSet(path.parent)
                self.assertFalse(loaded.matches(self.brute, sample[:limit - 1]))
                self.assertTrue(loaded.matches(self.brute, sample[:limit]))

    def test_yaml_selection_change(self):
        record = events(PAM)
        base = self.rules.index["linux_ssh_failed_authentication"]["detection"]
        base["selection_failure"]["message|contains"] = ["nonexistent marker"]
        self.assertFalse(self.rules.hits("linux_ssh_failed_authentication", record))
        base["condition"] = "selection_service"
        self.assertTrue(self.rules.hits("linux_ssh_failed_authentication", record))

    def test_yaml_group_and_missing_fields(self):
        config = self.rules.index["linux_ssh_repeated_failures"]["correlation"]
        config["condition"] = {"gte": 2}
        row, = events(PAM)
        different = [row, dict(row, user="different")]
        self.assertFalse(self.rules.matches(self.brute, different))
        config["group-by"] = ["src_ip"]
        self.assertTrue(self.rules.matches(self.brute, different))
        self.assertFalse(self.rules.matches(self.brute, [dict(row, src_ip=None)] * 2))

    def test_yaml_rolling_window(self):
        config = self.rules.index["linux_ssh_repeated_failures"]["correlation"]
        config.update(timespan="2m", condition={"gte": 2})
        row, = events(PAM)
        later = dict(row, timestamp=row["timestamp"] + timedelta(seconds=120))
        self.assertTrue(self.rules.matches(self.brute, [later, row]))
        config["timespan"] = "119s"
        self.assertFalse(self.rules.matches(self.brute, [later, row]))

    def test_yaml_distinct_field(self):
        config = self.rules.files[self.spray][0]["correlation"]
        config["condition"]["gte"] = 2
        row, = events(PAM)
        self.assertFalse(self.rules.matches(self.spray, [row, row]))
        sample = [row, dict(row, user="second")]
        self.assertTrue(self.rules.matches(self.spray, sample))
        config["condition"]["field"] = "src_ip"
        self.assertFalse(self.rules.matches(self.spray, sample))

    def test_temporal_reversed_timestamps(self):
        # Reversing list order alone would not change the event chronology.
        sample = events(TESTS / "positive" / "successful_auth_after_failures.log")
        failures, success = sample[:-1], sample[-1]
        before = min(e["timestamp"] for e in failures) - timedelta(seconds=1)
        earlier_success = dict(success, timestamp=before)
        self.assertFalse(self.rules.matches(self.login, [earlier_success, *failures]))
        # Test grouping with a valid later time; otherwise timing alone rejects it.
        for change in ({"user": "other"}, {"src_ip": "192.0.2.1"}, {"user": None}):
            unrelated = dict(success, **change)
            self.assertFalse(self.rules.matches(self.login, [unrelated, *failures]), change)

    def ordered_sample(self):
        sample = events(TESTS / "positive" / "successful_auth_after_failures.log")
        failure, success = sample[0], sample[-1]
        start = failure["timestamp"]
        return (lambda seconds: dict(failure, timestamp=start + timedelta(seconds=seconds)),
                lambda seconds: dict(success, timestamp=start + timedelta(seconds=seconds)))

    def test_temporal_success_before_threshold_or_tied(self):
        fail, login = self.ordered_sample()
        failures = [fail(t) for t in (0, 1, 2, 3, 5)]
        self.assertFalse(self.rules.matches(self.login, [*failures, login(4)]))
        self.assertFalse(self.rules.matches(self.login, [*failures, login(5)]))
        self.assertTrue(self.rules.matches(self.login, [*failures, login(6)]))

    def test_temporal_event_time_not_file_order(self):
        fail, login = self.ordered_sample()
        failures = [fail(t) for t in (0, 1, 2, 3, 4)]
        self.assertTrue(self.rules.matches(self.login, [login(5), *reversed(failures)]))
        self.assertFalse(self.rules.matches(self.login, [*failures, login(-1)]))

    def test_temporal_rolling_window_boundaries(self):
        fail, login = self.ordered_sample()
        four = [fail(t) for t in (0, 1, 2, 3)]
        self.assertTrue(self.rules.matches(self.login, [*four, fail(300), login(1200)]))
        self.assertFalse(self.rules.matches(self.login, [*four, fail(301), login(302)]))
        self.assertFalse(self.rules.matches(self.login, [*four, fail(300), login(1201)]))

    def test_temporal_only_later_success_is_a_hit(self):
        fail, login = self.ordered_sample()
        sample = [login(-1), *[fail(t) for t in range(6)], login(4), login(5)]
        name = self.rules.files[self.login][-1]["name"]
        hits = self.rules.hits(name, sample)
        self.assertEqual([e["timestamp"] for e in hits], [login(5)["timestamp"]])

    def test_temporal_uses_reference_order_from_yaml(self):
        fail, login = self.ordered_sample()
        config = self.rules.files[self.login][-1]["correlation"]
        self.assertEqual(config["type"], "temporal_ordered")
        config["rules"].reverse()  # In memory only.
        failures = [fail(t) for t in range(5)]
        self.assertFalse(self.rules.matches(self.login, [*failures, login(5)]))
        self.assertTrue(self.rules.matches(self.login, [login(-1), *failures]))

    def test_temporal_window_and_nested_threshold(self):
        sample = events(TESTS / "positive" / "successful_auth_after_failures.log")
        outer = self.rules.files[self.login][-1]["correlation"]
        self.assertTrue(self.rules.matches(self.login, sample))
        outer["timespan"] = "1s"
        self.assertFalse(self.rules.matches(self.login, sample))
        outer["timespan"] = "1h"
        inner = self.rules.index["linux_ssh_repeated_failures"]["correlation"]
        inner["condition"]["gte"] = len(sample) + 1
        self.assertFalse(self.rules.matches(self.login, sample))

    def test_invalid_rule_reference(self):
        config = self.rules.files[self.spray][0]["correlation"]
        config["rules"] = ["missing_rule"]
        with self.assertRaisesRegex(ValueError, "Unknown rule reference"):
            self.rules.matches(self.spray, [])

    def test_unsupported_syntax_is_rejected(self):
        with self.assertRaises(ValueError):
            field_test("message|re", "anything")
        with self.assertRaises(ValueError):
            condition_test("unknown or other", {})
        config = self.rules.files[self.spray][0]["correlation"]
        config["type"] = "unsupported"
        with self.assertRaisesRegex(ValueError, "Unsupported correlation"):
            self.rules.matches(self.spray, [])


if __name__ == "__main__":
    unittest.main()
