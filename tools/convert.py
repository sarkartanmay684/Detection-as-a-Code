"""Convert all five lab detections. Extend only T1078's two-step correlation.

The stock backends still translate the two base selectors and the four other
detections. This is a bounded lab example, not a general Sigma translator.
"""
import argparse
from pathlib import Path

from sigma.backends.elasticsearch import ESQLBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationConditionOperator, SigmaCorrelationType

ROOT = Path(__file__).resolve().parents[1]
ORDERED = "linux_ssh_success_after_failures"
SUCCESS = "linux_ssh_successful_authentication"
EXPECTED = {
    "ssh_brute_force.yml", "ssh_password_spray.yml", "root_login_attempt.yml",
    "user_account_created.yml", "successful_auth_after_failures.yml",
}


def ordered_inputs(rule):
    """Reject any correlation shape that these two templates cannot implement."""
    if rule.name != ORDERED or len(rule.referenced_rules) != 2:
        raise ValueError("Only this project's two-step T1078 rule is supported")
    inner, success = (ref.rule for ref in rule.referenced_rules)
    if (inner.name, success.name) != ("linux_ssh_repeated_failures", SUCCESS):
        raise ValueError("Expected repeated failures first, then SSH success")
    if inner.type != SigmaCorrelationType.EVENT_COUNT or len(inner.referenced_rules) != 1:
        raise ValueError("First step must be a single-source event_count")
    failure = inner.referenced_rules[0].rule
    if failure.name != "linux_ssh_failed_authentication":
        raise ValueError("Unexpected failure selector")
    for item in (rule, inner):
        if item.group_by != ["src_ip", "user"] or item.aliases.aliases:
            raise ValueError("Expected direct grouping by src_ip and user")
        if (item.condition.op != SigmaCorrelationConditionOperator.GTE
                or item.condition.fieldref or item.timespan.seconds <= 0):
            raise ValueError("Expected a positive window and a gte count")
    if rule.condition.count != 2 or inner.condition.count < 1:
        raise ValueError("Both steps and a positive failure threshold are required")
    failed, = failure.get_conversion_result()
    accepted, = success.get_conversion_result()
    if not failed or not accepted:
        raise ValueError("Missing converted SSH selector")
    return failed, accepted, inner.condition.count, inner.timespan.seconds, rule.timespan.seconds


# For each candidate failure time, count all failure rows in its lookback
# (including simultaneous failures), then find strictly later successes.
# Each final output row represents one (IP, user, success timestamp).
class LabSplunk(SplunkBackend):
    def convert_correlation_temporal_ordered_rule(self, rule, output_format=None, method="default"):
        failed, accepted, count, lookback, delay = ordered_inputs(rule)
        return [f"""| multisearch
    [ search {failed} | eval dac_fail=1, dac_ok=0 ]
    [ search {accepted} | eval dac_fail=0, dac_ok=1 ]
| where isnotnull(src_ip) AND isnotnull(user) AND src_ip!="" AND user!=""
| eval dac_time=if(dac_fail=1,_time,null())
| eventstats values(dac_time) AS dac_end BY src_ip user
| mvexpand dac_end
| eval dac_end=tonumber(dac_end)
| eval dac_counted=if(dac_fail=1 AND _time>=dac_end-{lookback} AND _time<=dac_end,1,0)
| eval dac_login=if(dac_ok=1 AND _time>dac_end AND _time<=dac_end+{delay},_time,null())
| stats sum(dac_counted) AS failures values(dac_login) AS login_time BY src_ip user dac_end
| where failures>={count} AND isnotnull(login_time)
| mvexpand login_time
| stats max(dac_end) AS last_qualifying_failure BY src_ip user login_time"""]


class LabESQL(ESQLBackend):
    def convert_correlation_temporal_ordered_rule(self, rule, output_format=None, method="default"):
        failed, accepted, count, lookback, delay = ordered_inputs(rule)
        # ESQLBackend supplies FROM ... | WHERE around this expression.
        return [f"""({failed}) OR ({accepted})
| WHERE src_ip IS NOT NULL AND user IS NOT NULL AND src_ip != "" AND user != ""
| EVAL dac_fail = ({failed}), dac_ok = ({accepted})
| INLINE STATS dac_end = VALUES(@timestamp) WHERE dac_fail BY src_ip, user
| MV_EXPAND dac_end
| EVAL dac_counted = dac_fail AND @timestamp >= dac_end - {lookback} seconds AND @timestamp <= dac_end,
       dac_later = dac_ok AND @timestamp > dac_end AND @timestamp <= dac_end + {delay} seconds
| WHERE dac_counted OR dac_later
| STATS failures = COUNT(*) WHERE dac_counted, login_time = VALUES(@timestamp) WHERE dac_later BY src_ip, user, dac_end
| WHERE failures >= {count} AND login_time IS NOT NULL
| MV_EXPAND login_time
| STATS last_qualifying_failure = MAX(dac_end) BY src_ip, user, login_time"""]


TARGETS = {"splunk": LabSplunk, "esql": LabESQL}


def generate(target, directory=ROOT / "rules"):
    # Stable file order on Windows and Linux. Load together for cross-file refs.
    collection = SigmaCollection.load_ruleset(sorted(Path(directory).rglob("*.yml")))
    queries = TARGETS[target]().convert(collection)
    finals = {}
    for rule, query in zip(collection.get_output_rules(), queries, strict=True):
        if rule.name == SUCCESS:
            # generate: true exposes this selector, not a sixth detection.
            continue
        filename = rule.source.path.name
        if filename in finals or not query.strip():
            raise ValueError(f"Duplicate or empty output for {filename}")
        if filename == "successful_auth_after_failures.yml":
            if rule.name != ORDERED or rule.type != SigmaCorrelationType.TEMPORAL_ORDERED:
                raise ValueError("Ordered T1078 detection is required")
            if "last_qualifying_failure" not in query:
                raise ValueError("Ordered conversion did not run")
        finals[filename] = query.strip()
    if set(finals) != EXPECTED:
        raise ValueError(f"Unexpected or missing output: {set(finals) ^ EXPECTED}")
    return finals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="Regenerate the example file")
    mode.add_argument("--check", action="store_true", help="Check the committed example")
    args = parser.parse_args()
    queries = generate(args.target)
    path = ROOT / "examples" / f"{args.target}_queries.txt"
    content = "\n\n".join(f"=== {key} ===\n{queries[key]}" for key in sorted(queries)) + "\n"
    if args.write:
        path.parent.mkdir(exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
    elif args.check:
        if path.read_text(encoding="utf-8-sig") != content:
            raise SystemExit(f"{path.name} differs. Review the output, then regenerate with --write")
    else:
        print(content, end="")
        return
    print(f"{args.target}: {len(queries)} detections (4 stock + 1 ordered extension); "
          f"{path.name} {'written' if args.write else 'verified'}")


if __name__ == "__main__":
    main()
