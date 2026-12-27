# Linux Detection as Code with Sigma

[![Validate detection rules](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

Five Sigma detections cover suspicious SSH activity and local account creation on Linux. The project pairs each detection with sample logs, checks the expected behavior with Python and pytest, and uses GitHub Actions to validate the rules and generate queries for Splunk and Elasticsearch.

**[Read the original project report (PDF)](docs/Detection-as-Code-Project-Report.pdf)** · [Coverage matrix](docs/coverage-matrix.md) · [Validation screenshots](docs/evidence/) · [Workflow history](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

## Project overview

**When should a successful SSH login trigger an investigation?** The same accepted login appears in two test cases. The difference is what happened before it.

| Log sample | What the Python test sees | Expected result |
| --- | --- | --- |
| [Successful logins only](tests/negative/normal_successful_login.log) | An accepted login at 09:41:19 with no earlier failures in the sample | No alert |
| [Failures and a successful login](tests/positive/successful_auth_after_failures.log) | 16 failures at 09:39:51, then the same login 88 seconds later from the same IP and account | Flag the sequence for review |

The sequence warrants investigation, but it does not establish that the account was compromised. A legitimate user retrying a password can produce a similar pattern.

## Project documentation and evidence

| Resource | What to look for |
| --- | --- |
| [Project report](docs/Detection-as-Code-Project-Report.pdf) | Original investigation and implementation, before the ordered update |
| [Data sources](docs/data-sources.md) | How the log samples were selected and where they overlap |
| [Troubleshooting](docs/troubleshooting.md) | How to investigate metadata, parsing, and conversion failures |
| [Splunk SPL examples](examples/splunk_queries.txt) · [Elasticsearch ES\|QL examples](examples/esql_queries.txt) | Saved query output for comparison with a local conversion |
| [Validation screenshots](docs/evidence/) | Sigma checks, both converters, pytest, GitHub Actions, and the PAM regression test |

## Detection rules

| Detection | MITRE ATT&CK | What triggers a match |
| --- | --- | --- |
| [SSH brute force](rules/ssh_brute_force.yml) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | At least 5 failed SSH logins for one source IP and username within 5 minutes. |
| [SSH password spraying](rules/ssh_password_spray.yml) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Failed SSH logins for at least 5 distinct usernames from one IP within 10 minutes. |
| [SSH success after failures](rules/successful_auth_after_failures.yml) | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | Five or more failures in five minutes, then a strictly later success within 15 minutes of a qualifying failure, for the same IP and username. |
| [Direct root login](rules/root_login_attempt.yml) | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | A successful or failed SSH login involving the root account. |
| [Local account creation](rules/user_account_created.yml) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | A Linux `useradd` message containing `new user: name=` or an audit record containing `type=ADD_USER`. |

**What changed for T1078?** [The correlation](rules/successful_auth_after_failures.yml) uses `temporal_ordered`. A failure qualifies when it completes a rolling five-minute window containing at least five failures for that IP and username. A success counts only if it is **later** than a qualifying failure and no more than 15 minutes after it. If the only qualifying failure and success have the same timestamp, the order is unknown and the test rejects the sequence.

The sample has 16 failures at 09:39:51. The [regression tests](tests/test_rules.py) keep the log messages intact and change the parsed times in memory.

| Successful login | Expected T1078 result |
| --- | --- |
| 09:39:50, before the failures | No match |
| 09:39:51, tied with the failures | No match |
| 09:41:19, original login | Match |
| 09:54:51, exactly 15 minutes later | Match |
| 09:54:52, one second outside the window | No match |

A success can precede a later batch of failures and still match an earlier qualifying batch. The evaluator compares timestamps, not the order lines appear in a file.

## Repository structure

- [`rules/`](rules/) contains five YAML files. Some contain both a base event rule and a correlation rule.
- [`tests/test_rules.py`](tests/test_rules.py) reads the [positive](tests/positive/) and [negative](tests/negative/) log samples.
- [`tools/convert.py`](tools/convert.py) extends the two pySigma backends for the ordered rule. [`tests/test_conversion.py`](tests/test_conversion.py) checks the generated text.
- [`examples/`](examples/) contains the generated query text. [`docs/`](docs/) contains the report, supporting notes, and evidence.
- [`requirements.txt`](requirements.txt) pins the Python dependencies. [`.github/workflows/validate.yml`](.github/workflows/validate.yml) defines the automated checks.

## Installation

Use Git and Python 3.12 to match the CI environment. The repository includes the test logs, so you do not need the full source dataset, an SSH server, or a running SIEM.

```bash
git clone https://github.com/sarkartanmay684/Detection-as-a-Code.git
cd Detection-as-a-Code
```

Create and activate a virtual environment using the commands for your platform.

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux or macOS**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
```

Install the dependencies, including both Sigma backends. Confirm that the target list includes `splunk` and `esql`.

```bash
python -m pip install -r requirements.txt
sigma list targets
```

## Rule validation

Run the following commands from the repository root. Check the entire directory because the spray and login-correlation rules reference definitions in [`ssh_brute_force.yml`](rules/ssh_brute_force.yml).

```bash
sigma check rules/
```

The [recorded validation result](docs/evidence/01-sigma-validation.png) shows no rule errors, condition errors, or validation issues. Conversion and testing are separate checks.

## Splunk and ES|QL conversion

From the repository root, use the project converter. Each command generates five final queries and compares them with the saved examples.

```bash
python tools/convert.py splunk --check
python tools/convert.py esql --check
```

Omit `--check` to display the queries. Use `--write` only after reviewing an intentional change, then review the diff in [examples/](examples/). The headings between queries are labels, not search commands.

**Why a project converter?** The pinned ES|QL backend rejects `temporal_ordered` directly. The stock SPL output rounds the nested failure time into a five-minute bucket before comparing it with the login. The extension keeps the real failure timestamps. Both backends still translate the SSH selectors and all four other detections. Only the ordered T1078 aggregation is custom. See [troubleshooting](docs/troubleshooting.md) for the exact checks and limitations.

## Positive and negative testing

```bash
python -m pytest tests/ -v
```

The suite contains **45 tests**: 42 in the rule harness and three in the converter suite. The nine log samples are unchanged. To run the seven timing tests alone:

```bash
python -m pytest tests/test_rules.py -k test_temporal -v
```

| Test group | Count | What it checks |
| --- | ---: | --- |
| Rule metadata | 5 | Each YAML document has a valid UUID, the expected ATT&CK tag, false-positive examples, and a severity level. |
| UUID uniqueness | 1 | No two documents share an identifier. |
| Positive samples | 5 | Each detection matches its corresponding sample. |
| Negative samples | 15 | Each of the five detections stays quiet for normal logins, sudo activity, and cron sessions. |
| PAM regression | 2 | One non-root failure matches the base SSH selector without firing a final alert. A separate test verifies the username, IP, and service. |
| YAML behavior | 5 | Changing the threshold, selector, condition, grouping, time window, or distinct field changes the match as expected. |
| Temporal correlation | 7 | Check event order, ties, grouping, shuffled input, rolling windows, threshold timing and YAML references. |
| Conversion | 3 | Check five outputs per backend, changes to YAML settings and rejection of an unordered downgrade. |
| Invalid rules | 2 | Reject missing rule references and unsupported syntax. |

The [test harness](tests/test_rules.py) reads each YAML document and resolves rule names and IDs across files. It evaluates the selectors and conditions used here, including literal matches, `|contains`, lists, Boolean expressions, and `1 of selection_*`. The YAML supplies the grouping fields, time windows, and thresholds for `event_count`, `value_count`, and two-step `temporal_ordered` correlation.

For example, `test_yaml_threshold_change` writes temporary copies of the brute-force rule. With `gte: 5`, five failures match. Changing only the copy to `gte: 10` means nine are insufficient and ten match. The repository rules stay unchanged.

This evaluator covers the features used in this project, not all Sigma syntax. It does not run SPL or ES|QL. With the pinned dependencies installed, the same tests also run under Python’s standard test runner:

```bash
python -m unittest discover -s tests -v
```

### PAM format regression test

OpenSSH can report a failure as `Failed password for ... from ...`. A Pluggable Authentication Modules (PAM) record can instead contain `pam_unix(sshd:auth): authentication failure`, with the source and account in `rhost=` and `user=`.

The [regression sample](tests/negative/pam_format_regression.log) contains one non-root failure. The parser must return `user=spray01`, `src_ip=192.168.126.129`, and `service=sshd`. The base SSH failure rule must match, while the single event must not trigger any final alert.

```bash
python -m pytest tests/test_rules.py -k "test_pam" -v
```

[View the earlier PAM regression results](docs/evidence/06-pam-regressions.png)

## Logsource and backend mapping

Sigma's `logsource` describes the events a rule expects. It does not collect or parse raw logs. A query can convert successfully and still return no matches if it searches the wrong Splunk index, sourcetype, or Elastic data stream.

Before using these queries with indexed data, check that both SSH formats populate `message`, `src_ip`, `user`, and the event timestamp consistently. Verify that account-creation records are also available. Compare known positive and negative samples in the target system before tuning thresholds.

## Coverage matrix and known limitations

The [coverage matrix](docs/coverage-matrix.md) lists the five ATT&CK mappings and the gaps. The project does not cover offline password cracking, SSH key persistence, or changes to PAM configuration.

- **Time windows:** The Python tests use rolling windows. The ordered extension uses rolling windows. The standalone brute-force and spray queries use fixed buckets, which can split related events across a boundary.
- **Password spraying:** The rule counts distinct accounts, not passwords. Shared jump hosts or misconfigured automation can produce a similar pattern.
- **Account creation:** A new account can be part of approved onboarding. Check provisioning records before escalating.

## Continuous Integration Validation

[GitHub Actions](.github/workflows/validate.yml) checks the Sigma files, regenerates and compares both sets of five queries, then runs the 45 tests. Runs start on pushes, pull requests and manual dispatch. Open the [workflow history](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml) and check the commit ID for the branch under review.

These checks do not execute the queries against live Splunk or Elasticsearch. The ordered templates target small, time-bounded Linux authentication datasets. Map the fields, select a lab index and verify actual results before deployment.

### Latest Validation Evidence

The updated detection framework enforces chronological SSH
authentication correlation and includes 45 automated tests.

| Validation | Result | Evidence |
|---|---|---|
| Sigma rule validation | 0 errors and 0 issues | [Screenshot](docs/evidence/17-sigma-validation.png) |
| Complete automated test suite | 45 passed | [Screenshot](docs/evidence/11-pytest-45.png) |
| Chronological correlation testing | 7 passed | [Screenshot](docs/evidence/13-t1078-ordering.png) |
| Splunk SPL generation | 5 detections | [Screenshot](docs/evidence/14-splunk-ordered-conversion.png) |
| Elasticsearch ES\|QL generation | 5 detections | [Screenshot](docs/evidence/15-esql-ordered-conversion.png) |
| Backend conversion regression tests | 3 passed | [Screenshot](docs/evidence/16-backend-conversion-tests.png) |
| PAM regression testing | 2 passed | [Screenshot](docs/evidence/18-pam-regression.png) |
| GitHub Actions CI | Successful | [Screenshot](docs/evidence/12-github-actions-ordered.png) |

[View successful GitHub Actions Run #89](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/runs/52105014957)

#### GitHub Actions Test Execution Evidence

The automated CI workflow successfully completed Sigma validation,
Splunk SPL conversion, Elasticsearch ES|QL conversion, and all
45 automated Python tests.

| Validation evidence | Screenshot |
|---|---|
| CI workflow and backend validation | [View Screenshot](docs/evidence/12-github-actions-ordered.png) |
| Automated test execution | [View Screenshot](docs/evidence/12-github-actions-ordered-1.png) |
| Final result: 45 tests passed | [View Screenshot](docs/evidence/12-github-actions-ordered-2.png) |

[View Latest Workflow History](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

The ordered T1078 detection uses a project-specific extension
to the pySigma backends. Validation covers rule syntax,
generated query consistency and automated detection tests.
Live SIEM execution has not been verified.

### Evidence from the earlier 37-test version

[Run #63](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/runs/51846733432) and its [CI screenshot](docs/evidence/09-github-actions.png) predate strict ordering. The screenshots below are historical, not evidence for the 45-test suite.

[Original SPL](docs/evidence/02-splunk-conversion.png) · [Original ES|QL](docs/evidence/03-esql-conversion.png) · [Test collection](docs/evidence/04-pytest_result.png) · [37-test summary](docs/evidence/07-pytest-results.png) · [PAM checks](docs/evidence/06-pam-regressions.png) · [Threshold test](docs/evidence/08-yaml-threshold-test.png)

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification) and [correlation types](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- [Sigma CLI](https://github.com/SigmaHQ/sigma-cli) and [SigmaHQ rule collection](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)

## Author

[Tanmay Sarkar](https://github.com/sarkartanmay684)
