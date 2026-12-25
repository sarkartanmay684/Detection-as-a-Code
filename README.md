# Linux Detection as Code with Sigma

[![Validate detection rules](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

Five Sigma detections cover suspicious SSH activity and local account creation on Linux. The project pairs each detection with sample logs, checks the expected behavior with Python and pytest, and uses GitHub Actions to validate the rules and generate queries for Splunk and Elasticsearch.

**[Read the project report (PDF)](docs/Detection-as-Code-Project-Report.pdf)** · [Coverage matrix](docs/coverage-matrix.md) · [Validation screenshots](docs/evidence/) · [Workflow history](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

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
| [Project report](docs/Detection-as-Code-Project-Report.pdf) | Investigation, implementation, and findings |
| [Data sources](docs/data-sources.md) | How the log samples were selected and where they overlap |
| [Troubleshooting](docs/troubleshooting.md) | How to investigate metadata, parsing, and conversion failures |
| [Splunk SPL examples](examples/splunk_queries.txt) · [Elasticsearch ES\|QL examples](examples/esql_queries.txt) | Saved query output for comparison with a local conversion |
| [Validation screenshots](docs/evidence/) | Sigma checks, both converters, pytest, GitHub Actions, and the PAM regression test |

## Detection rules

| Detection | MITRE ATT&CK | What triggers a match |
| --- | --- | --- |
| [SSH brute force](rules/ssh_brute_force.yml) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | At least 5 failed SSH logins for one source IP and username within 5 minutes. |
| [SSH password spraying](rules/ssh_password_spray.yml) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | Failed SSH logins for at least 5 distinct usernames from one IP within 10 minutes. |
| [SSH failures and success](rules/successful_auth_after_failures.yml) | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | The repeated-failure threshold and a successful login for the same IP and username within 15 minutes. |
| [Direct root login](rules/root_login_attempt.yml) | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | A successful or failed SSH login involving the root account. |
| [Local account creation](rules/user_account_created.yml) | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | A Linux `useradd` message containing `new user: name=` or an audit record containing `type=ADD_USER`. |

**Event order matters.** The Sigma rule for SSH failures and success uses `temporal` correlation. It groups related events within a time window without enforcing their order. The [test suite](tests/test_rules.py) also moves the success to one second **before** the first failure and expects a match. Check the raw timestamps before concluding that the login came last.

## Repository structure

- [`rules/`](rules/) contains five YAML files. Some contain both a base event rule and a correlation rule.
- [`tests/test_rules.py`](tests/test_rules.py) reads the [positive](tests/positive/) and [negative](tests/negative/) log samples.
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

```bash
sigma convert -t splunk --without-pipeline rules/
sigma convert -t esql --without-pipeline rules/
```

If PowerShell cannot find `sigma`, use the active Python interpreter:

```powershell
python -m sigma.cli.main check .\rules
python -m sigma.cli.main convert -t splunk --without-pipeline .\rules
python -m sigma.cli.main convert -t esql --without-pipeline .\rules
```

The [Splunk SPL](docs/evidence/02-splunk-conversion.png) and [Elasticsearch ES|QL](docs/evidence/03-esql-conversion.png) screenshots show query generation. The commands use `--without-pipeline` to omit environment-specific mappings. The project does not demonstrate deployment or query execution against a live SIEM.

## Positive and negative testing

```bash
python -m pytest tests/ -v
```

The suite contains **37 tests** using nine log samples. The [earlier local result](docs/evidence/04-pytest-results.png) shows the original 27 tests, before the ten additional checks.

### Latest Local Validation Evidence

All 37 automated tests passed successfully with a process exit code of 0.
The updated testing framework evaluates detection logic and correlation
parameters directly from the project's Sigma YAML definitions.

| Validation | Result | Evidence |
|---|---|---|
| Complete test execution | 37 tests collected | [Screenshot](docs/evidence/04-pytest_result.png) |
| Pytest final results | 37 passed, exit code 0 | [Screenshot](docs/evidence/07-pytest-results.png) |
| PAM field extraction and regression | 2 passed | [Screenshot](docs/evidence/06-pam-regressions.png) |
| YAML threshold modification | 1 passed | [Screenshot](docs/evidence/08-yaml-threshold-test.png) |

The YAML threshold regression test confirms that modifying the
detection threshold in a temporary copy of the Sigma rule changes
the expected detection behavior without modifying the Python
detection logic.

| Test group | Count | What it checks |
| --- | ---: | --- |
| Rule metadata | 5 | Each YAML document has a valid UUID, the expected ATT&CK tag, false-positive examples, and a severity level. |
| UUID uniqueness | 1 | No two documents share an identifier. |
| Positive samples | 5 | Each detection matches its corresponding sample. |
| Negative samples | 15 | Each of the five detections stays quiet for normal logins, sudo activity, and cron sessions. |
| PAM regression | 2 | One non-root failure matches the base SSH selector without firing a final alert. A separate test verifies the username, IP, and service. |
| YAML behavior | 5 | Changing the threshold, selector, condition, grouping, time window, or distinct field changes the match as expected. |
| Temporal correlation | 2 | Check both event orders, unrelated accounts and IPs, the outer window, and the nested failure threshold. |
| Invalid rules | 2 | Reject missing rule references and unsupported syntax. |

The [test harness](tests/test_rules.py) reads each YAML document and resolves rule names and IDs across files. It evaluates the selectors and conditions used here, including literal matches, `|contains`, lists, Boolean expressions, and `1 of selection_*`. The YAML supplies the grouping fields, time windows, and thresholds for `event_count`, `value_count`, and unordered `temporal` correlation.

For example, `test_yaml_threshold_change` writes temporary copies of the brute-force rule. With `gte: 5`, five failures match. Changing only the copy to `gte: 10` means nine are insufficient and ten match. The repository rules stay unchanged.

This evaluator covers the features used in this project, not all Sigma syntax. It does not run SPL or ES|QL. Run the same tests with Python's standard runner and PyYAML if pytest is unavailable:

```bash
python -m unittest discover -s tests -v
```

### PAM format regression test

OpenSSH can report a failure as `Failed password for ... from ...`. A Pluggable Authentication Modules (PAM) record can instead contain `pam_unix(sshd:auth): authentication failure`, with the source and account in `rhost=` and `user=`.

The [regression sample](tests/negative/pam_format_regression.log) contains one non-root failure. The parser must return `user=spray01`, `src_ip=192.168.126.129`, and `service=sshd`. The base SSH failure rule must match, while the single event must not trigger any final alert.

```bash
python -m pytest tests/test_rules.py -k "test_pam" -v
```

[View the original PAM regression result](docs/evidence/06-pam-regression.png)

## Logsource and backend mapping

Sigma's `logsource` describes the events a rule expects. It does not collect or parse raw logs. A query can convert successfully and still return no matches if it searches the wrong Splunk index, sourcetype, or Elastic data stream.

Before using these queries with indexed data, check that both SSH formats populate `message`, `src_ip`, `user`, and the event timestamp consistently. Verify that account-creation records are also available. Compare known positive and negative samples in the target system before tuning thresholds.

## Coverage matrix and known limitations

The [coverage matrix](docs/coverage-matrix.md) lists the five ATT&CK mappings and the gaps. The project does not cover offline password cracking, SSH key persistence, or changes to PAM configuration.

- **Time windows:** The Python tests use rolling windows. The saved queries use fixed time buckets, which can split related events across a boundary.
- **Password spraying:** The rule counts distinct accounts, not passwords. Shared jump hosts or misconfigured automation can produce a similar pattern.
- **Account creation:** A new account can be part of approved onboarding. Check provisioning records before escalating.

## Continuous Integration Validation

The [GitHub Actions workflow](.github/workflows/validate.yml)
automatically validates the detection rules on every push,
pull request, and manual workflow execution.

### Validation Results

| Validation Stage | Result |
|---|---|
| Dependency installation | ✅ Passed |
| Sigma rule validation | ✅ Passed |
| Splunk SPL conversion | ✅ Passed |
| Elasticsearch ES\|QL conversion | ✅ Passed |
| Automated Python testing | ✅ 37 passed |
| PAM parsing and regression testing | ✅ Passed |
| YAML-driven regression testing | ✅ Passed |

### GitHub Actions Evidence

- [Successful GitHub Actions Run #63](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/runs/51846733432)
- [CI Workflow Validation Screenshot](docs/evidence/09-github-actions.png)
- [CI Automated Testing Results - 37 Passed](docs/evidence/10-github-actions.png)
- [Complete Workflow History](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/workflows/validate.yml)

### Validation Scope

The CI workflow verifies Sigma rule validation, query conversion,
and automated detection testing using positive and negative
log samples.

These checks do not verify deployment or query execution against
live Splunk or Elasticsearch environments.

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification) and [correlation types](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html)
- [Sigma CLI](https://github.com/SigmaHQ/sigma-cli) and [SigmaHQ rule collection](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/enterprise/)

## Author

[Tanmay Sarkar](https://github.com/sarkartanmay684)
