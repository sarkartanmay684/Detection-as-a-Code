# Troubleshooting the Sigma detection pipeline

[Project overview](../README.md) · [Data sources and test cases](data-sources.md) · [Coverage matrix](coverage-matrix.md)

Start with the first failed step. A passing `sigma check` confirms that the rules passed validation. It does not guarantee that both converters can generate queries or that the queries will match indexed events.

## Reproduce the checks in PowerShell

Open PowerShell in the repository root, alongside `rules`, `tests` and `requirements.txt`. The [validation workflow](../.github/workflows/validate.yml) uses Python 3.12 on Ubuntu. On Windows, use the following commands with Python 3.12 installed. They call the virtual environment directly, so activation is not required.

```powershell
py -3.12 -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r .\requirements.txt
& $python -m sigma.cli.main list targets
```

Run each check separately. Stop at the first error. In PowerShell, `$LASTEXITCODE` reports the most recent native command, so a passing pytest run can hide an earlier conversion failure if you check the exit code only at the end.

```powershell
& $python -m sigma.cli.main check .\rules
if ($LASTEXITCODE -ne 0) { throw "Sigma validation failed" }

& $python -m sigma.cli.main convert -t splunk --without-pipeline .\rules
if ($LASTEXITCODE -ne 0) { throw "Splunk conversion failed" }

& $python -m sigma.cli.main convert -t esql --without-pipeline .\rules
if ($LASTEXITCODE -ne 0) { throw "ES|QL conversion failed" }

& $python -m pytest .\tests -v
if ($LASTEXITCODE -ne 0) { throw "Fixture tests failed" }
```

**Validation results:** [Zero validation issues](evidence/01-sigma-validation.png),
[generated Splunk SPL](evidence/02-splunk-conversion.png),
[generated Elasticsearch ES|QL](evidence/03-esql-conversion.png),
and [37 passing automated tests](evidence/07-pytest-results.png).

These results demonstrate successful Sigma validation, query generation,
and automated testing. They do not demonstrate execution against live
SIEM environments.

## Setup and file errors

| Symptom | Cause and resolution |
| --- | --- |
| `Set-Location` reports that the path is null | A new PowerShell session did not have `$projectRoot` set. Open the project folder in Terminal, then run `$projectRoot = (Get-Location).Path`. Confirm `Test-Path .\tests\test_rules.py` returns `True`. |
| `Test-Path $datasetPath` returns `False` | The path pointed to a different project copy. The original logs are only needed to rebuild samples. Run tests against the committed [fixtures](data-sources.md) instead. |
| `No module named pytest` | Install the [pinned dependencies](../requirements.txt) with the interpreter used for testing. Check it with `& $python -m pytest --version`. |
| The installer warns that Scripts is not on `PATH` | If installation succeeded, use `& $python -m pytest` and `& $python -m sigma.cli.main` as shown above. These commands do not require the Scripts folder on `PATH`. |
| `AssertionError: Missing rule` across many tests | The active checkout lacked the rule files. Run `Get-ChildItem .\rules -Filter *.yml` and compare the five filenames with the [rule directory](../rules/). Check for hidden `.txt` extensions and files saved in another copy. |

## A metadata check failed with 26 tests passing

The error `assert 'attack.t1078' in []` pointed to [successful_auth_after_failures.yml](../rules/successful_auth_after_failures.yml). That file contains two YAML documents separated by `---`. The metadata test checks each document, so adding the tag to only one left the other failing.

Both documents now include `attack.t1078` in their top-level `tags` lists. Each also needs its own UUID, severity and false-positive examples. Verify just the metadata and UUID checks:

```powershell
& $python -m pytest .\tests\test_rules.py -k "rule_metadata or uuids_are_unique" -v
```

Expected: **6 passed**. The five metadata tests check every document in their respective files. The sixth checks UUID uniqueness across the collection.

## The PAM sample triggered a password-spray alert

The initial negative fixture contained failed logins for five different accounts from one source within ten minutes. That met the [password-spray rule](../rules/ssh_password_spray.yml). The problem was the sample's expected result, not the threshold.

The [negative fixture](../tests/negative/pam_format_regression.log) now contains one non-root `pam_unix(sshd:auth): authentication failure` record. The [positive fixture](../tests/positive/ssh_password_spray.log) retains the multi-account sequence. Check both cases together:

```powershell
& $python -m pytest .\tests\test_rules.py -k "test_pam or (test_positive and TestPasswordSpray)" -v
```

Expected: **3 passed**. The two PAM tests check that the base selector matches, no final alert fires, and the parser extracts `spray01`, `192.168.126.129`, and `sshd`. The third checks the multi-account sample. The [PAM regression screenshot](evidence/06-pam-regressions.png)
confirms that both the PAM field extraction test and the
authentication-format regression test passed successfully.

## Sigma passed validation but conversion failed

### Processing pipeline required by backend

The first Splunk conversion omitted a processing pipeline. For this project's query-generation check, both commands above explicitly use `--without-pipeline`. The Elasticsearch query target is `esql`. Leave output visible during diagnosis so you can inspect the generated queries.

For a real deployment, verify the Splunk index and sourcetype or Elastic data stream and map `message`, `src_ip`, `user` and event time to the indexed fields. Sigma's `logsource` does not parse raw records.

### Conversion result not available in rule SigmaCorrelationRule

[Run #18](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/runs/43771801963) stopped at **Convert rules to Splunk** even with `--without-pipeline`. The commit was already on GitHub. The red check represented a failed workflow, not a failed upload. The later ES|QL and pytest steps did not run.

To isolate a recurrence:

1. Convert the whole `rules/` directory. The [brute-force file](../rules/ssh_brute_force.yml) defines `linux_ssh_failed_authentication` for the spray rule and `linux_ssh_repeated_failures` for the success-after-failures rule. Check that the references match those names exactly.
2. Compare local versions with `requirements.txt` and the workflow's **Display installed versions** step. Use the pinned environment above rather than reinstalling unpinned plugins over it.
3. Compare the failing revision with [commit `f2e7809`](https://github.com/sarkartanmay684/Detection-as-a-Code/tree/f2e7809d1ea2442e2cd0c97b777391ef6044de0f). [Run #24](https://github.com/sarkartanmay684/Detection-as-a-Code/actions/runs/51658490120) passed on that revision, as shown in the [workflow screenshot](evidence/05-github-actions.png). The run history does not isolate a single cause for the earlier error.

## When a converted query behaves differently

The [Python harness](../tests/test_rules.py) reads detections, rule references, grouping fields and correlation settings from YAML. It evaluates the subset used here, not generated backend queries. Check these points before comparing results:

- **Window boundaries.** The first five accounts in the spray fixture appear from 09:34:34 to 09:42:36. A rolling ten-minute window includes all five. Fixed ten-minute buckets split that group at 09:40, with two accounts before the boundary and three after. Compare that first group separately from the later attempts.
- **Event order.** The Sigma rule uses unordered `temporal` correlation. The test changes timestamps so a success comes first and still expects a match. Inspect the event sequence before inferring that the success came last.
