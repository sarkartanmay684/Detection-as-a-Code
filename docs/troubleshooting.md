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

& $python .\tools\convert.py splunk --check
if ($LASTEXITCODE -ne 0) { throw "Splunk conversion failed" }

& $python .\tools\convert.py esql --check
if ($LASTEXITCODE -ne 0) { throw "ES|QL conversion failed" }

& $python -m pytest .\tests -v
if ($LASTEXITCODE -ne 0) { throw "Fixture tests failed" }
```

Expected: **45 passed**, including 42 rule tests and three conversion tests. The [37-test result](evidence/07-pytest-results.png) and [earlier CI screenshot](evidence/09-github-actions.png) predate ordered correlation. The [original SPL](evidence/02-splunk-conversion.png) and [original ES|QL](evidence/03-esql-conversion.png) screenshots are historical.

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

Expected: **3 passed**. The two PAM tests check that the base selector matches, no final alert fires, and the parser extracts `spray01`, `192.168.126.129`, and `sshd`. The third checks the multi-account sample. See the [PAM checks](evidence/06-pam-regressions.png).

## Sigma passed validation but conversion failed

### Why the standard conversion command is not the project check

The pinned pySigma ES|QL backend (2.3.0) rejects `temporal_ordered`. The Splunk backend (3.3.0) translates the nested failure count with `bin _time span=5m`. For example, failures at 09:39:51 fall into the 09:35:00 bucket. A success at 09:39:50 could then look later than that bucket even though it came first.

Use [the project converter](../tools/convert.py). It extends the backends only for this specific two-step ordered correlation. It requires the expected rule references, groups and count operator. It does not relax the rule to unordered matching. The conversions use no environment-specific processing pipeline.

- **How it works:** for each distinct failure time per IP and user, count all failure records in the preceding five minutes, including both endpoints. Require at least five and a success strictly later, at most 15 minutes after that failure. Multiple failures at the same second still contribute separate records. The output groups matching logins by timestamp, IP and user.
- **If an example differs:** run the same converter without `--check`, compare it with the saved file and verify the pinned versions. If the change is intentional, run with `--write`, then inspect `git diff -- examples`. Do not regenerate examples just to silence a failure.
- **If your timing test is green:** open the assertion in `test_temporal_reversed_timestamps`. It must now say `assertFalse` for the earlier login. The old test was green for the opposite reason.
- **Lab scope:** use small, bounded time ranges and normalized, nonempty single-value fields. For ES|QL use a version with [INLINE STATS](https://www.elastic.co/docs/reference/query-languages/esql/commands/inlinestats-by) and [MV_EXPAND](https://www.elastic.co/docs/reference/query-languages/esql/commands/mv_expand), keyword strings for `src_ip` and `user`, and a date `@timestamp`. In SPL, set an index and sourcetype in **both** search branches. Narrow the ES|QL wildcard source. Do not run the generic examples across all production data. Expanding candidate times can be expensive and hit engine limits.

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
- **Event order.** For the T1078 sample, a success at 09:39:50 or 09:39:51 must not match the failures at 09:39:51. The original success at 09:41:19 should match. Test each case separately. Keep other fixtures out of the same time range because some log lines overlap.
