# Linux authentication logs and test data

[Project overview](../README.md) · [Coverage matrix](coverage-matrix.md) · [Troubleshooting](troubleshooting.md)

The five detections use **nine test files: five positive and four negative**. Each file is a fixture, a small set of log lines chosen to test one behavior. The [Python test harness](../tests/test_rules.py) reads these files directly. A fresh checkout does not need the full source logs, a running SSH server or a SIEM.

## Source logs

| Local source | Lines | Role in the project |
| --- | ---: | --- |
| `auth.log` | 206 | OpenSSH failures and accepted passwords. The same login appears in two tests with different histories. |
| `Linux_2k.log` | 2,000 | Mixed Linux system log. The ten root-login records match [Loghub's Linux sample, lines 4–13](https://github.com/logpai/loghub/blob/master/Linux/Linux_2k.log#L4-L13). |
| `sift_auth.log` | 296 | SIFT lab events from SSH, PAM, `useradd`, `sudo` and cron. |
| `password_spray.log` | 15 | A subset of `sift_auth.log` containing the OpenSSH failed-password messages for five lab accounts. |
| `normal_sudo.log` | 1 | A reference example. It matches line 280 of `sift_auth.log` and is already included in the five-line sudo test. |

The last two files overlap with the SIFT log. They are not independent data collections. The source for `auth.log` is recorded here at the file level because its original download location was not verified.

## From log lines to test cases

Line numbers below are **one-based and inclusive** in the source copies used for this project. The linked files contain the selected messages in source order. Counts exclude blank lines and represent log records, not alerts.

### Positive fixtures

Each sample should trigger its corresponding detection. A positive test does not require every other detection to stay quiet.

| Fixture | Source lines | Records | Expected behavior |
| --- | --- | ---: | --- |
| [ssh_brute_force.log](../tests/positive/ssh_brute_force.log) | `auth.log`: 1–2, 24–119 | 98 | One source makes 98 failed attempts against one account in 82 seconds. The threshold is 5 failures in 5 minutes. |
| [ssh_password_spray.log](../tests/positive/ssh_password_spray.log) | `password_spray.log`: 1–15 | 15 | One source targets five distinct accounts within 10 minutes. Each account appears three times across the full sample. |
| [successful_auth_after_failures.log](../tests/positive/successful_auth_after_failures.log) | `auth.log`: 104–119, 186 | 17 | A login succeeds 88 seconds after 16 failures for the same account and source, within the 15-minute correlation window. |
| [root_login_attempt.log](../tests/positive/root_login_attempt.log) | `Linux_2k.log`: 4–13 | 10 | PAM reports failed SSH authentication with `user=root`. A direct root attempt does not require a count threshold. |
| [user_account_created.log](../tests/positive/user_account_created.log) | `sift_auth.log`: 122–123, 132–133, 142–143, 152–153, 162–163 | 10 | Five `new user:` messages match. The five accompanying `new group:` messages provide context. |

### Negative fixtures

| Fixture | Source lines | Records | Why the sample should stay quiet |
| --- | --- | ---: | --- |
| [normal_successful_login.log](../tests/negative/normal_successful_login.log) | `auth.log`: 186, 193 | 2 | The sample contains two accepted logins without a preceding failure cluster. |
| [sudo_usage.log](../tests/negative/sudo_usage.log) | `sift_auth.log`: 280, 285, 288, 291, 294 | 5 | Running a command through `sudo` is not a direct SSH login. |
| [cron_authentication.log](../tests/negative/cron_authentication.log) | `sift_auth.log`: 5–6, 78–79, 170–179, 181–182, 208–209, 258–259, 278–279, 283–284 | 24 | Twelve cron sessions open and close. The service is cron, even when the account is root. |
| [pam_format_regression.log](../tests/negative/pam_format_regression.log) | `sift_auth.log`: 213 | 1 | One non-root SSH failure in PAM format falls below both correlation thresholds. |

## Why the same login appears twice

At **09:41:19**, SSH accepted a password. The negative sample starts with that event. The positive sample also includes 16 failures at **09:39:51** for the same source and account. The earlier failures change the result even though the login line is identical. The negative label describes the test input, not a judgment that the original session was harmless.

This reuse explains the totals: **182 nonblank lines, 165 distinct lines**. The positive sequence reuses 16 lines from the brute-force sample and one from the login-only sample. Run the fixtures separately. Concatenating them would count the same events twice.

## Preparing and checking samples

1. Select complete records for a single scenario. Keep timestamps, service names, account relationships and event order intact. Save one message per line in UTF-8 without shell prompts, line numbers or column headings.
2. Check for two messages describing one attempt. In `sift_auth.log`, lines 213 and 214 share an SSH process ID. The first is a PAM failure and the second is an OpenSSH failure. The spray test uses only the OpenSSH lines (214 through 256, every third line). The regression test keeps the first PAM line separately.
3. Review the extract for secrets and personal or internal identifiers before publishing. If replacing a username or address, use the same replacement everywhere it appears so grouping still works. Keep the full logs outside the public repository.
4. Run `python -m pytest tests/ -v` from the repository root. Check the [full test result](evidence/04-pytest-results.png) and the [PAM regression result](evidence/06-pam-regression.png).

The harness keeps the complete `message` and extracts `timestamp`, `src_ip` and `user`. It assigns the year 2000 to yearless syslog dates for comparison. This is not the collection year. It extracts IPv4 addresses, not hostnames or IPv6 addresses. The root-login fixture therefore tests the username and message, not source-IP grouping.

See the [project report](Detection-as-Code-Project-Report.pdf) for the investigation and the [troubleshooting guide](troubleshooting.md#when-a-converted-query-behaves-differently) for differences between Python and SIEM time windows.
