# Linux authentication logs and test data

[Project overview](../README.md) · [Coverage matrix](coverage-matrix.md) · [Troubleshooting](troubleshooting.md)

The [test suite](../tests/test_rules.py) uses **five positive and four negative samples**. Each sample is a small log file, called a fixture, that tests one scenario. The tests run with the files in this repository. They do not require the full source logs or a live SIEM.

## Dataset sources

| Source file | Records | Origin and use |
| --- | ---: | --- |
| `auth.log` | 206 | OpenSSH authentication log from the project archive. It supplies the brute-force, failed-and-successful login, and login-only samples. The original publisher and download URL are unverified. |
| `Linux_2k.log` | 2,000 | The Linux syslog sample from [LogPAI's Loghub](https://github.com/logpai/loghub/blob/master/Linux/Linux_2k.log#L4-L13), also used in the [Linux log analysis project](https://github.com/sarkartanmay684/Linux-Log-File-Analysis-Automation-and-SIEM-Visualization). Lines 4–13 contain the ten root-login attempts. |
| `sift_auth.log` | 296 | Authentication records from the SIFT Workstation lab. They include account creation, SSH and PAM failures, sudo commands and cron sessions. |
| `password_spray.log` | 15 | An extract of the SIFT lab log, not a separate collection. It matches every third line of `sift_auth.log` from 214 through 256, starting at 214. |
| `normal_sudo.log` | 1 | A reference copy of line 280 of `sift_auth.log`. That event is already in the sudo sample. The tests do not load this file separately. |

To identify the specific `auth.log` used here, its SHA-256 digest is `90a91a8860e1aa2286352724d2b28fda5a708a2f9262a1a2e96d2d6755dd3127`. This identifies the archived copy, not its publisher.

## From source logs to test cases

Line numbers start at 1 and include both ends of each range. Counts refer to nonblank log records, not alerts.

### Positive fixtures

Each sample should trigger its corresponding detection.

| Detection and test file | Source lines | Records | What the sample tests |
| --- | --- | ---: | --- |
| [SSH brute force](../tests/positive/ssh_brute_force.log) | `auth.log`: 1–2, 24–119 | 98 | One source IP generates 98 failures for one account in 82 seconds, exceeding the threshold of five in five minutes. |
| [SSH password spraying](../tests/positive/ssh_password_spray.log) | `password_spray.log`: 1–15 | 15 | One IP reaches five distinct accounts in the first 8 minutes and 2 seconds. Each account appears three times across the full sample. |
| [Successful authentication after failures](../tests/positive/successful_auth_after_failures.log) | `auth.log`: 104–119, 186 | 17 | An accepted login follows 16 failures for the same account and IP by 88 seconds. The `temporal_ordered` rule requires this order. Regression tests also simulate earlier and tied logins in memory without changing the source lines. |
| [Direct root login attempts](../tests/positive/root_login_attempt.log) | `Linux_2k.log`: 4–13 | 10 | The SSH failure messages identify the account as `user=root`. The remote host is a hostname, so the match does not depend on extracting an IPv4 address. |
| [Local user account creation](../tests/positive/user_account_created.log) | `sift_auth.log`: 122–123, 132–133, 142–143, 152–153, 162–163 | 10 | Five `new user:` messages match. The five accompanying `new group:` messages provide context. |

### Negative fixtures

| Test case and file | Source lines | Records | Why no final alert is expected |
| --- | --- | ---: | --- |
| [PAM format regression](../tests/negative/pam_format_regression.log) | `sift_auth.log`: 213 | 1 | The parser must extract the username, source IP and SSH service. This single non-root failure must match the base failure rule without triggering an alert. |
| [Successful logins only](../tests/negative/normal_successful_login.log) | `auth.log`: 186, 193 | 2 | Two accepted logins appear without a cluster of failures. |
| [Routine sudo activity](../tests/negative/sudo_usage.log) | `sift_auth.log`: 280, 285, 288, 291, 294 | 5 | Running a command with sudo is not a direct SSH login. |
| [Cron authentication](../tests/negative/cron_authentication.log) | `sift_auth.log`: 5–6, 78–79, 170–179, 181–182, 208–209, 258–259, 278–279, 283–284 | 24 | Twelve cron sessions open and close. Even when the account is root, the service is cron, not SSH. |

## Sample preparation and sanitization

**The samples are filtered excerpts, not anonymized logs.** All 182 nonblank records match the corresponding lines in the archived source copies when read as text, ignoring line endings and any initial UTF-8 byte order mark. Selection removed unrelated records but preserved message text, timestamps, usernames, hostnames and IP addresses where present. This comparison cannot establish whether anyone modified the logs before collection.

- **Avoid counting one attempt twice.** Lines 213 and 214 of `sift_auth.log` share an SSH process ID. The spray sample uses the OpenSSH failed-password messages. The separate regression sample uses the PAM message with `rhost=` and `user=` fields.
- **Keep test cases separate.** The accepted login at 09:41:19 appears in two samples. One includes 16 failures at 09:39:51 and the other has none. Those 16 failures also appear in the brute-force sample. This accounts for **165 distinct lines across 182 records**. Combining the files would count some events twice.
- **Review new samples before publication.** Keep full logs private. Remove secrets and replace sensitive identifiers consistently across related events. If a field changes, update the corresponding test expectations and rerun the suite.

The parser assigns the year 2000 to yearless syslog timestamps for time comparisons only. It does not change the saved log lines or establish the collection year.

## Verify the samples

After [installing the dependencies](../README.md#installation), run these commands from the repository root:

```bash
python -m pytest tests/ -v
python -m pytest tests/test_rules.py -k "test_pam" -v
```

The second command runs the two PAM checks included in the full suite. The tests verify detection behavior, not the origin of the logs.

[Earlier 37-test results](evidence/07-pytest-results.png) · [PAM checks](evidence/06-pam-regressions.png) · [Project report](Detection-as-Code-Project-Report.pdf)
