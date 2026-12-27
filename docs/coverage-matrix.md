# Detection Coverage Matrix

[Project overview](../README.md) · [Test data and sources](data-sources.md) · [Python tests](../tests/test_rules.py)

## Covered techniques

**Covered** means the project has a Sigma rule and a positive log sample for the specific behavior shown. It does not mean the rule detects every use of the technique or has been tested in a live SIEM.

| ATT&CK ID | Technique | Sigma rule | Positive test | Status |
| --- | --- | --- | --- | --- |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing | [SSH brute force](../rules/ssh_brute_force.yml) | [At least 5 failures for one account from one IP in 5 minutes](../tests/positive/ssh_brute_force.log) | Covered |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Password Spraying | [SSH password spraying](../rules/ssh_password_spray.yml) | [Failures for at least 5 distinct accounts from one IP in 10 minutes](../tests/positive/ssh_password_spray.log) | Covered |
| [T1078](https://attack.mitre.org/techniques/T1078/) | Valid Accounts | [SSH success after failures](../rules/successful_auth_after_failures.yml) | [At least 5 failures in 5 minutes, then a strictly later success within 15 minutes for the same IP and account](../tests/positive/successful_auth_after_failures.log) | Covered |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Local Accounts | [Direct root login attempt](../rules/root_login_attempt.yml) | [Failed SSH authentication as root](../tests/positive/root_login_attempt.log) | Covered |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | [Local account creation](../rules/user_account_created.yml) | [A new local user recorded by `useradd`](../tests/positive/user_account_created.log) | Covered |

## Known coverage gaps

| ATT&CK ID | Technique | Current limitation |
| --- | --- | --- |
| [T1110.002](https://attack.mitre.org/techniques/T1110/002/) | Password Cracking | The rules monitor login attempts, not offline password cracking. |
| [T1110.004](https://attack.mitre.org/techniques/T1110/004/) | Credential Stuffing | Login failures alone do not show whether someone reused leaked credentials. |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | SSH Authorized Keys | No rule monitors changes to `authorized_keys`. |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Sudo and Sudo Caching | The tests treat [routine sudo activity](../tests/negative/sudo_usage.log) as benign. No rule detects sudo abuse. |
| [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | Pluggable Authentication Modules | The rules examine PAM login messages, not changes to PAM modules or configuration. |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | SSH | The rules monitor authentication, not commands or lateral movement after login. |

## Interpreting the results

- **Event order:** [Ordered temporal correlation](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) requires the failure threshold first. The Python harness and [custom conversion](../tools/convert.py) compare the login time against actual qualifying failure times. A success before or tied with the only qualifying failure is not enough. Conversion does not establish live SIEM behavior.
- **PAM regression:** The [negative sample](../tests/negative/pam_format_regression.log) contains one failed SSH login for a non-root account. The tests verify `user=spray01`, `src_ip=192.168.126.129`, and `service=sshd`. The event must match the base failure selector without triggering a final alert.
