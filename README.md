# SSH Log Analyzer

A small Python tool that finds login attacks in Linux SSH authentication logs.
It needs Python 3.9 or later and no extra packages.

## What it detects

| Alert | Severity | Meaning (defaults) |
|---|---|---|
| `login-after-brute-force` | Critical | A login succeeded after 5 or more failures from the same address within 10 minutes |
| `brute-force` | High | 5 or more failed logins from one address within 10 minutes |
| `password-spray` | High | One address tried 4 or more user names within 10 minutes |

## Try it

```
python log_analyzer.py samples/auth.log --year 2026
```

```
Login events: 14  (failed: 11)

Alerts: 3
  [CRITICAL] login-after-brute-force  203.0.113.45  at 2026-12-18 09:14:30
      'root' logged in after 6 failures
  [HIGH] brute-force  203.0.113.45  at 2026-12-18 09:14:12
      5 failed logins within 10 minutes
  [HIGH] password-spray  198.51.100.7  at 2026-12-18 10:03:31
      4 different user names tried

Most failed logins by address:
  203.0.113.45         6
  198.51.100.7         4
  192.0.2.25           1
```

On Windows, use `py` in place of `python`.

## Options

| Option | Effect |
|---|---|
| `--threshold N` | Failures that count as brute force |
| `--spray-users N` | User names that count as spraying |
| `--window MINUTES` | Length of the time window |
| `--year YYYY` | Year of the first line, for logs that don't record one |
| `--json` | Print the alerts as JSON |

The exit code is `0` for no alerts, `1` for alerts and `2` if no login events could be read.

## Safe handling of hostile input

Attackers choose the user names that end up in logs. The tool takes the source
address from the end of each line, so a crafted user name can't fake it, and it
strips control characters before printing names.

## Limits

- It reads SSH logs only.
- It reports each alert type once per address.
- Attacks spread across many addresses, or slower than the time window, are not detected.

The sample log is made up and uses IP addresses reserved for documentation.

## Tests

```
python -m unittest -v
```
