# Doorlog

Doorlog is a small intrusion detection tool that watches login activity on a Windows laptop and flags suspicious patterns, like repeated failed logins or someone trying several accounts in a row.

It was built as a personal project while learning about intrusion detection, alongside a larger IDS dashboard project (NIGHTWATCH).

## What it does

Doorlog reads login events from the **Windows Security event log** and looks for:

- **Brute force** — 5 or more failed logins from the same source within 2 minutes
- **Password spraying** — 3 or more different accounts tried from the same source within 2 minutes
- **Possible break-in** — a successful login right after several failed attempts

Detected incidents are saved to a local SQLite database (`doorlog.db`) so history isn't lost between runs. The interface shows:

- A live count of incidents in the last 24 hours
- A timeline per source IP, showing failed logins (red) and successful ones (blue)
- A table of all incidents with the reason each one was flagged

It rechecks the log automatically every 10 seconds.

## Running it

**With sample data** (no setup needed):

```bash
python doorlog_ids.py --demo
```

**With real logins** (Windows only):

```bash
pip install pywin32
python doorlog_ids.py
```

This needs to run from an **Administrator terminal**, since reading the Security log requires elevated permissions.

If no failed login events appear, auditing may be off. Enable it from an Administrator terminal with:

```bash
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
```

## Status / what's next

This is a work in progress. Currently working:

- Reading real Windows login events
- Detecting brute force, password spraying, and post-failure logins
- Local incident storage and a basic live dashboard

Planned next:

- Flagging logins at unusual hours (e.g. 3 a.m.)
- A honeypot-style decoy account that logs an alert the moment it's touched
- Exporting incident history as a report

## Limitations

Doorlog only sees login attempts made to this one machine via the Windows Security log. It doesn't monitor network traffic, online accounts, or malware, and it can't detect a correct password entered on the first try. It's a learning project, not production security software.
