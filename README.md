# Debian 13 hardening with CIS

`cis_debian13.sh` audits Debian 13 servers and workstations against the **CIS Debian Linux 13 Benchmark v1.0.0** (16 December 2025). It covers **343 recommendations** and can apply fixes for failed checks.

[Quick start](#quick-start) · [Remediation](#remediation) · [Options](#options) · [Reports and evidence](#reports-and-evidence) · [Result codes](#result-codes)

## Quick start

Run a read-only audit from the directory containing the script. The default profile is **Level 1 Server**.

```bash
sudo ./cis_debian13.sh audit
```

To browse all recommendations and their IDs, run the following command.

```bash
./cis_debian13.sh list
```

### Choose what to audit

Run a Level 2 workstation audit. Level 2 includes all Level 1 checks for the selected profile.

```bash
sudo ./cis_debian13.sh audit --profile workstation --level 2
```

Use an ID prefix to check only section `5.1`, including its subsections.

```bash
sudo ./cis_debian13.sh audit --include 5.1
```

## Remediation

> [!WARNING]
> Test on a non-production machine first. Keep a console session open when changing SSH, PAM, sudo, or firewall settings so you can recover access if needed.

Review the audit results before applying changes. The example below uses the same scope as the section `5.1` audit above.

```bash
sudo ./cis_debian13.sh remediate --include 5.1
```

The script checks the selected items, attempts to fix failures, and checks them again. Before changing a file, it copies the original to `$CIS_BACKUP_DIR`.

To remediate the full default profile, omit the filter.

```bash
sudo ./cis_debian13.sh remediate
```

## Options

| Option | Argument | Effect |
| --- | --- | --- |
| `-l`, `--level` | `1` or `2` | Select the CIS level. Defaults to `1`. |
| `-p`, `--profile` | `server` or `workstation` | Select the system profile. Defaults to `server`. |
| `-i`, `--include` | `ID[,ID...]` | Run only checks matching the specified ID prefixes. |
| `-x`, `--exclude` | `ID[,ID...]` | Skip matching ID prefixes, such as site-specific exceptions. |
| `-c`, `--config` | `FILE` | Load a Bash file that overrides the script’s site settings. |
| `-r`, `--report` | `FILE` or `DIR` | Choose where to write the CSV report. |
| `-e`, `--evidence` | `FILE` or `DIR` | Save the current configuration supporting each `PASS` result. |
| `--evidence-all` | — | Include evidence for every result. |
| `-y`, `--yes` | — | Skip the confirmation prompt during remediation. |
| `-q`, `--quiet` | — | Print one result line per item. |

## Reports and evidence

The default CSV report path is `/var/log/cis-debian13-<mode>-<date>.csv`.

To save a report and collect configuration evidence for every check, specify both output paths and add `--evidence-all`.

```bash
sudo ./cis_debian13.sh audit \
  --report /var/log/cis-debian13-audit.csv \
  --evidence /var/log/cis-debian13-evidence.txt \
  --evidence-all
```

## Result codes

| Code | Meaning | Next step |
| --- | --- | --- |
| `PASS` | The check passed. | No action needed. |
| `FAIL` | The check failed. | Review the finding and decide whether to apply a fix. |
| `FIXED` | The script corrected the issue. | Review the change in the report. |
| `REBOOT` | The fix takes effect after a reboot. | Schedule a reboot, then repeat the audit. |
| `MANUAL` | The check needs human review or site-specific input. | Verify the setting against your local policy. |
| `N/A` | The recommendation does not apply. | No action needed. |
