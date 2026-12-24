# cis_debian13_hardening
Debian 13 hardening based on CIS document


cis_debian13.sh  -  CIS Debian Linux 13 Benchmark v1.0.0 (12-16-2025)
#  Audit and remediation for every recommendation (343 items).
#
#  Usage:
#    sudo ./cis_debian13.sh audit      [options]   # read-only check (default)
#    sudo ./cis_debian13.sh remediate  [options]   # check, fix FAILs, re-check
#    ./cis_debian13.sh list                        # list all items
#
#  Options:
#    -l, --level 1|2            CIS level (default 1). Level 2 includes level 1.
#    -p, --profile server|workstation   (default server)
#    -i, --include ID[,ID..]    Only these items (prefix match: -i 5.1 = all of 5.1.x)
#    -x, --exclude ID[,ID..]    Skip these items (prefix match), e.g. site exceptions
#    -c, --config FILE          Bash file that overrides the SITE SETTINGS below
#    -r, --report FILE|DIR      CSV report path (default /var/log/cis-debian13-<mode>-<date>.csv)
#    -e, --evidence FILE|DIR    Also write the current config that proves each PASS item
#        --evidence-all         ...for every item, not only PASS
#    -y, --yes                  Do not ask for confirmation in remediate mode
#    -q, --quiet                Only print the one-line result per item
#
#  Result codes:  PASS | FAIL | FIXED | REBOOT (fixed, effective after reboot)
#                 MANUAL (needs human review / site input) | N/A (not applicable)
#
#  Every file the script changes is first copied to $CIS_BACKUP_DIR.
#  ALWAYS test on a non-production machine first and keep a console session open
#  when hardening SSH, PAM, sudo, and the firewall.
