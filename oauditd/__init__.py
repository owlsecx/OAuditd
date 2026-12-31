# OAuditd — offline auditd rules & configuration auditor.
#
# Reads auditd.conf, rules.d/*.rules and audit.rules (on this host or in a
# mounted tree) and reports CIS/STIG coverage gaps, risky storage/failure
# settings, missing immutability, syscall-arch blind spots, duplicates and
# parse errors. Strictly read-only — it never runs auditctl or edits anything.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

from .identity import __all__, __author__, __license__, __version__, __website__
