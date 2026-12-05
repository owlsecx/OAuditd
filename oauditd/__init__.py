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

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"

__all__ = ["__version__", "__author__", "__website__", "__license__"]
