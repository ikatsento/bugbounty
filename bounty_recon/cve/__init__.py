"""Version-aware CVE fingerprinting with CISA KEV enrichment.

Exposes :func:`run` (imported from :mod:`bounty_recon.cve.engine`) which
fingerprints known-vulnerable products from a single fetch of the target,
reads the running version where it is exposed unauthenticated, and only
claims a CVE when the version falls inside the vulnerable range.
"""

from bounty_recon.cve.engine import run

__all__ = ["run"]
