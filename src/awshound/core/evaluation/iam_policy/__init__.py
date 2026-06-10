"""In-house, MIT-licensed IAM policy engine (replaces the GPL ``iam-ape``).

Behaviorally equivalent to iam-ape's authorization decisions, but an
independent design built around AWSHound's needs. Imports nothing from the rest
of ``awshound`` so it can later be extracted to a standalone package.

See ``docs/iam-ape-replacement.md`` §8 for the design.
"""

from awshound.core.evaluation.iam_policy.catalog import ActionCatalog

__all__ = ["ActionCatalog"]
