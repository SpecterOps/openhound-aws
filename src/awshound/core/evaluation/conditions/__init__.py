"""IAM policy Condition resolution.

Resolves Condition blocks to a tristate ``Resolution`` against a
``PolicyVariableContext``, applying attacker-favorable bias on
``UNKNOWN`` results — appropriate for an attack-path tool.
"""
