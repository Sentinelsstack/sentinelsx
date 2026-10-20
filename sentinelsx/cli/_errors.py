"""Shared CLI error helpers.

Maps exceptions to the documented exit-code contract:

* ``0`` - success
* ``1`` - error
* ``2`` - usage error **or unauthorised target** (scope refusal)
* ``130`` - interrupted
"""

from __future__ import annotations

#: Exit code used for usage errors and scope refusals.
EXIT_USAGE = 2

#: Exit code used for generic runtime errors.
EXIT_ERROR = 1


def exit_code_for(exc: BaseException) -> int:
    """Return the CLI exit code that matches *exc*.

    Scope violations and scope-file problems are reported as ``2`` so that
    CI pipelines can tell "the target is not authorised - stop" apart from
    "the tool failed - maybe retry".
    """
    from ..core.scope import ScopeError, ScopeViolation

    if isinstance(exc, (ScopeViolation, ScopeError)):
        return EXIT_USAGE
    return EXIT_ERROR


__all__ = ["EXIT_ERROR", "EXIT_USAGE", "exit_code_for"]
