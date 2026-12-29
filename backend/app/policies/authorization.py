"""Authorization proof check."""


class AuthorizationError(Exception):
    """Raised when project lacks authorization proof."""
    pass


def check_authorization(project) -> tuple[bool, str]:
    """Verify project has authorization proof.

    Returns (ok, reason). Project must have non-empty authorization_proof_ref.
    """
    if project is None:
        return False, "no project object"

    proof_ref = (getattr(project, "authorization_proof_ref", "") or "").strip()
    if not proof_ref:
        return False, "authorization_proof_ref is empty — cannot run recon"

    proof_note = (getattr(project, "authorization_proof_note", "") or "").strip()
    if proof_note:
        return True, f"authorized: {proof_ref[:60]}"
    return True, f"authorized (no note): {proof_ref[:60]}"


def assert_authorized(project) -> None:
    """Raise AuthorizationError if project not authorized."""
    ok, reason = check_authorization(project)
    if not ok:
        raise AuthorizationError(reason)
