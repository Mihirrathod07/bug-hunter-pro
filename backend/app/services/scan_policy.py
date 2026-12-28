from urllib.parse import unquote

from app.models.all_models import Target
from app.services.scope import (
    ScopeError,
    resolve_allowed_addresses,
    resolve_target_address,
    resolve_target_ipv4,
    validate_target_url,
)

MAX_NETWORK_PORTS_PER_SCAN = 10
MAX_AUTH_PROFILES_PER_SCAN = 4


def _validate_auth_config(config: dict):
    ids = config.get("auth_profile_ids")
    if ids is None:
        single = config.get("auth_profile_id")
        ids = [single] if single is not None else []
    if not isinstance(ids, list):
        raise ScopeError("auth_profile_ids must be a list of profile IDs")
    if len(ids) > MAX_AUTH_PROFILES_PER_SCAN:
        raise ScopeError(f"A scan may use at most {MAX_AUTH_PROFILES_PER_SCAN} auth profiles")
    if any(isinstance(x, bool) or not isinstance(x, int) or x < 1 for x in ids):
        raise ScopeError("Auth profile IDs must be positive integers")
    if len(set(ids)) != len(ids):
        raise ScopeError("Auth profile IDs must not contain duplicates")
    config["auth_profile_ids"] = ids

    for key, default, low, high in (
        ("auth_max_pages", 20, 1, 60),
        ("role_matrix_max_urls", 20, 1, 40),
    ):
        value = config.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ScopeError(f"{key} must be an integer between {low} and {high}")
    if not isinstance(config.get("role_matrix", True), bool):
        raise ScopeError("role_matrix must be a boolean")
    if not isinstance(config.get("w6_enabled", True), bool):
        raise ScopeError("w6_enabled must be a boolean")


def _validate_scope_paths(config: dict):
    scope = config.get("scope", {})
    if scope is None:
        scope = {}
    if not isinstance(scope, dict):
        raise ScopeError("Scope must be an object")

    for key in ("include_paths", "exclude_paths"):
        paths = scope.get(key, [])
        if paths is None:
            paths = []
        if not isinstance(paths, list):
            raise ScopeError(f"Scope {key} must be a list of absolute paths")
        normalized_paths = []
        for value in paths:
            if not isinstance(value, str):
                raise ScopeError(f"Scope {key} must contain only absolute paths")
            path = value.strip()
            # Common UI shorthand "/api/*" means the /api path prefix.
            if path.endswith("/*"):
                path = path[:-2] or "/"
            decoded = unquote(path)
            if (
                not path.startswith("/")
                or path.startswith("//")
                or "\\" in decoded
                or "?" in decoded
                or "#" in decoded
                or any(segment in (".", "..") for segment in decoded.split("/"))
            ):
                raise ScopeError(
                    f"Invalid scope path in {key}: '{path[:80]}'. "
                    "Use absolute paths like /api or /api/* (no full URLs, '..', '?', or '#')."
                )
            normalized_paths.append(path.rstrip("/") or "/")
        scope[key] = normalized_paths


def _pin_ip(config: dict, key: str, requested_ip, resolved_ip: str, allowed_ips_fn):
    """Reuse a still-valid pinned IP across round-robin DNS, rejecting genuine changes."""
    if requested_ip is not None and requested_ip != resolved_ip:
        try:
            allowed = allowed_ips_fn()
        except ScopeError as exc:
            raise ScopeError("DNS resolution changed after the scan was queued") from exc
        if requested_ip not in allowed:
            raise ScopeError("DNS resolution changed after the scan was queued")
        resolved_ip = requested_ip
    config[key] = resolved_ip


def validate_scan_request(
    target: Target,
    scan_type: str,
    config: dict,
    authorization_confirmed: bool,
) -> str:
    if not authorization_confirmed:
        raise ScopeError("Explicit authorization confirmation is required before starting a scan")
    if scan_type not in {"web", "api", "network"}:
        raise ScopeError(f"Unsupported scan type: {scan_type}")
    if not isinstance(config, dict):
        raise ScopeError("Scan config must be an object")

    _validate_scope_paths(config)
    _validate_auth_config(config)
    policy_id = config.get("policy_snapshot_id")
    if policy_id is not None and (isinstance(policy_id, bool) or not isinstance(policy_id, int) or policy_id < 1):
        raise ScopeError("policy_snapshot_id must be a positive integer")
    base_url = validate_target_url(
        target.base_url,
        allow_private=target.allow_out_of_scope,
    )
    if scan_type in {"web", "api"}:
        _, pinned_ip = resolve_target_address(
            base_url,
            allow_private=target.allow_out_of_scope,
        )
        _pin_ip(
            config, "pinned_ip", config.get("pinned_ip"), pinned_ip,
            lambda: resolve_allowed_addresses(base_url, allow_private=target.allow_out_of_scope),
        )
    elif scan_type == "network":
        network = config.get("network", {})
        if not isinstance(network, dict):
            raise ScopeError("Network scan settings must be an object")
        ports = network.get("ports")
        if not isinstance(ports, list) or not ports:
            raise ScopeError("Network scans require an explicit list of TCP ports")
        if len(ports) > MAX_NETWORK_PORTS_PER_SCAN:
            raise ScopeError(
                f"Network scans are limited to {MAX_NETWORK_PORTS_PER_SCAN} explicitly selected ports"
            )
        if any(
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            for port in ports
        ):
            raise ScopeError("Network ports must be integers between 1 and 65535")
        if len(set(ports)) != len(ports):
            raise ScopeError("Network port list must not contain duplicates")

        _, pinned_ip = resolve_target_ipv4(
            base_url,
            allow_private=target.allow_out_of_scope,
        )
        _pin_ip(
            network, "pinned_ip", network.get("pinned_ip"), pinned_ip,
            lambda: [
                address for address in resolve_allowed_addresses(
                    base_url,
                    allow_private=target.allow_out_of_scope,
                )
                if ":" not in address
            ],
        )
        config["network"] = network
    return base_url
