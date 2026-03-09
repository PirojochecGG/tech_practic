from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import httpx

from app.core.config import Settings
from app.schemas.scan import ScanCheck, ScanMetadata, ScanResponse, ScanSummary


@dataclass
class FetchResult:
    response: httpx.Response | None
    error: str | None = None


async def fetch_url(
    client: httpx.AsyncClient,
    url: str,
    *,
    follow_redirects: bool = True,
) -> FetchResult:
    try:
        response = await client.get(url, follow_redirects=follow_redirects)
        return FetchResult(response=response)
    except httpx.HTTPError as exc:
        return FetchResult(response=None, error=str(exc))


def build_url_variants(normalized_url: str) -> tuple[str, str]:
    parsed = urlparse(normalized_url)
    https_url = urlunparse(parsed._replace(scheme="https"))
    http_url = urlunparse(parsed._replace(scheme="http"))
    return https_url, http_url


def build_origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def has_version_in_server_header(value: str) -> bool:
    return bool(re.search(r"\d", value))


def looks_like_directory_listing(text: str) -> bool:
    haystack = text.lower()
    markers = [
        "<title>index of /",
        "directory listing for /",
        "index of /",
    ]
    return any(marker in haystack for marker in markers)


async def probe_sensitive_paths(
    client: httpx.AsyncClient,
    origin: str,
    paths: list[str],
) -> list[dict[str, str | int | None]]:
    async def probe(path: str) -> dict[str, str | int | None]:
        url = f"{origin.rstrip('/')}{path}"
        try:
            response = await client.get(url, follow_redirects=False)
            return {
                "path": path,
                "url": url,
                "status_code": response.status_code,
                "location": response.headers.get("location"),
            }
        except httpx.HTTPError as exc:
            return {
                "path": path,
                "url": url,
                "status_code": None,
                "location": None,
                "error": str(exc),
            }

    return await asyncio.gather(*(probe(path) for path in paths))


def calculate_score(checks: list[ScanCheck]) -> int:
    penalties = {
        ("warn", "low"): 5,
        ("warn", "medium"): 10,
        ("warn", "high"): 15,
        ("fail", "low"): 10,
        ("fail", "medium"): 15,
        ("fail", "high"): 20,
    }

    score = 100

    for check in checks:
        score -= penalties.get((check.status, check.risk), 0)

    return max(score, 0)


def overall_risk_from_score(score: int) -> str:
    if score >= 85:
        return "low"
    if score >= 60:
        return "medium"
    return "high"


async def run_scan(target_url: str, settings: Settings) -> ScanResponse:
    normalized_url = target_url
    https_url, http_url = build_url_variants(normalized_url)

    async with httpx.AsyncClient(
        headers={"User-Agent": settings.user_agent},
        timeout=settings.request_timeout_seconds,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        verify=True,
        http2=True,
    ) as client:
        https_result, http_result = await asyncio.gather(
            fetch_url(client, https_url, follow_redirects=True),
            fetch_url(client, http_url, follow_redirects=True),
        )

        https_available = False
        active_response: httpx.Response | None = None

        if https_result.response and urlparse(str(https_result.response.url)).scheme == "https":
            https_available = True
            active_response = https_result.response
        elif http_result.response and urlparse(str(http_result.response.url)).scheme == "https":
            https_available = True
            active_response = http_result.response
        elif http_result.response:
            active_response = http_result.response

        headers = active_response.headers if active_response else {}
        body_text = active_response.text[:100_000] if active_response else ""
        csp = headers.get("content-security-policy", "")
        server_header = headers.get("server")

        checks: list[ScanCheck] = []

        if https_available:
            checks.append(
                ScanCheck(
                    code="https_available",
                    title="HTTPS available",
                    status="pass",
                    risk="low",
                    details="Target is reachable over HTTPS.",
                    recommendation="Keep TLS enabled and certificates valid.",
                )
            )
        else:
            details = https_result.error or "HTTPS request failed."
            checks.append(
                ScanCheck(
                    code="https_available",
                    title="HTTPS available",
                    status="fail",
                    risk="high",
                    details=details,
                    recommendation="Enable HTTPS and install a valid TLS certificate.",
                )
            )

        if http_result.response and urlparse(str(http_result.response.url)).scheme == "https":
            checks.append(
                ScanCheck(
                    code="http_redirects_to_https",
                    title="HTTP redirects to HTTPS",
                    status="pass",
                    risk="low",
                    details="HTTP requests are redirected to HTTPS.",
                    recommendation="Keep the redirect enabled permanently.",
                )
            )
        elif http_result.response:
            checks.append(
                ScanCheck(
                    code="http_redirects_to_https",
                    title="HTTP redirects to HTTPS",
                    status="warn",
                    risk="medium",
                    details="HTTP is reachable but does not redirect to HTTPS.",
                    recommendation="Configure a permanent redirect from HTTP to HTTPS.",
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="http_redirects_to_https",
                    title="HTTP redirects to HTTPS",
                    status="info",
                    risk="info",
                    details=http_result.error or "HTTP behaviour could not be verified.",
                    recommendation="Verify redirect behaviour manually if needed.",
                )
            )

        if https_available:
            hsts_header = headers.get("strict-transport-security")
            if hsts_header:
                checks.append(
                    ScanCheck(
                        code="hsts",
                        title="HSTS",
                        status="pass",
                        risk="low",
                        details="Strict-Transport-Security header is present.",
                        recommendation="Keep HSTS configured on HTTPS responses.",
                        evidence=hsts_header,
                    )
                )
            else:
                checks.append(
                    ScanCheck(
                        code="hsts",
                        title="HSTS",
                        status="warn",
                        risk="medium",
                        details="Strict-Transport-Security header is missing.",
                        recommendation="Add HSTS after confirming HTTPS works correctly everywhere.",
                    )
                )
        else:
            checks.append(
                ScanCheck(
                    code="hsts",
                    title="HSTS",
                    status="info",
                    risk="info",
                    details="HSTS was not evaluated because HTTPS is not available.",
                    recommendation="Enable HTTPS first, then configure HSTS.",
                )
            )

        if csp:
            checks.append(
                ScanCheck(
                    code="csp",
                    title="Content-Security-Policy",
                    status="pass",
                    risk="low",
                    details="CSP header is present.",
                    recommendation="Review the policy regularly and keep it restrictive.",
                    evidence=csp,
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="csp",
                    title="Content-Security-Policy",
                    status="warn",
                    risk="medium",
                    details="CSP header is missing.",
                    recommendation="Add a Content-Security-Policy header.",
                )
            )

        x_content_type_options = headers.get("x-content-type-options", "")
        if "nosniff" in x_content_type_options.lower():
            checks.append(
                ScanCheck(
                    code="x_content_type_options",
                    title="X-Content-Type-Options",
                    status="pass",
                    risk="low",
                    details="X-Content-Type-Options is configured with nosniff.",
                    recommendation="Keep nosniff enabled for script and style resources.",
                    evidence=x_content_type_options,
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="x_content_type_options",
                    title="X-Content-Type-Options",
                    status="warn",
                    risk="medium",
                    details="X-Content-Type-Options: nosniff is missing.",
                    recommendation="Add X-Content-Type-Options: nosniff.",
                )
            )

        referrer_policy = headers.get("referrer-policy")
        if referrer_policy:
            checks.append(
                ScanCheck(
                    code="referrer_policy",
                    title="Referrer-Policy",
                    status="pass",
                    risk="low",
                    details="Referrer-Policy header is present.",
                    recommendation="Keep a privacy-friendly referrer policy configured.",
                    evidence=referrer_policy,
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="referrer_policy",
                    title="Referrer-Policy",
                    status="warn",
                    risk="low",
                    details="Referrer-Policy header is missing.",
                    recommendation="Add Referrer-Policy, for example strict-origin-when-cross-origin.",
                )
            )

        anti_framing_evidence = (
            headers.get("x-frame-options")
            or ("frame-ancestors in CSP" if "frame-ancestors" in csp.lower() else None)
        )

        if anti_framing_evidence:
            checks.append(
                ScanCheck(
                    code="anti_framing",
                    title="Anti-framing protection",
                    status="pass",
                    risk="low",
                    details="Embedding restrictions are configured.",
                    recommendation="Prefer CSP frame-ancestors as the main modern mechanism.",
                    evidence=str(anti_framing_evidence),
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="anti_framing",
                    title="Anti-framing protection",
                    status="warn",
                    risk="medium",
                    details="No clickjacking protection header was detected.",
                    recommendation="Add CSP frame-ancestors and optionally X-Frame-Options for legacy support.",
                )
            )

        permissions_policy = headers.get("permissions-policy")
        if permissions_policy:
            checks.append(
                ScanCheck(
                    code="permissions_policy",
                    title="Permissions-Policy",
                    status="pass",
                    risk="low",
                    details="Permissions-Policy header is present.",
                    recommendation="Keep browser features limited to what the app really needs.",
                    evidence=permissions_policy,
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="permissions_policy",
                    title="Permissions-Policy",
                    status="warn",
                    risk="low",
                    details="Permissions-Policy header is missing.",
                    recommendation="Consider adding Permissions-Policy to restrict unnecessary browser features.",
                )
            )

        if server_header:
            risk = "medium" if has_version_in_server_header(server_header) else "low"
            checks.append(
                ScanCheck(
                    code="server_header_exposure",
                    title="Server header exposure",
                    status="warn",
                    risk=risk,
                    details="Server banner is exposed in the response headers.",
                    recommendation="Hide or minimize server banner details where possible.",
                    evidence=server_header,
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="server_header_exposure",
                    title="Server header exposure",
                    status="pass",
                    risk="low",
                    details="No Server header was detected.",
                    recommendation="Keep banner disclosure minimized.",
                )
            )

        if body_text and looks_like_directory_listing(body_text):
            checks.append(
                ScanCheck(
                    code="directory_listing",
                    title="Directory listing",
                    status="fail",
                    risk="high",
                    details="The response looks like an open directory listing.",
                    recommendation="Disable autoindex or directory listing on the web server.",
                )
            )
        else:
            checks.append(
                ScanCheck(
                    code="directory_listing",
                    title="Directory listing",
                    status="pass",
                    risk="low",
                    details="No obvious directory listing pattern was detected.",
                    recommendation="Keep directory indexing disabled.",
                )
            )

        if active_response:
            probe_origin = build_origin(str(active_response.url))
            findings = await probe_sensitive_paths(client, probe_origin, settings.sensitive_path_list)

            dangerous_paths = {
                "/.env",
                "/.git/HEAD",
                "/backup.zip",
                "/config.php",
                "/phpinfo.php",
                "/server-status",
            }

            visible_findings = [
                item
                for item in findings
                if item["status_code"] in {200, 401, 403, 301, 302, 307, 308}
            ]
            dangerous_visible = [
                item for item in visible_findings if item["path"] in dangerous_paths
            ]

            if dangerous_visible:
                details = ", ".join(
                    f"{item['path']} ({item['status_code']})" for item in dangerous_visible
                )
                checks.append(
                    ScanCheck(
                        code="sensitive_paths",
                        title="Sensitive paths",
                        status="fail",
                        risk="high",
                        details=f"Potentially sensitive endpoints are reachable: {details}.",
                        recommendation="Remove, restrict, or block access to sensitive files and service endpoints.",
                    )
                )
            elif visible_findings:
                details = ", ".join(
                    f"{item['path']} ({item['status_code']})" for item in visible_findings
                )
                checks.append(
                    ScanCheck(
                        code="sensitive_paths",
                        title="Sensitive paths",
                        status="warn",
                        risk="medium",
                        details=f"Administrative or service endpoints were discovered: {details}.",
                        recommendation="Review whether these endpoints should be public and protect them if needed.",
                    )
                )
            else:
                checks.append(
                    ScanCheck(
                        code="sensitive_paths",
                        title="Sensitive paths",
                        status="pass",
                        risk="low",
                        details="No configured sensitive paths were discovered.",
                        recommendation="Keep unnecessary endpoints disabled.",
                    )
                )
        else:
            checks.append(
                ScanCheck(
                    code="sensitive_paths",
                    title="Sensitive paths",
                    status="info",
                    risk="info",
                    details="Path probing was skipped because the target was not reachable.",
                    recommendation="Retry after confirming the target URL is accessible.",
                )
            )

    score = calculate_score(checks)

    summary = ScanSummary(
        total_checks=len(checks),
        passed=sum(1 for item in checks if item.status == "pass"),
        warnings=sum(1 for item in checks if item.status == "warn"),
        failed=sum(1 for item in checks if item.status == "fail"),
        informational=sum(1 for item in checks if item.status == "info"),
        score=score,
        overall_risk=overall_risk_from_score(score),
    )

    metadata = ScanMetadata(
        normalized_url=normalized_url,
        final_url=str(active_response.url) if active_response else None,
        http_status=active_response.status_code if active_response else None,
        server_header=server_header,
        scanned_at=datetime.now(timezone.utc),
    )

    return ScanResponse(metadata=metadata, summary=summary, checks=checks)