from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import httpx

from app.core.config import Settings
from app.core.url_validation import normalize_target_url
from app.schemas.scan import ScanCheck, ScanMetadata, ScanOptions, ScanResponse, ScanSummary


@dataclass
class FetchResult:
    response: httpx.Response | None
    error: str | None = None


@dataclass
class ParsedCookie:
    name: str
    attributes: set[str]
    samesite: str | None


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
    markers = ["<title>index of /", "directory listing for /", "index of /"]
    return any(marker in haystack for marker in markers)


def parse_set_cookie_headers(headers: httpx.Headers) -> list[ParsedCookie]:
    parsed: list[ParsedCookie] = []

    for raw_cookie in headers.get_list("set-cookie"):
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts:
            continue

        attributes: set[str] = set()
        samesite: str | None = None

        for attribute in parts[1:]:
            name, _, value = attribute.partition("=")
            attribute_name = name.strip().lower()
            attributes.add(attribute_name)
            if attribute_name == "samesite":
                samesite = value.strip().lower() or None

        cookie_name = parts[0].split("=", 1)[0].strip() or "cookie"
        parsed.append(ParsedCookie(name=cookie_name, attributes=attributes, samesite=samesite))

    return parsed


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


async def run_scan(
    target_url: str,
    settings: Settings,
    options: ScanOptions | None = None,
) -> ScanResponse:
    selected_options = options or ScanOptions()
    normalized_url = normalize_target_url(
        target_url,
        allow_private_targets=settings.lab_only_mode,
    ).normalized_url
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

        headers = active_response.headers if active_response else httpx.Headers()
        body_text = active_response.text[:100_000] if active_response else ""
        csp = headers.get("content-security-policy", "")
        server_header = headers.get("server")

        checks: list[ScanCheck] = []

        if selected_options.transport_security:
            append_transport_checks(
                checks=checks,
                https_available=https_available,
                https_result=https_result,
                http_result=http_result,
                headers=headers,
            )

        if selected_options.security_headers:
            append_security_header_checks(
                checks=checks,
                headers=headers,
                https_available=https_available,
                csp=csp,
            )

        if selected_options.cross_origin_policy:
            append_cross_origin_checks(checks=checks, headers=headers)

        if selected_options.cookie_security:
            append_cookie_checks(
                checks=checks,
                headers=headers,
                https_available=https_available,
            )

        if selected_options.exposure_checks:
            await append_exposure_checks(
                checks=checks,
                client=client,
                active_response=active_response,
                body_text=body_text,
                server_header=server_header,
                settings=settings,
                headers=headers,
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


def append_transport_checks(
    *,
    checks: list[ScanCheck],
    https_available: bool,
    https_result: FetchResult,
    http_result: FetchResult,
    headers: httpx.Headers,
) -> None:
    if https_available:
        checks.append(
            ScanCheck(
                code="https_available",
                title="Доступность HTTPS",
                status="pass",
                risk="low",
                details="Целевой ресурс доступен по HTTPS.",
                recommendation="Сохраняйте TLS включенным и следите за валидностью сертификатов.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="https_available",
                title="Доступность HTTPS",
                status="fail",
                risk="high",
                details=https_result.error or "Не удалось выполнить HTTPS-запрос.",
                recommendation="Включите HTTPS и установите корректный TLS-сертификат.",
            )
        )

    if http_result.response and urlparse(str(http_result.response.url)).scheme == "https":
        checks.append(
            ScanCheck(
                code="http_redirects_to_https",
                title="Перенаправление HTTP на HTTPS",
                status="pass",
                risk="low",
                details="HTTP-запросы перенаправляются на HTTPS.",
                recommendation="Сохраняйте постоянное перенаправление включенным.",
            )
        )
    elif http_result.response:
        checks.append(
            ScanCheck(
                code="http_redirects_to_https",
                title="Перенаправление HTTP на HTTPS",
                status="warn",
                risk="medium",
                details="HTTP доступен, но не перенаправляет на HTTPS.",
                recommendation="Настройте постоянный редирект с HTTP на HTTPS.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="http_redirects_to_https",
                title="Перенаправление HTTP на HTTPS",
                status="info",
                risk="info",
                details=http_result.error or "Не удалось проверить поведение HTTP.",
                recommendation="При необходимости проверьте редирект вручную.",
            )
        )

    hsts_header = headers.get("strict-transport-security")
    if https_available and hsts_header:
        checks.append(
            ScanCheck(
                code="hsts",
                title="HSTS",
                status="pass",
                risk="low",
                details="Заголовок Strict-Transport-Security присутствует.",
                recommendation="Оставьте HSTS настроенным для HTTPS-ответов.",
                evidence=hsts_header,
            )
        )
    elif https_available:
        checks.append(
            ScanCheck(
                code="hsts",
                title="HSTS",
                status="warn",
                risk="medium",
                details="Заголовок Strict-Transport-Security отсутствует.",
                recommendation="Добавьте HSTS после проверки, что HTTPS корректно работает везде.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="hsts",
                title="HSTS",
                status="info",
                risk="info",
                details="HSTS не оценивался, потому что HTTPS недоступен.",
                recommendation="Сначала включите HTTPS, затем настройте HSTS.",
            )
        )


def append_security_header_checks(
    *,
    checks: list[ScanCheck],
    headers: httpx.Headers,
    https_available: bool,
    csp: str,
) -> None:
    if csp:
        checks.append(
            ScanCheck(
                code="csp",
                title="Content-Security-Policy",
                status="pass",
                risk="low",
                details="Заголовок CSP присутствует.",
                recommendation="Регулярно пересматривайте политику и сохраняйте ее строгой.",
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
                details="Заголовок CSP отсутствует.",
                recommendation="Добавьте заголовок Content-Security-Policy.",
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
                details="X-Content-Type-Options настроен со значением nosniff.",
                recommendation="Сохраняйте nosniff для скриптов и стилей.",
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
                details="Значение X-Content-Type-Options: nosniff отсутствует.",
                recommendation="Добавьте X-Content-Type-Options: nosniff.",
            )
        )

    referrer_policy = headers.get("referrer-policy")
    if referrer_policy:
        checks.append(
            ScanCheck(
                code="referrer_policy",
                title="Политика Referer",
                status="pass",
                risk="low",
                details="Заголовок Referrer-Policy присутствует.",
                recommendation="Используйте политику referer, безопасную для приватности.",
                evidence=referrer_policy,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="referrer_policy",
                title="Политика Referer",
                status="warn",
                risk="low",
                details="Заголовок Referrer-Policy отсутствует.",
                recommendation="Добавьте Referrer-Policy, например strict-origin-when-cross-origin.",
            )
        )

    anti_framing_evidence = (
        headers.get("x-frame-options")
        or ("frame-ancestors" if "frame-ancestors" in csp.lower() else None)
    )
    if anti_framing_evidence:
        checks.append(
            ScanCheck(
                code="anti_framing",
                title="Защита от встраивания",
                status="pass",
                risk="low",
                details="Ограничения на встраивание настроены.",
                recommendation="Предпочтительно использовать CSP frame-ancestors как основной современный механизм.",
                evidence=str(anti_framing_evidence),
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="anti_framing",
                title="Защита от встраивания",
                status="warn",
                risk="medium",
                details="Заголовки защиты от кликджекинга не обнаружены.",
                recommendation="Добавьте CSP frame-ancestors и при необходимости X-Frame-Options для старых клиентов.",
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
                details="Заголовок Permissions-Policy присутствует.",
                recommendation="Ограничивайте возможности браузера только тем, что действительно нужно приложению.",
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
                details="Заголовок Permissions-Policy отсутствует.",
                recommendation="Рассмотрите добавление Permissions-Policy для ограничения лишних возможностей браузера.",
            )
        )

    legacy_xss = headers.get("x-xss-protection")
    checks.append(
        ScanCheck(
            code="x_xss_protection",
            title="X-XSS-Protection",
            status="info",
            risk="info",
            details=(
                "Обнаружен устаревший заголовок X-XSS-Protection."
                if legacy_xss
                else "Заголовок X-XSS-Protection не используется."
            ),
            recommendation=(
                "Не полагайтесь на X-XSS-Protection как на основную защиту, используйте CSP."
                if legacy_xss
                else "Это нормально для современных браузеров, если настроен CSP."
            ),
            evidence=legacy_xss,
        )
    )

    if not https_available:
        checks.append(
            ScanCheck(
                code="headers_context",
                title="Контекст HTTPS для заголовков",
                status="info",
                risk="info",
                details="Часть заголовков безопасности оценивалась без полноценного HTTPS-контекста.",
                recommendation="Сначала включите HTTPS, затем повторите проверку заголовков.",
            )
        )


def append_cross_origin_checks(
    *,
    checks: list[ScanCheck],
    headers: httpx.Headers,
) -> None:
    coop = headers.get("cross-origin-opener-policy")
    if coop and "same-origin" in coop.lower():
        checks.append(
            ScanCheck(
                code="coop",
                title="Cross-Origin-Opener-Policy",
                status="pass",
                risk="low",
                details="Политика COOP ограничивает совместное использование контекста окна.",
                recommendation="Сохраняйте режим same-origin для чувствительных приложений.",
                evidence=coop,
            )
        )
    elif coop:
        checks.append(
            ScanCheck(
                code="coop",
                title="Cross-Origin-Opener-Policy",
                status="warn",
                risk="low",
                details="Заголовок COOP присутствует, но не использует наиболее строгий режим.",
                recommendation="Рассмотрите same-origin или same-origin-allow-popups, если это совместимо с приложением.",
                evidence=coop,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="coop",
                title="Cross-Origin-Opener-Policy",
                status="warn",
                risk="low",
                details="Заголовок COOP отсутствует.",
                recommendation="Добавьте Cross-Origin-Opener-Policy для лучшей изоляции окон.",
            )
        )

    corp = headers.get("cross-origin-resource-policy")
    if corp:
        checks.append(
            ScanCheck(
                code="corp",
                title="Cross-Origin-Resource-Policy",
                status="pass",
                risk="low",
                details="Заголовок CORP присутствует.",
                recommendation="Проверьте, что политика CORP соответствует модели загрузки ресурсов.",
                evidence=corp,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="corp",
                title="Cross-Origin-Resource-Policy",
                status="warn",
                risk="low",
                details="Заголовок CORP отсутствует.",
                recommendation="Добавьте Cross-Origin-Resource-Policy для ограничения нежелательных встраиваний ресурсов.",
            )
        )

    coep = headers.get("cross-origin-embedder-policy")
    if coep and "require-corp" in coep.lower():
        checks.append(
            ScanCheck(
                code="coep",
                title="Cross-Origin-Embedder-Policy",
                status="pass",
                risk="low",
                details="Политика COEP настроена в режиме require-corp.",
                recommendation="Сохраняйте COEP, если приложению нужна усиленная изоляция.",
                evidence=coep,
            )
        )
    elif coep:
        checks.append(
            ScanCheck(
                code="coep",
                title="Cross-Origin-Embedder-Policy",
                status="warn",
                risk="low",
                details="Заголовок COEP присутствует, но использует менее строгий режим.",
                recommendation="Рассмотрите require-corp там, где нужна строгая изоляция ресурсов.",
                evidence=coep,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="coep",
                title="Cross-Origin-Embedder-Policy",
                status="info",
                risk="info",
                details="Заголовок COEP отсутствует.",
                recommendation="Добавьте COEP, если приложению нужна строгая cross-origin изоляция.",
            )
        )

    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials")
    if acao == "*" and acac and acac.lower() == "true":
        checks.append(
            ScanCheck(
                code="cors_policy",
                title="Политика CORS",
                status="fail",
                risk="high",
                details="Сервер разрешает любой origin и одновременно credentials.",
                recommendation="Ограничьте CORS доверенными origin и не сочетайте wildcard с credentials.",
                evidence=f"ACAO={acao}; ACAC={acac}",
            )
        )
    elif acao == "*":
        checks.append(
            ScanCheck(
                code="cors_policy",
                title="Политика CORS",
                status="warn",
                risk="medium",
                details="Сервер разрешает запросы из любого origin.",
                recommendation="Ограничьте CORS конкретными origin, если API не является полностью публичным.",
                evidence=f"ACAO={acao}",
            )
        )
    elif acao:
        checks.append(
            ScanCheck(
                code="cors_policy",
                title="Политика CORS",
                status="pass",
                risk="low",
                details="CORS ограничен конкретным origin.",
                recommendation="Периодически пересматривайте список доверенных origin.",
                evidence=f"ACAO={acao}",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="cors_policy",
                title="Политика CORS",
                status="info",
                risk="info",
                details="Заголовок Access-Control-Allow-Origin не обнаружен.",
                recommendation="Это нормально для страниц без cross-origin API-доступа.",
            )
        )


def append_cookie_checks(
    *,
    checks: list[ScanCheck],
    headers: httpx.Headers,
    https_available: bool,
) -> None:
    cookies = parse_set_cookie_headers(headers)
    if not cookies:
        checks.append(
            ScanCheck(
                code="cookies_present",
                title="Cookie-файлы сессии",
                status="info",
                risk="info",
                details="Set-Cookie в ответе не обнаружены.",
                recommendation="Если приложение использует сессию, отдельно проверьте настройки cookies на защищенных маршрутах.",
            )
        )
        return

    insecure_cookies = [cookie.name for cookie in cookies if "secure" not in cookie.attributes]
    checks.append(
        ScanCheck(
            code="cookie_secure",
            title="Secure для cookies",
            status="warn" if insecure_cookies and https_available else "pass",
            risk="medium" if insecure_cookies and https_available else "low",
            details=(
                f"Не все cookies помечены Secure: {', '.join(insecure_cookies)}."
                if insecure_cookies and https_available
                else "Cookies не обнаружены без атрибута Secure либо HTTPS не используется."
            ),
            recommendation="Добавьте атрибут Secure ко всем чувствительным cookies на HTTPS.",
        )
    )

    non_httponly_cookies = [cookie.name for cookie in cookies if "httponly" not in cookie.attributes]
    checks.append(
        ScanCheck(
            code="cookie_httponly",
            title="HttpOnly для cookies",
            status="warn" if non_httponly_cookies else "pass",
            risk="medium" if non_httponly_cookies else "low",
            details=(
                f"Не все cookies помечены HttpOnly: {', '.join(non_httponly_cookies)}."
                if non_httponly_cookies
                else "Все обнаруженные cookies используют HttpOnly."
            ),
            recommendation="Добавьте HttpOnly для cookies, которые не должны читаться JavaScript.",
        )
    )

    missing_samesite = [cookie.name for cookie in cookies if not cookie.samesite]
    weak_samesite = [cookie.name for cookie in cookies if cookie.samesite == "none"]
    if missing_samesite:
        checks.append(
            ScanCheck(
                code="cookie_samesite",
                title="SameSite для cookies",
                status="warn",
                risk="low",
                details=f"Не у всех cookies задан SameSite: {', '.join(missing_samesite)}.",
                recommendation="Установите SameSite=Lax или SameSite=Strict там, где не требуется кросс-сайтовая отправка.",
            )
        )
    elif weak_samesite:
        checks.append(
            ScanCheck(
                code="cookie_samesite",
                title="SameSite для cookies",
                status="warn",
                risk="low",
                details=f"Некоторые cookies используют SameSite=None: {', '.join(weak_samesite)}.",
                recommendation="Используйте SameSite=None только там, где кросс-сайтовая работа действительно нужна, и вместе с Secure.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="cookie_samesite",
                title="SameSite для cookies",
                status="pass",
                risk="low",
                details="Все обнаруженные cookies имеют атрибут SameSite.",
                recommendation="Сохраняйте строгую политику SameSite для снижения CSRF-рисков.",
            )
        )


async def append_exposure_checks(
    *,
    checks: list[ScanCheck],
    client: httpx.AsyncClient,
    active_response: httpx.Response | None,
    body_text: str,
    server_header: str | None,
    settings: Settings,
    headers: httpx.Headers,
) -> None:
    if server_header:
        risk = "medium" if has_version_in_server_header(server_header) else "low"
        checks.append(
            ScanCheck(
                code="server_header_exposure",
                title="Раскрытие заголовка Server",
                status="warn",
                risk=risk,
                details="Баннер сервера раскрывается в заголовках ответа.",
                recommendation="По возможности скрывайте или минимизируйте детали баннера сервера.",
                evidence=server_header,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="server_header_exposure",
                title="Раскрытие заголовка Server",
                status="pass",
                risk="low",
                details="Заголовок Server не обнаружен.",
                recommendation="Сохраняйте минимальное раскрытие информации о сервере.",
            )
        )

    powered_by = headers.get("x-powered-by")
    if powered_by:
        checks.append(
            ScanCheck(
                code="x_powered_by_exposure",
                title="Раскрытие X-Powered-By",
                status="warn",
                risk="medium",
                details="Приложение раскрывает используемую платформу или фреймворк.",
                recommendation="Отключите или минимизируйте заголовок X-Powered-By.",
                evidence=powered_by,
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="x_powered_by_exposure",
                title="Раскрытие X-Powered-By",
                status="pass",
                risk="low",
                details="Заголовок X-Powered-By не обнаружен.",
                recommendation="Сохраняйте минимальное раскрытие технологического стека.",
            )
        )

    if body_text and looks_like_directory_listing(body_text):
        checks.append(
            ScanCheck(
                code="directory_listing",
                title="Листинг директорий",
                status="fail",
                risk="high",
                details="Ответ похож на открытый листинг директорий.",
                recommendation="Отключите autoindex или показ содержимого директорий на веб-сервере.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="directory_listing",
                title="Листинг директорий",
                status="pass",
                risk="low",
                details="Явных признаков листинга директорий не обнаружено.",
                recommendation="Сохраняйте индексацию директорий отключенной.",
            )
        )

    if not active_response:
        checks.append(
            ScanCheck(
                code="sensitive_paths",
                title="Чувствительные пути",
                status="info",
                risk="info",
                details="Проверка путей пропущена, потому что целевой ресурс недоступен.",
                recommendation="Повторите попытку после проверки доступности целевого URL.",
            )
        )
        return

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
    dangerous_visible = [item for item in visible_findings if item["path"] in dangerous_paths]

    if dangerous_visible:
        details = ", ".join(
            f"{item['path']} ({item['status_code']})" for item in dangerous_visible
        )
        checks.append(
            ScanCheck(
                code="sensitive_paths",
                title="Чувствительные пути",
                status="fail",
                risk="high",
                details=f"Потенциально чувствительные конечные точки доступны: {details}.",
                recommendation="Удалите, ограничьте или заблокируйте доступ к чувствительным файлам и служебным точкам.",
            )
        )
    elif visible_findings:
        details = ", ".join(
            f"{item['path']} ({item['status_code']})" for item in visible_findings
        )
        checks.append(
            ScanCheck(
                code="sensitive_paths",
                title="Чувствительные пути",
                status="warn",
                risk="medium",
                details=f"Обнаружены административные или служебные конечные точки: {details}.",
                recommendation="Проверьте, должны ли эти точки быть публичными, и защитите их при необходимости.",
            )
        )
    else:
        checks.append(
            ScanCheck(
                code="sensitive_paths",
                title="Чувствительные пути",
                status="pass",
                risk="low",
                details="Настроенные чувствительные пути не обнаружены.",
                recommendation="Оставляйте ненужные конечные точки отключенными.",
            )
        )
