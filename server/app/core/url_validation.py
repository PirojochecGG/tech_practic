from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit


MAX_URL_LENGTH = 2048
MAX_HOST_LENGTH = 253
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
HOST_LABEL_RE = re.compile(r"^[a-z0-9-]{1,63}$")


class URLValidationError(ValueError):
    """Raised when a target URL violates the scan policy."""


@dataclass(frozen=True)
class ValidatedTargetURL:
    normalized_url: str
    scheme: str
    host: str
    port: int | None


def normalize_target_url(
    value: str,
    *,
    allow_private_targets: bool = False,
) -> ValidatedTargetURL:
    raw = value.strip()
    if not raw:
        raise URLValidationError("URL не должен быть пустым.")

    if len(raw) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL слишком длинный. Максимальная длина составляет {MAX_URL_LENGTH} символов."
        )

    if not SCHEME_RE.match(raw):
        raw = f"https://{raw}"

    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise URLValidationError("Некорректный формат URL.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise URLValidationError("Поддерживаются только URL с протоколом HTTP или HTTPS.")

    if parsed.username or parsed.password:
        raise URLValidationError("URL с учётными данными в адресе запрещены.")

    if parsed.fragment:
        parsed = parsed._replace(fragment="")

    host = parsed.hostname
    if not host:
        raise URLValidationError("URL должен содержать корректный хост.")

    normalized_host = _normalize_host(host, allow_private_targets=allow_private_targets)

    try:
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("Порт должен быть числом в диапазоне от 1 до 65535.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise URLValidationError("Порт должен быть числом в диапазоне от 1 до 65535.")

    netloc = normalized_host
    if ":" in normalized_host:
        netloc = f"[{normalized_host}]"

    if port is not None and port != _default_port_for_scheme(scheme):
        netloc = f"{netloc}:{port}"

    normalized_path = parsed.path or "/"
    normalized = urlunsplit(
        SplitResult(
            scheme=scheme,
            netloc=netloc,
            path=normalized_path,
            query=parsed.query,
            fragment="",
        )
    )

    if len(normalized) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL слишком длинный. Максимальная длина составляет {MAX_URL_LENGTH} символов."
        )

    return ValidatedTargetURL(
        normalized_url=normalized,
        scheme=scheme,
        host=normalized_host,
        port=port,
    )


def _normalize_host(host: str, *, allow_private_targets: bool) -> str:
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("Хост содержит недопустимые символы.") from exc

    if len(ascii_host) > MAX_HOST_LENGTH:
        raise URLValidationError(
            f"Хост слишком длинный. Максимальная длина составляет {MAX_HOST_LENGTH} символа."
        )

    if ascii_host.endswith("."):
        ascii_host = ascii_host[:-1]

    if not ascii_host:
        raise URLValidationError("URL должен содержать корректный хост.")

    try:
        ip = ipaddress.ip_address(ascii_host)
    except ValueError:
        _validate_hostname(ascii_host)
        if ascii_host == "localhost":
            _reject_private_target("localhost", allow_private_targets=allow_private_targets)
        if "." not in ascii_host:
            raise URLValidationError("Хост должен быть полным доменным именем или IP-адресом.")
        return ascii_host

    _validate_ip_target(ip, allow_private_targets=allow_private_targets)
    return ip.compressed


def _validate_hostname(host: str) -> None:
    labels = host.split(".")
    if any(not label for label in labels):
        raise URLValidationError("Хост содержит пустые метки.")

    for label in labels:
        if not HOST_LABEL_RE.match(label):
            raise URLValidationError("Хост содержит недопустимые символы.")
        if label.startswith("-") or label.endswith("-"):
            raise URLValidationError("Метки хоста не должны начинаться или заканчиваться дефисом.")

    if labels[-1].isdigit():
        raise URLValidationError("Домен верхнего уровня не должен состоять только из цифр.")


def _validate_ip_target(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private_targets: bool) -> None:
    if ip.is_loopback:
        _reject_private_target(str(ip), allow_private_targets=allow_private_targets)
    if ip.is_private:
        _reject_private_target(str(ip), allow_private_targets=allow_private_targets)
    if ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        _reject_private_target(str(ip), allow_private_targets=allow_private_targets)


def _reject_private_target(host: str, *, allow_private_targets: bool) -> None:
    if allow_private_targets:
        return
    raise URLValidationError(
        f"Цель {host} относится к локальной или внутренней сети и запрещена вне режима lab-only."
    )


def _default_port_for_scheme(scheme: str) -> int:
    return 80 if scheme == "http" else 443
