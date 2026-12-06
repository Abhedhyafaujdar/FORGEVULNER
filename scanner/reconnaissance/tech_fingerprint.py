from __future__ import annotations

from bs4 import BeautifulSoup
from pydantic import BaseModel, Field


class TechFingerprintResult(BaseModel):
    """Detected server banners, page metadata, and web technologies."""

    title: str | None = None
    server_banner: str | None = None
    powered_by: str | None = None
    technologies: list[str] = Field(default_factory=list)
    meta_generator: str | None = None


def fingerprint_http_response(
    headers: dict[str, str],
    body: str,
    content_type: str = "",
) -> TechFingerprintResult:
    """Identify server software and frontend/backend technologies from HTTP headers and HTML."""
    normalized_headers = {k.lower(): v for k, v in headers.items()}
    server_banner = normalized_headers.get("server")
    powered_by = normalized_headers.get("x-powered-by")

    technologies: list[str] = []

    def _add_tech(name: str) -> None:
        if name not in technologies:
            technologies.append(name)

    for header_val in (server_banner, powered_by):
        if not header_val:
            continue
        lower_val = header_val.lower()
        for sig, label in (
            ("nginx", "Nginx"),
            ("apache", "Apache HTTP Server"),
            ("express", "Express.js"),
            ("uvicorn", "Uvicorn"),
            ("gunicorn", "Gunicorn"),
            ("cloudflare", "Cloudflare"),
            ("php", "PHP"),
            ("asp.net", "ASP.NET"),
        ):
            if sig in lower_val:
                _add_tech(label)

    title: str | None = None
    meta_generator: str | None = None

    if "html" in content_type.lower() or "<html" in body[:500].lower():
        soup = BeautifulSoup(body, "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()

        gen_tag = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "generator"})
        if gen_tag and gen_tag.get("content"):
            meta_generator = str(gen_tag["content"]).strip()
            _add_tech(meta_generator)

        lower_body = body.lower()
        if "ng-version" in lower_body or "<app-root" in lower_body:
            _add_tech("Angular")
        if "owasp juice shop" in lower_body:
            _add_tech("OWASP Juice Shop")
        if "__next_data__" in lower_body or "/_next/" in lower_body:
            _add_tech("Next.js")
        if "data-reactroot" in lower_body or "react" in lower_body[:2000]:
            _add_tech("React")
        if "csrfmiddlewaretoken" in lower_body:
            _add_tech("Django")

    return TechFingerprintResult(
        title=title,
        server_banner=server_banner,
        powered_by=powered_by,
        technologies=technologies,
        meta_generator=meta_generator,
    )
