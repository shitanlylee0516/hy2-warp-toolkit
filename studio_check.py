import json, re
from urllib.parse import urlparse


def _has_gemini_model(obj):
    if isinstance(obj, str):
        return bool(re.fullmatch(r"(?:models/)?gemini-[\w.-]+", obj))
    if isinstance(obj, list):
        return any(_has_gemini_model(item) for item in obj)
    if isinstance(obj, dict):
        return any(_has_gemini_model(v) for v in obj.values())
    return False


def classify(code, body):
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body).decode("utf-8", errors="ignore")
    else:
        text = ""
    if "user location is not supported" in text.lower():
        return "region"
    if code != 200:
        return "unknown"
    stripped = text.lstrip()
    if stripped.startswith(")]}'"):
        stripped = stripped[4:].lstrip()
    try:
        data = json.loads(stripped)
    except Exception:
        return "unknown"
    return "ok" if isinstance(data, (dict,list)) and not (isinstance(data,dict) and "error" in data) and _has_gemini_model(data) else "unknown"


def _is_target_response(response):
    try:
        parsed = urlparse(response.url)
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host.endswith((".google.com", ".googleapis.com")):
        return False
    path = parsed.path.rstrip("/")
    if path.endswith(("/ListModels", ":ListModels", ".ListModels")):
        return True
    if host == "generativelanguage.googleapis.com" and response.request.method == "GET" and path.endswith("/models"):
        return True
    return False


def verdict(ui, results):
    if ui == "region" or any(v == "region" for _,v in results):
        return "region"
    if ui == "login":
        return "login"
    return "ok" if results and all(v == "ok" for _,v in results) else "unknown"


def attach(page):
    results = []

    def _on_response(response):
        if not _is_target_response(response):
            return
        try:
            body = response.body()
        except Exception:
            body = b""
        results.append((response.status, classify(response.status, body)))

    page.on("response", _on_response)
    return results


def retry_once(pages, cli, retry_web, retry_cli):
    gemini, studio = pages
    unknown_names = tuple(
        name for name, status in (("gemini", gemini), ("studio", studio)) if status == "unknown"
    )
    if unknown_names:
        try:
            new_gemini, new_studio = retry_web(unknown_names)
            if gemini == "unknown":
                gemini = new_gemini
            if studio == "unknown":
                studio = new_studio
        except Exception:
            pass
    if cli == "unknown":
        try:
            cli = retry_cli()
        except Exception:
            pass
    return (gemini, studio, cli)
