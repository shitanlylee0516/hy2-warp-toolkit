import os
import re
from bridge import bridge
import sys
from pathlib import Path
import time


_REGION = (
    "User location is not supported for the API use",
    "Gemini is currently not supported in your location",
    "Gemini currently not supported in your location",
    "Gemini 目前不支持你所在的地区",
)
_LOGIN = ("Sign in", "登录")
_URLS = {
    "gemini": "https://gemini.google.com/app",
    "studio": "https://aistudio.google.com/app/prompts/new_chat",
}


def classify(product, text):
    if not text:
        return "unknown"
    if any(line.strip().startswith(m) or line.strip().startswith("Failed to list models: " + m) for line in text.splitlines() for m in _REGION):
        return "region"
    if any(m.strip() in _LOGIN for m in text.splitlines()):
        return "login"
    if "Failed to list models" in text or "Quota exceeded" in text or "Permission denied" in text:
        return "unknown"
    if product == "gemini":
        en = "New chat" in text and "Scheduled" in text and "Ask Gemini" in text
        zh = "发起新对话" in text and "已安排" in text and "问问 Gemini" in text
        return "ok" if (en or zh) else "unknown"
    if product == "studio":
        has_model = bool(re.search(r"gemini-[a-z0-9.-]+", text, re.I))
        if "Run settings" in text and has_model and "System instructions" in text:
            return "ok"
    return "unknown"


def _read_text(page):
    try:
        return page.evaluate(
            "() => (document.body ? document.body.innerText : '') + '\\n' + "
            "Array.from(document.querySelectorAll('textarea,[aria-placeholder],[aria-label], [data-placeholder]')).map(t => t.placeholder || t.getAttribute('aria-placeholder') || t.getAttribute('data-placeholder') || t.getAttribute('aria-label') || '').join('\\n')"
        )
    except Exception:
        return ""


def web(port, normal, names=("gemini","studio")):
    import studio_check, logging
    if port is None:
        port = normal
    sys.path.insert(0, str(Path(__file__).resolve().parent / "deps"))
    from playwright.sync_api import sync_playwright

    profile = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "GoogleRouteBrowser")
    res = {"gemini": "unknown", "studio": "unknown"}
    sticky = {"gemini": False, "studio": False}
    with bridge(port, normal) as (listener, seen):
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                profile,
                channel="chrome",
                headless=False,
                args=["--disable-quic", "--disable-sync", f"--proxy-server=http://127.0.0.1:{listener}"],
            )
            try:
                p1 = ctx.pages[0] if ctx.pages else ctx.new_page()
                pages = {k: (p1 if i == 0 else ctx.new_page()) for i,k in enumerate(names)}
                results = studio_check.attach(pages["studio"]) if "studio" in pages else []
                for k, pg in pages.items():
                    try:
                        pg.goto(_URLS[k], wait_until="commit", timeout=8500)
                    except Exception:
                        pass
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    for k, pg in pages.items():
                        if sticky[k]:
                            continue
                        st = classify(k, _read_text(pg))
                        if st == "region":
                            sticky[k] = True
                            res[k] = "region"
                        else:
                            res[k] = st
                    p1.wait_for_timeout(400)
                if "studio" in pages:
                    res["studio"] = studio_check.verdict(res["studio"], results)
                    logging.getLogger("google_watch").info("AI Studio ListModels HTTP=%s result=%s",
                        [code for code,_ in results],res["studio"])
            finally:
                ctx.close()
        for k, url in _URLS.items():
            if url.split("/")[2] not in seen:
                res[k] = "unknown"
    return res["gemini"], res["studio"]


def combine(results):
    if len(results) != 3 or any(r not in ("ok", "region") for r in results):
        return "unknown"
    return "ok" if "region" not in results else "region-" + "".join(str(i) for i,r in enumerate(results) if r == "region")
