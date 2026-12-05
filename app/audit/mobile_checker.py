"""Mobile adaptation basic checks via HTML inspection."""
from typing import Dict, Any
import httpx
from bs4 import BeautifulSoup


class MobileChecker:
    async def check(self, url: str) -> Dict[str, Any]:
        result = {
            "url": url,
            "page_retrieved": False,
            "status_code": None,
            "viewport_meta": False,
            "viewport_content": None,
            "overflow_detected": None,
            "errors": [],
        }
        try:
            async with httpx.AsyncClient(timeout=15, follow_redirects=True, max_redirects=5) as client:
                r = await client.get(url)
                result["status_code"] = r.status_code
                if not r.is_success or "html" not in r.headers.get("content-type", "").lower():
                    result["errors"].append(f"Usable HTML page unavailable (HTTP {r.status_code})")
                    return result
                result["page_retrieved"] = True
                soup = BeautifulSoup(r.text, "html.parser")
                vp = soup.find("meta", attrs={"name": "viewport"})
                if vp and vp.get("content"):
                    result["viewport_meta"] = True
                    result["viewport_content"] = vp.get("content")
                else:
                    result["errors"].append("Missing viewport meta tag")
                # Heuristic: huge fixed widths
                if "width=device-width" not in (result["viewport_content"] or ""):
                    result["errors"].append("Viewport not set to device-width")
        except Exception as e:
            result["errors"].append(str(e))
        return result
