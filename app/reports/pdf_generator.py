"""Text report generation (PDF library not installed)."""
from typing import Any


class PDFGenerator:
    @staticmethod
    def generate_report(data: dict, output_path: str) -> bool:
        try:
            scores = data.get("scores", {}) or {}
            lines = [
                "SiteDoctor Report",
                f"Site: {data.get('url', 'N/A')}",
                f"Overall score: {scores.get('overall_score', 'N/A')}/100",
                f"Performance: {scores.get('scores', {}).get('performance', 'N/A')}/100",
                f"SEO: {scores.get('scores', {}).get('seo', 'N/A')}/100",
                f"Mobile: {scores.get('scores', {}).get('mobile', 'N/A')}/100",
                f"Security: {scores.get('scores', {}).get('security', 'N/A')}/100",
                f"Technical: {scores.get('scores', {}).get('technical', 'N/A')}/100",
            ]
            with open(output_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            return True
        except Exception:
            return False
