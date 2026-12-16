from typing import Any, Dict

from app.reports.text_report_generator import TextReportGenerator


class ReportService:
    async def write_text_report(self, audit_result: Dict[str, Any], output_path: str) -> bool:
        return TextReportGenerator.write_text_report(audit_result, output_path)

    @staticmethod
    def build_text_report(audit_result: Dict[str, Any]) -> str:
        return TextReportGenerator.build_text(audit_result)
