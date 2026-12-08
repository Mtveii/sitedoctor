from typing import Dict, Any
from app.reports.pdf_generator import PDFGenerator


class ReportService:
    async def generate_pdf(self, audit_result: Dict[str, Any], output_path: str) -> bool:
        return PDFGenerator.generate_report(audit_result, output_path)

    @staticmethod
    def build_text_report(audit_result: Dict[str, Any]) -> str:
        return PDFGenerator.build_text(audit_result)
