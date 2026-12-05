from typing import Optional, Dict, Any


class ReportService:
    async def generate_pdf(self, audit_result: Dict[str, Any], output_path: str) -> bool:
        from app.reports.pdf_generator import PDFGenerator
        return PDFGenerator.generate_report(audit_result, output_path)
