import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
from bs4 import BeautifulSoup

from app.audit.a11y_checker import analyze_static_a11y
from app.audit.content_quality import analyze_content_quality
from app.audit.seo_checker import SEOChecker

HTML = (
    "<html lang='en'><head><title>Local fixture page</title>"
    "<meta name='description' content='A local page used by integration tests'>"
    "</head><body><main><h1>Hello</h1></main></body></html>"
)


@pytest.fixture
def local_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("content-type", "text/html; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/"
    finally:
        server.shutdown()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_local_page_is_audited_without_external_requests(local_server):
    async with httpx.AsyncClient() as client:
        response = await client.get(local_server)

    page = SimpleNamespace(
        url=local_server,
        final_url=local_server,
        status_code=200,
        headers={"content-type": "text/html; charset=utf-8"},
        text=response.text,
        content_length=len(response.content),
        redirect_chain=[local_server],
        error=None,
        usable_html=True,
        links=[],
        raw_links=[],
    )
    result = await SEOChecker().check(local_server, pages=[page])
    soup = BeautifulSoup(HTML, "html.parser")

    assert result["page_retrieved"] is True
    assert result["title"] == "Local fixture page"
    assert result["robots_txt_present"] is False
    assert isinstance(analyze_static_a11y(soup)["findings"], list)
    assert analyze_content_quality(soup, HTML)["lexical_diversity"]["words"] > 0
