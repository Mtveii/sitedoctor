import pytest

from app.core.security import SecurityValidator, URLValidationError


@pytest.mark.asyncio
async def test_normalize_valid_url():
    url = SecurityValidator.normalize_url('example.com')
    assert url.startswith('https://')

@pytest.mark.asyncio
async def test_block_localhost():
    with pytest.raises(Exception):
        SecurityValidator.normalize_url('http://localhost')

@pytest.mark.asyncio
async def test_block_private_ip():
    with pytest.raises(Exception):
        SecurityValidator.normalize_url('http://192.168.1.1')


@pytest.mark.asyncio
async def test_reject_invalid_port():
    with pytest.raises(URLValidationError):
        SecurityValidator.normalize_url('https://example.com:notaport')


