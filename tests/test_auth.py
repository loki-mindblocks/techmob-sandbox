"""Auth endpoint tests."""
import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_register_and_login(client: AsyncClient):
    # Register
    resp = await client.post("/auth/register", json={
        "email": "test@example.com", "password": "Str0ng!Pass", "name": "Test"
    })
    assert resp.status_code == 200
    tokens = resp.json()
    assert "access_token" in tokens

    # Login
    resp = await client.post("/auth/login", json={
        "email": "test@example.com", "password": "Str0ng!Pass"
    })
    assert resp.status_code == 200

@pytest.mark.asyncio
async def test_login_wrong_password(client: AsyncClient):
    resp = await client.post("/auth/login", json={
        "email": "test@example.com", "password": "wrong"
    })
    assert resp.status_code == 401
