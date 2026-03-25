"""Tests for RelayClient — mocked HTTP interactions."""

import pytest
import httpx
import respx

from infusion import InfusionVault, RelayClient
from infusion.events import EventBuilder
from infusion.exceptions import RelayConnectionError, RelayRejectedError


BASE_URL = "https://relay.test"


def make_event():
    vault, _ = InfusionVault.generate()
    builder = EventBuilder(vault, author_id="test")
    return builder.asset_processed("asset-1", "session-1")


@respx.mock
async def test_push_success():
    respx.post(f"{BASE_URL}/relay/push").mock(
        return_value=httpx.Response(200, json={"inserted": 1})
    )
    async with RelayClient(BASE_URL) as relay:
        count = await relay.push([make_event()])
    assert count == 1


@respx.mock
async def test_push_batch():
    respx.post(f"{BASE_URL}/relay/push").mock(
        return_value=httpx.Response(200, json={"inserted": 3})
    )
    events = [make_event(), make_event(), make_event()]
    async with RelayClient(BASE_URL) as relay:
        count = await relay.push(events)
    assert count == 3


@respx.mock
async def test_push_one():
    respx.post(f"{BASE_URL}/relay/push").mock(
        return_value=httpx.Response(200, json={"inserted": 1})
    )
    async with RelayClient(BASE_URL) as relay:
        count = await relay.push_one(make_event())
    assert count == 1


@respx.mock
async def test_push_rejected_raises():
    respx.post(f"{BASE_URL}/relay/push").mock(
        return_value=httpx.Response(400, text='{"error":{"code":"bad","message":"bad request"}}')
    )
    async with RelayClient(BASE_URL) as relay:
        with pytest.raises(RelayRejectedError) as exc_info:
            await relay.push_one(make_event())
    assert exc_info.value.status_code == 400


@respx.mock
async def test_push_server_error_raises():
    respx.post(f"{BASE_URL}/relay/push").mock(
        return_value=httpx.Response(500, text="internal error")
    )
    async with RelayClient(BASE_URL) as relay:
        with pytest.raises(RelayRejectedError) as exc_info:
            await relay.push_one(make_event())
    assert exc_info.value.status_code == 500


async def test_push_connection_error_raises():
    async with RelayClient("https://unreachable.invalid") as relay:
        with pytest.raises(RelayConnectionError):
            await relay.push_one(make_event())


@respx.mock
async def test_pull():
    respx.get(f"{BASE_URL}/relay/pull").mock(
        return_value=httpx.Response(200, json={"events": [], "next_cursor": 0})
    )
    async with RelayClient(BASE_URL) as relay:
        result = await relay.pull()
    assert "events" in result
    assert "next_cursor" in result


@respx.mock
async def test_health_ok():
    respx.get(f"{BASE_URL}/health").mock(
        return_value=httpx.Response(200, json={"status": "ok"})
    )
    async with RelayClient(BASE_URL) as relay:
        assert await relay.health() is True


@respx.mock
async def test_health_down():
    respx.get(f"{BASE_URL}/health").mock(
        return_value=httpx.Response(503)
    )
    async with RelayClient(BASE_URL) as relay:
        assert await relay.health() is False


async def test_health_unreachable():
    async with RelayClient("https://unreachable.invalid") as relay:
        assert await relay.health() is False


@respx.mock
async def test_peer_token_sent():
    route = respx.get(f"{BASE_URL}/relay/errors").mock(
        return_value=httpx.Response(200, json={"events": [], "next_cursor": 0})
    )
    async with RelayClient(BASE_URL, peer_token="secret-token") as relay:
        await relay.pull_errors()
    assert route.called
    request = route.calls.last.request
    assert request.headers.get("x-peer-token") == "secret-token"


@respx.mock
async def test_distillery_key_sent():
    route = respx.post(f"{BASE_URL}/distillery/rank-from-events").mock(
        return_value=httpx.Response(200, json={"ranked": []})
    )
    async with RelayClient(BASE_URL, distillery_api_key="dist-key") as relay:
        await relay.rank_from_events()
    request = route.calls.last.request
    assert request.headers.get("x-distillery-key") == "dist-key"


@respx.mock
async def test_distribute_from_events():
    respx.post(f"{BASE_URL}/distillery/distribute-from-events").mock(
        return_value=httpx.Response(200, json={"distributed": []})
    )
    async with RelayClient(BASE_URL) as relay:
        result = await relay.distribute_from_events(slot_count=5)
    assert "distributed" in result
