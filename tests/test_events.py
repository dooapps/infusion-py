"""Tests for EventBuilder — verifies relay protocol compatibility."""

import json

import pytest
from infusion import InfusionVault, cid, verify_signature
from infusion.events import EventBuilder, _compact_json, _payload_hash
from infusion.types import EventType, Severity, ErrorStatus


def _make_builder() -> EventBuilder:
    vault, _ = InfusionVault.generate()
    return EventBuilder(vault, author_id="test-service")


def _verify_event(event) -> None:
    """Replicate Tisane-Relay ingestion.rs sign_and_validate_event logic."""
    pub = bytes.fromhex(event.author_pubkey)
    sig = bytes.fromhex(event.signature)
    payload_bytes = _compact_json(event.payload_json)
    # Signature must verify over compact JSON payload bytes
    assert verify_signature(pub, payload_bytes, sig), "signature must be valid"
    # payload_hash must equal BLAKE3(compact_json)
    expected_hash = cid(payload_bytes).hex()
    assert event.payload_hash == expected_hash, "payload_hash mismatch"


class TestCompactJson:
    def test_no_spaces(self):
        result = _compact_json({"a": 1, "b": "hello"}).decode()
        assert " " not in result

    def test_separators(self):
        result = _compact_json({"x": 1}).decode()
        assert result == '{"x":1}'


class TestPayloadHash:
    def test_hash_is_hex_string(self):
        h = _payload_hash({"key": "value"})
        assert isinstance(h, str)
        assert len(h) == 64  # 32 bytes hex

    def test_hash_deterministic(self):
        p = {"a": 1}
        assert _payload_hash(p) == _payload_hash(p)


class TestEventSigning:
    def test_asset_processed_passes_relay_validation(self):
        builder = _make_builder()
        event = builder.asset_processed("asset-001", "session-abc")
        _verify_event(event)

    def test_generation_created_passes_relay_validation(self):
        builder = _make_builder()
        event = builder.generation_created(
            "gen-001",
            session_id="session-abc",
            template="social_copy",
            source_asset_ids=["asset-001"],
        )
        _verify_event(event)

    def test_url_cited_passes_relay_validation(self):
        builder = _make_builder()
        event = builder.url_cited(
            "asset-002",
            session_id="session-abc",
            source_url="https://example.com/article",
        )
        _verify_event(event)

    def test_feedback_signal_passes_relay_validation(self):
        builder = _make_builder()
        event = builder.feedback_signal("gen-001", session_id="session-abc", value=1.0)
        _verify_event(event)

    def test_pipeline_error_passes_relay_validation(self):
        builder = _make_builder()
        event = builder.pipeline_error(
            code="ENRICHMENT_TIMEOUT",
            summary="Gemini Vision timed out",
            source="creativeflow.worker.ai_enrichment",
            owner_unit_ref="session-abc",
        )
        _verify_event(event)


class TestEventFields:
    def test_asset_processed_fields(self):
        builder = _make_builder()
        event = builder.asset_processed("asset-id", "session-id")
        assert event.event_type == EventType.READ_COMPLETED.value
        assert event.content_id == "asset-id"
        assert event.author_id == "test-service"
        assert "content_id" in event.payload_json
        assert "session_id" in event.payload_json

    def test_generation_created_fields(self):
        builder = _make_builder()
        event = builder.generation_created(
            "gen-id",
            session_id="sess",
            template="brief",
            source_asset_ids=["a1", "a2"],
        )
        assert event.event_type == EventType.DERIVATIVE_CREATED.value
        assert event.content_id == "gen-id"
        assert event.payload_json["template"] == "brief"
        assert event.payload_json["source_assets"] == ["a1", "a2"]

    def test_feedback_value_snapshot_fields(self):
        builder = _make_builder()
        event = builder.feedback_signal("gen-id", session_id="sess", value=0.0)
        assert event.event_type == EventType.VALUE_SNAPSHOT.value
        assert event.payload_json["value"] == 0.0
        assert "window_start" in event.payload_json
        assert "window_end" in event.payload_json

    def test_pipeline_error_all_required_fields(self):
        builder = _make_builder()
        event = builder.pipeline_error(
            code="ERR",
            summary="desc",
            source="module",
            owner_unit_ref="owner",
        )
        assert event.event_type == EventType.SIGNAL_ERROR.value
        p = event.payload_json
        assert p["code"] == "ERR"
        assert p["summary"] == "desc"
        assert p["source"] == "module"
        assert p["owner_unit_ref"] == "owner"
        assert p["severity"] == "error"
        assert p["status"] == "reported"
        assert "signal_id" in p
        assert "occurred_at" in p

    def test_pipeline_error_with_metadata(self):
        builder = _make_builder()
        event = builder.pipeline_error(
            code="E",
            summary="s",
            source="src",
            owner_unit_ref="o",
            severity=Severity.CRITICAL,
            metadata={"asset_id": "x", "stage": 3},
        )
        assert event.payload_json["severity"] == "critical"
        assert event.payload_json["metadata"]["stage"] == 3

    def test_pipeline_error_string_severity(self):
        builder = _make_builder()
        event = builder.pipeline_error(
            code="E", summary="s", source="src",
            owner_unit_ref="o", severity="warning",
        )
        assert event.payload_json["severity"] == "warning"

    def test_url_cited_without_source_assets(self):
        builder = _make_builder()
        event = builder.generation_created("gen", session_id="s", template="t")
        assert "source_assets" not in event.payload_json

    def test_event_id_is_unique(self):
        builder = _make_builder()
        e1 = builder.asset_processed("a", "s")
        e2 = builder.asset_processed("a", "s")
        assert e1.event_id != e2.event_id

    def test_to_dict_structure(self):
        builder = _make_builder()
        event = builder.asset_processed("a", "s")
        d = event.to_dict()
        for field in ("event_id", "author_pubkey", "signature", "payload_hash",
                      "payload_json", "event_type", "occurred_at"):
            assert field in d

    def test_to_dict_omits_none_fields(self):
        builder = _make_builder()
        event = builder.pipeline_error(code="E", summary="s", source="src", owner_unit_ref="o")
        d = event.to_dict()
        # pipeline_error has no content_id
        assert "content_id" not in d


class TestBuildDirect:
    def test_build_custom_event(self):
        builder = _make_builder()
        event = builder.build(
            EventType.READ_COMPLETED,
            {"content_id": "x", "session_id": "s"},
            content_id="x",
        )
        _verify_event(event)
        assert event.content_id == "x"
