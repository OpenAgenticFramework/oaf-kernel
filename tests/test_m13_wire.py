# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M13 additions of oaf-kernel#152 that need no database: the ``telemetry_settings`` wire answer and
``HealthReport.queue_oldest_wait_s``. The listener's refusals are measured in
``tests/internal/test_m13_telemetry_listener.py``.
"""

from typing import Any

import pytest
from helpers import KNOWN_HASH, make_ctx
from pydantic import ValidationError

from oaf_kernel.contracts.m13_observability import HealthReport, TelemetrySettingsState
from oaf_kernel.fakes.m13_observability import FakeObservability
from oaf_kernel.telemetry import ALLOWED_ATTRIBUTES, TelemetrySettings

OFF: dict[str, Any] = {
    "enabled": False,
    "endpoint": None,
    "protocol": None,
    "allowed_attributes": ["oaf.run_id"],
}
ON: dict[str, Any] = {
    **OFF,
    "enabled": True,
    "endpoint": "http://collector:4317",
    "protocol": "grpc",
}

# What every HealthReport carried before the field existed.
REPORT_BEFORE: dict[str, Any] = {
    "runners": {},
    "queue_depth": 3,
    "failing_boxes": None,
    "provider_error_rates": {},
    "vault": {},
    "auth": {},
    "purges_overdue": None,
    "signup_keys_pending": 0,
    "warnings": [],
}


def test_the_wire_answer_holds_exactly_the_four_keys() -> None:
    assert set(TelemetrySettingsState.model_fields) == {
        "enabled",
        "endpoint",
        "protocol",
        "allowed_attributes",
    }


@pytest.mark.parametrize("extra", ["headers", "authorization", "api_key"])
def test_the_wire_answer_refuses_any_other_field(extra: str) -> None:
    """Section 1: there is no header secret. An answer that grew one is refused on arrival."""
    TelemetrySettingsState.model_validate(ON)  # control: the same answer without it
    with pytest.raises(ValidationError):
        TelemetrySettingsState.model_validate({**ON, extra: "Bearer tok-PLANT"})


def test_an_enabled_answer_must_name_where_and_how() -> None:
    for missing in ("endpoint", "protocol"):
        with pytest.raises(ValidationError):
            TelemetrySettingsState.model_validate({**ON, missing: None})


def test_the_endpoint_is_held_to_the_telemetry_settings_rule() -> None:
    for state in (ON, OFF):
        with pytest.raises(ValidationError):
            TelemetrySettingsState.model_validate({**state, "endpoint": "collector:4317"})


def test_export_settings_is_none_while_export_is_off() -> None:
    assert TelemetrySettingsState.model_validate(OFF).export_settings() is None
    stored_but_off = {**ON, "enabled": False}
    assert TelemetrySettingsState.model_validate(stored_but_off).export_settings() is None


def test_export_settings_is_what_setup_telemetry_takes_when_on() -> None:
    assert TelemetrySettingsState.model_validate(ON).export_settings() == TelemetrySettings(
        enabled=True, endpoint="http://collector:4317", protocol="grpc"
    )


async def test_the_fake_s_in_process_answer_is_a_valid_wire_answer() -> None:
    """The listener serves what ``Telemetry.telemetry_settings`` returns in process. Both the unset
    row and a stored one must validate as the wire model, or the callee cannot answer."""
    fake = FakeObservability()
    unset = TelemetrySettingsState.model_validate(await fake.telemetry_settings())
    assert unset.enabled is False and unset.export_settings() is None
    assert set(unset.allowed_attributes) == set(ALLOWED_ATTRIBUTES)

    fake._telemetry = TelemetrySettings(
        enabled=True, endpoint="https://collector.example.test:4318", protocol="http/protobuf"
    )
    stored = TelemetrySettingsState.model_validate(await fake.telemetry_settings())
    assert stored.export_settings() == fake._telemetry


def test_a_report_built_without_the_oldest_wait_still_validates() -> None:
    """Additive: every caller that builds a report today keeps working, and reads null."""
    report = HealthReport.model_validate(REPORT_BEFORE)
    assert report.queue_oldest_wait_s is None
    assert HealthReport.model_validate({**REPORT_BEFORE, "queue_oldest_wait_s": 12.5}) == (
        report.model_copy(update={"queue_oldest_wait_s": 12.5})
    )


async def test_the_fake_reports_the_oldest_wait_it_is_given() -> None:
    fake = FakeObservability()
    ctx = make_ctx(KNOWN_HASH)
    assert (await fake.platform_health(ctx)).queue_oldest_wait_s is None
    fake.set_health(queue_depth=2, queue_oldest_wait_s=40.0)
    report = await fake.platform_health(ctx)
    assert (report.queue_depth, report.queue_oldest_wait_s) == (2, 40.0)
