from unittest.mock import Mock

from app.evidence.linux_provider import LinuxEvidenceProvider


EVENT_ID = "1734000000.123:100"

LOCAL_EVENT = [
    f"type=SYSCALL msg=audit({EVENT_ID}): success=yes pid=100",
    f"type=PATH msg=audit({EVENT_ID}): name=/tmp/test.txt",
]

CENTRAL_MATCH = [
    f"prefix type=SYSCALL msg=audit({EVENT_ID}): success=yes pid=100",
    f"prefix type=PATH msg=audit({EVENT_ID}): name=/tmp/test.txt",
]


def make_provider(local_lines, central_lines):
    provider = LinuxEvidenceProvider(host_id="TEST-HOST")
    provider.collector.collect = Mock(return_value=local_lines)
    provider.central_collector.collect_for_event_ids = Mock(
        return_value=central_lines
    )
    return provider


def test_provider_reports_matching_central_event():
    provider = make_provider(LOCAL_EVENT, CENTRAL_MATCH)

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert findings == []
    provider.central_collector.collect_for_event_ids.assert_called_once_with(
        [EVENT_ID]
    )


def test_provider_reports_missing_central_event():
    provider = make_provider(LOCAL_EVENT, [])

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert any("Central audit copy missing" in item for item in findings)


def test_provider_reports_central_record_type_mismatch():
    central_lines = [
        f"type=SYSCALL msg=audit({EVENT_ID}): success=yes pid=100",
        f"type=CWD msg=audit({EVENT_ID}): cwd=/tmp",
    ]
    provider = make_provider(LOCAL_EVENT, central_lines)

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert any("record-type mismatch" in item for item in findings)


def test_provider_reports_central_retrieval_failure():
    provider = make_provider(LOCAL_EVENT, [])
    provider.central_collector.collect_for_event_ids.side_effect = (
        RuntimeError("connection failed")
    )

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert any("Central audit evidence retrieval failed" in item
               for item in findings)


def test_provider_skips_central_lookup_without_local_events():
    provider = make_provider([], [])

    combined, findings = provider._collect_combined_events()

    assert combined == []
    assert findings == []
    provider.central_collector.collect_for_event_ids.assert_not_called()


def test_provider_reports_central_core_field_mismatch():
    central_lines = [
        f"type=SYSCALL msg=audit({EVENT_ID}): success=yes pid=200",
        f"type=PATH msg=audit({EVENT_ID}): name=/tmp/test.txt",
    ]
    provider = make_provider(LOCAL_EVENT, central_lines)

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert any("Central audit content mismatch" in item for item in findings)


def test_provider_ignores_extra_central_decoded_fields():
    central_lines = [
        f"2026-12-31T13:18:17+05:30 host linux-audit: "
        f"type=SYSCALL msg=audit({EVENT_ID}): success=yes pid=100 "
        'AUID="abhi" UID="abhi"',
        f"2026-12-31T13:18:17+05:30 host linux-audit: "
        f"type=PATH msg=audit({EVENT_ID}): name=/tmp/test.txt "
        'OUID="abhi" OGID="abhi"',
    ]
    provider = make_provider(LOCAL_EVENT, central_lines)

    combined, findings = provider._collect_combined_events()

    assert combined == LOCAL_EVENT
    assert findings == []


def test_provider_detects_syscall_argument_mismatch():
    local = [
        f"type=SYSCALL msg=audit({EVENT_ID}): "
        "syscall=1 success=yes pid=100 a0=3 a1=1000 a2=10"
    ]
    central = [
        f"type=SYSCALL msg=audit({EVENT_ID}): "
        "syscall=1 success=yes pid=100 a0=4 a1=1000 a2=10"
    ]

    provider = make_provider(local, central)
    combined, findings = provider._collect_combined_events()

    assert combined == local
    assert any("Central audit content mismatch" in item
               for item in findings)
