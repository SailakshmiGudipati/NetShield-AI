"""UTC-aware packet_timestamp writer tests.

All production writers of network_packets.packet_timestamp must pass
timezone-aware UTC datetimes so the values stay correct once the column
is converted from TIMESTAMP to TIMESTAMPTZ (existing stored values are
UTC wall-clock; see import/capture code). No database connection is made.
"""

import hashlib
import importlib.util
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

BACKEND_ROOT = Path(__file__).resolve().parents[1]

IMPORT_PACKETS = BACKEND_ROOT / "scripts" / "import_packets.py"
CAPTURE_SERVICE = BACKEND_ROOT / "app" / "services" / "capture_service.py"
VERIFY_STAGE4 = BACKEND_ROOT / "scripts" / "verify_stage4_alerts.py"
WRITERS = (IMPORT_PACKETS, CAPTURE_SERVICE, VERIFY_STAGE4)


def _normalized(path):
    return " ".join(path.read_text(encoding="utf-8").split())


def _load_import_packets():
    spec = importlib.util.spec_from_file_location(
        "netshield_import_packets_writer_test", IMPORT_PACKETS
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HistoricalEpochConversionTests(unittest.TestCase):
    def test_epoch_values_become_aware_utc_keys_unchanged(self):
        # Aware conversion must not change import keys: re-importing the
        # same CSV after this change must still dedupe against rows
        # inserted with naive UTC keys.
        module = _load_import_packets()
        naive = datetime(2026, 11, 19, 12, 17, 3, 412164)
        aware = naive.replace(tzinfo=timezone.utc)
        args = ("192.0.2.1", "198.51.100.2", 443, 56787, "TLSv1.2", 845)
        for legacy_id in (None, 7):
            with self.subTest(legacy_id=legacy_id):
                self.assertEqual(
                    module.make_import_key(
                        "packet_data.csv", 42, aware, *args,
                        legacy_id=legacy_id,
                    ),
                    module.make_import_key(
                        "packet_data.csv", 42, naive, *args,
                        legacy_id=legacy_id,
                    ),
                )

    def test_import_source_converts_epoch_in_utc_without_stripping(self):
        source = _normalized(IMPORT_PACKETS)
        self.assertIn(
            "datetime.fromtimestamp( float(timestamp), tz=timezone.utc )",
            source,
        )


class _FakePacket:
    def haslayer(self, _layer):
        return False

    def __len__(self):
        return 60


class LiveCaptureWriterTests(unittest.TestCase):
    def test_live_capture_timestamp_is_aware_utc_and_key_stable(self):
        from app.services.capture_service import CaptureManager

        manager = object.__new__(CaptureManager)
        session = {"id": "writer-test-session", "packets_received": 0}
        metadata = manager._packet_metadata(session, _FakePacket())
        timestamp = metadata[0]
        self.assertIsNotNone(timestamp.tzinfo)
        self.assertEqual(timestamp.utcoffset().total_seconds(), 0)
        # Import key bytes preserved: naive-isoformat payload as before.
        naive_iso = timestamp.replace(tzinfo=None).isoformat()
        payload = "|".join(
            [
                "writer-test-session",
                "1",
                naive_iso,
                "",
                "",
                "",
                "",
                "Other",
                "60",
            ]
        )
        self.assertEqual(
            metadata[13], hashlib.md5(payload.encode("utf-8")).hexdigest()
        )


class NoNaiveWriterTests(unittest.TestCase):
    def test_no_writer_strips_tzinfo_from_utc_now_or_epoch(self):
        strip_pattern = re.compile(
            r"(?:datetime\.now\(timezone\.utc\)|"
            r"datetime\.fromtimestamp\([^)]*\)) "
            r"\.replace\(tzinfo=None\)"
        )
        for path in WRITERS:
            with self.subTest(path=path.name):
                self.assertIsNone(
                    strip_pattern.search(_normalized(path)),
                    f"{path.name} strips tzinfo from a UTC packet timestamp",
                )

    def test_all_writers_construct_aware_utc_datetimes(self):
        self.assertIn(
            "datetime.fromtimestamp( float(timestamp), tz=timezone.utc )",
            _normalized(IMPORT_PACKETS),
        )
        self.assertIn(
            "timestamp = datetime.now(timezone.utc)",
            _normalized(CAPTURE_SERVICE),
        )
        self.assertIn(
            "datetime.now(timezone.utc),",
            _normalized(VERIFY_STAGE4),
        )


class _FakeInsertCursor:
    def __init__(self, calls):
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.calls.append((sql, params))


class _FakeInsertConnection:
    def __init__(self):
        self.calls = []

    def cursor(self):
        return _FakeInsertCursor(self.calls)

    def commit(self):
        pass


class _FakeThread:
    def __init__(self, *args, **kwargs):
        pass

    def start(self):
        pass


class _FakeSniffer:
    def __init__(self, iface=None, prn=None, store=None, started_callback=None):
        self._started_callback = started_callback

    def start(self):
        if self._started_callback is not None:
            self._started_callback()


class CaptureSessionStartedAtTests(unittest.TestCase):
    def test_inserted_started_at_is_timezone_aware_utc(self):
        # Regression: network_capture_sessions.started_at is TIMESTAMPTZ;
        # a naive UTC value is interpreted in the session timezone
        # (Asia/Calcutta on production) and stored shifted. The writer
        # must pass an aware UTC datetime, while the status API keeps
        # its previous naive-looking ISO format.
        from app.services.capture_service import CaptureManager

        manager = CaptureManager()
        manager.discover_interfaces = lambda: [
            {"id": "lo0", "name": "Loopback"}
        ]
        conn = _FakeInsertConnection()
        with patch(
            "app.services.capture_service.threading.Thread", _FakeThread
        ), patch("scapy.all.AsyncSniffer", _FakeSniffer):
            session = manager.start(conn, SimpleNamespace(id=7), "lo0")

        inserts = [
            params for sql, params in conn.calls
            if "INSERT INTO network_capture_sessions" in sql
        ]
        self.assertEqual(len(inserts), 1)
        started_at = inserts[0][4]
        self.assertIsNotNone(started_at.tzinfo)
        self.assertEqual(started_at.utcoffset().total_seconds(), 0)
        # API format preserved: naive-looking UTC ISO string, no suffix.
        self.assertNotIn("+00:00", session["started_at"])
        parsed = datetime.fromisoformat(session["started_at"])
        self.assertIsNone(parsed.tzinfo)
        self.assertEqual(
            parsed,
            started_at.replace(tzinfo=None),
        )

    def test_started_at_writer_construction_statically_aware(self):
        normalized = _normalized(CAPTURE_SERVICE)
        self.assertIn("started_at = datetime.now(timezone.utc)", normalized)
        self.assertNotIn(
            "started_at = datetime.now(timezone.utc) .replace(tzinfo=None)",
            normalized,
        )


if __name__ == "__main__":
    unittest.main()
