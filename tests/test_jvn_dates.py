"""Offline regression tests: python -m unittest discover -s tests -v.

Cosmos is replaced before loading function_app, including its import-time client.
Socket creation and urllib requests are blocked for the entire fixture lifetime.
All payloads are synthetic; no Azure settings or credentials are required.
"""
import copy
import importlib.util
import json
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
import types
import unittest
from unittest.mock import Mock, patch


class NotFound(Exception):
    pass


class FakeContainer:
    def __init__(self):
        self.documents = {}
        self.writes = []

    def read_item(self, item, partition_key):
        try:
            return copy.deepcopy(self.documents[(item, partition_key)])
        except KeyError:
            raise NotFound() from None

    def upsert_item(self, document):
        self.writes.append(copy.deepcopy(document))
        self.documents[(document["id"], document["cve_id"])] = copy.deepcopy(document)


@contextmanager
def offline_app():
    """Yield (app module, fake container) with all external I/O blocked."""
    container = FakeContainer()
    cosmos = types.ModuleType("azure.cosmos")
    cosmos.CosmosClient = Mock()
    cosmos.PartitionKey = Mock()
    cosmos.CosmosClient.return_value.create_database_if_not_exists.return_value.create_container_if_not_exists.return_value = container
    exceptions = types.ModuleType("azure.cosmos.exceptions")
    exceptions.CosmosResourceNotFoundError = NotFound
    with ExitStack() as stack:
        stack.enter_context(patch.dict("os.environ", {}, clear=True))
        stack.enter_context(patch.dict("sys.modules", {
            "azure.cosmos": cosmos, "azure.cosmos.exceptions": exceptions,
        }))
        for target in ("socket.socket", "socket.create_connection", "urllib.request.urlopen"):
            stack.enter_context(patch(target, side_effect=AssertionError("Network access is forbidden in tests")))
        path = Path(__file__).resolve().parents[1] / "src" / "function_app.py"
        spec = importlib.util.spec_from_file_location("offline_function_app", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module, container


def item(issued, title="Synthetic CVE-2026-12345"):
    return {"title": title, "link": "https://example.invalid/advisory", "description": "Synthetic", "issued": issued}


def feed(date_tags):
    return ("<rss xmlns:dcterms='http://purl.org/dc/terms/' "
            "xmlns:dc='http://purl.org/dc/elements/1.1/'><channel><item>"
            "<title>Synthetic CVE-2026-12345</title><link>https://example.invalid/advisory</link>"
            f"{date_tags}</item></channel></rss>").encode()


class JvnDateTests(unittest.TestCase):
    def setUp(self):
        context = offline_app()
        self.app, self.container = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def seed_watermark(self, value):
        self.container.documents[("WM:JVN", "WM:JVN")] = {
            "id": "WM:JVN", "cve_id": "WM:JVN", "last_issued_utc": value,
        }

    def watermark_writes(self):
        return [x for x in self.container.writes if x["id"] == "WM:JVN"]

    def test_parse_supported_dates_to_aware_utc(self):
        cases = {
            "2026-10-09T01:02:03Z": "2026-10-09T01:02:03+00:00",
            "2026-10-09T01:02:03.123456Z": "2026-10-09T01:02:03.123456+00:00",
            "2026-10-09T00:30:00+09:00": "2026-10-08T15:30:00+00:00",
            "2026-10-09T23:30:00-04:00": "2026-10-10T03:30:00+00:00",
            "Fri, 09 Oct 2026 00:30:00 +0900": "2026-10-08T15:30:00+00:00",
            "Fri, 09 Oct 2026 23:30:00 -0400": "2026-10-10T03:30:00+00:00",
            "Fri, 09 Oct 2026 01:02:03 GMT": "2026-10-09T01:02:03+00:00",
            "Fri, 09 Oct 2026 01:02:03 UTC": "2026-10-09T01:02:03+00:00",
            "Fri, 09 Oct 2026 01:02:03 -0000": "2026-10-09T01:02:03+00:00",
            "Fri, 09 Oct 2026 01:02:03": "2026-10-09T01:02:03+00:00",
            "Fri, 09 Oct 2026 01:02:03 -0000 (Synthetic (nested) comment)": "2026-10-09T01:02:03+00:00",
            "Fri, 09 Oct 2026 01:02:03 +0900 (Synthetic comment)": "2026-10-08T16:02:03+00:00",
            "2026-10-09T01:02:03": "2026-10-09T01:02:03+00:00",
            "2026-10-09": "2026-10-09T00:00:00+00:00",
            " 2026-10-09T01:02:03Z ": "2026-10-09T01:02:03+00:00",
            "2026-10-09T01:02:03+23:59:59": "2026-10-08T01:02:04+00:00",
            "2026-10-09T01:02:03-235959.5": "2026-10-10T01:02:02.500000+00:00",
            "Fri, 09 Oct 2026 01:02:03 +2359": "2026-10-08T01:03:03+00:00",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                parsed = self.app._parse_utc_datetime(raw)
                self.assertEqual(parsed.isoformat(), expected)
                self.assertIs(parsed.tzinfo, timezone.utc)

    def test_invalid_or_missing_dates_are_unknown(self):
        for raw in (None, "", " ", 123, {}, [], "invalid", "2026-02-30", "2026-10-09T25:00:00Z",
                    "Fri, 32 Oct 2026 01:02:03 GMT", "0001-01-01T00:00:00+09:00"):
            with self.subTest(raw=raw):
                self.assertIsNone(self.app._parse_utc_datetime(raw))
                self.assertIsNone(self.app._normalize_jvn(item(raw))["published"])

    def test_unknown_rfc_zone_is_retained_but_cannot_advance_watermark(self):
        # SEC-JVN-001: a naive result from email.utils can mean an unknown zone.
        self.seed_watermark("2026-10-08T00:00:00Z")
        items = [item(f"Fri, 09 Oct 2026 12:00:00 {zone}") for zone in ("XYZ", "JST", "XYZ (comment)", "+01:30", "XYZ 12:00")]
        for candidate in items:
            self.assertIsNone(self.app._parse_utc_datetime(candidate["issued"]))
        with patch.object(self.app, "_fetch_jvn", return_value=items), patch.object(self.app, "_process_one") as process:
            self.assertEqual(self.app._fetch_jvn_with_watermark(), items)
            self.app.run_pipeline()
        self.assertEqual(process.call_count, len(items))
        self.assertEqual(self.watermark_writes(), [])

    def test_invalid_offset_components_cannot_advance_watermark(self):
        # VI-UTC-002: overflowing offset minutes/seconds must not normalize.
        invalid = ["2026-10-09T12:00:00+00:60", "2026-10-09T12:00:00-0060",
                   "2026-10-09T12:00:00+24:00", "2026-10-09T12:00:00+00:00:60",
                   "2026-10-09T12:00:00-000060.5", "Fri, 09 Oct 2026 12:00:00 +0060",
                   "Fri, 09 Oct 2026 12:00:00 -0060 (comment)", "Fri, 09 Oct 2026 12:00:00 +126"]
        for raw in invalid:
            with self.subTest(raw=raw):
                self.assertIsNone(self.app._parse_utc_datetime(raw))
        self.seed_watermark("2026-10-08")
        with patch.object(self.app, "_fetch_jvn", return_value=[item(raw) for raw in invalid]), patch.object(self.app, "_process_one") as process:
            self.app.run_pipeline()
        self.assertEqual(process.call_count, len(invalid))
        self.assertEqual(self.watermark_writes(), [])
        xml = feed("<dcterms:issued>2026-10-09T12:00:00+00:60</dcterms:issued><pubDate>Fri, 09 Oct 2026 01:02:03 GMT</pubDate>")
        with patch.object(self.app, "_http_get", return_value=xml):
            self.assertEqual(self.app._fetch_jvn()[0]["issued"], "2026-10-09T01:02:03+00:00")

    def test_feed_date_priority_and_invalid_fallback(self):
        cases = [
            ("<dcterms:issued>2026-10-09T00:30:00+09:00</dcterms:issued><dc:date>2026-10-10</dc:date><pubDate>Sun, 11 Oct 2026 00:00:00 GMT</pubDate>", "2026-10-08T15:30:00+00:00"),
            ("<dcterms:issued>invalid</dcterms:issued><dc:date>2026-10-10</dc:date>", "2026-10-10T00:00:00+00:00"),
            ("<dcterms:issued>invalid</dcterms:issued><dc:date>invalid</dc:date><pubDate>Fri, 09 Oct 2026 00:30:00 +0900</pubDate>", "2026-10-08T15:30:00+00:00"),
            ("<pubDate>Fri, 09 Oct 2026 01:02:03 GMT</pubDate>", "2026-10-09T01:02:03+00:00"),
            ("<pubDate>invalid</pubDate>", None), ("", None),
        ]
        for tags, expected in cases:
            with self.subTest(tags=tags), patch.object(self.app, "_http_get", return_value=feed(tags)):
                self.assertEqual(self.app._fetch_jvn()[0]["issued"], expected)

    def test_rdf_namespaced_date(self):
        xml = b"<rdf:RDF xmlns:rdf='http://www.w3.org/1999/02/22-rdf-syntax-ns#' xmlns='http://purl.org/rss/1.0/' xmlns:dc='http://purl.org/dc/elements/1.1/'><item><title>Synthetic</title><dc:date>2026-10-09T01:00:00+09:00</dc:date></item></rdf:RDF>"
        with patch.object(self.app, "_http_get", return_value=xml):
            self.assertEqual(self.app._fetch_jvn()[0]["issued"], "2026-10-08T16:00:00+00:00")

    def test_published_uses_utc_calendar_date(self):
        for raw in ("2026-10-09T00:30:00+09:00", "Fri, 09 Oct 2026 00:30:00 +0900"):
            with self.subTest(raw=raw):
                self.assertEqual(self.app._normalize_jvn(item(raw))["published"], "2026-10-08")

    def test_legacy_watermark_round_trip(self):
        for raw in ("Fri, 09 Oct 2026 00:30:00 +0900", "2026-10-09T00:30:00+09:00",
                    "2026-10-09T01:02:03", "2026-10-09", "2026-10-09T01:02:03.123Z"):
            with self.subTest(raw=raw):
                self.seed_watermark(raw)
                expected = self.app._parse_utc_datetime(raw)
                self.assertEqual(self.app._get_watermark(), expected)
                self.app._set_watermark(raw)
                self.assertEqual(self.watermark_writes()[-1], {
                    "id": "WM:JVN", "cve_id": "WM:JVN", "last_issued_utc": expected.isoformat(),
                })

    def test_invalid_or_missing_watermark_refetches_all(self):
        items = [item("2000-01-01"), item(None), item("invalid")]
        for raw in (None, "", "invalid", 123, {}):
            with self.subTest(raw=raw):
                self.seed_watermark(raw)
                with self.assertLogs(level="WARNING"), patch.object(self.app, "_fetch_jvn", return_value=items):
                    self.assertEqual(self.app._fetch_jvn_with_watermark(), items)
        self.container.documents.clear()
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(self.app._get_watermark())
        self.container.documents[("WM:JVN", "WM:JVN")] = {"id": "WM:JVN"}
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(self.app._get_watermark())

    def test_watermark_authentication_and_transport_errors_propagate(self):
        with patch.object(self.container, "read_item", side_effect=RuntimeError("Synthetic unavailable")):
            with self.assertRaisesRegex(RuntimeError, "Synthetic unavailable"):
                self.app._get_watermark()
            with self.assertRaisesRegex(RuntimeError, "Synthetic unavailable"):
                self.app._set_watermark("2026-10-09")
        self.assertEqual(self.container.writes, [])

    def test_invalid_watermark_write_is_rejected(self):
        for raw in (None, "invalid", 123):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.app._set_watermark(raw)
        self.assertEqual(self.container.writes, [])

    def test_overlap_boundary_is_inclusive_and_unknown_dates_are_retained(self):
        self.seed_watermark("Fri, 09 Oct 2026 12:00:00 GMT")
        items = [item("2026-10-09T05:59:59Z"), item("2026-10-09T15:00:00+09:00"),
                 item("Fri, 09 Oct 2026 06:00:01 GMT"), item(None), item("invalid")]
        with patch.object(self.app, "_fetch_jvn", return_value=items):
            self.assertEqual(self.app._fetch_jvn_with_watermark(), items[1:])

    def test_minimum_watermark_does_not_overflow_overlap(self):
        self.seed_watermark("0001-01-01")
        with patch.object(self.app, "_fetch_jvn", return_value=[item("2026-10-09")]):
            self.assertEqual(len(self.app._fetch_jvn_with_watermark()), 1)

    def test_pipeline_selects_chronological_maximum(self):
        self.seed_watermark("2026-10-08T00:00:00Z")
        items = [item("2026-10-09T00:30:00+09:00"), item("2026-10-08T23:00:00Z"),
                 item("Fri, 09 Oct 2026 00:00:00 -0400"), item(None), item("invalid")]
        with patch.object(self.app, "_fetch_jvn", return_value=items), patch.object(self.app, "_process_one") as process:
            self.app.run_pipeline()
        self.assertEqual(process.call_count, 5)
        self.assertEqual(self.watermark_writes()[-1]["last_issued_utc"], "2026-10-09T04:00:00+00:00")

    def test_overlap_only_batch_never_regresses_watermark(self):
        self.seed_watermark("Fri, 09 Oct 2026 12:00:00 GMT")
        with patch.object(self.app, "_fetch_jvn", return_value=[item("2026-10-09T08:00:00Z")]), patch.object(self.app, "_process_one"):
            self.app.run_pipeline()
        self.assertEqual(self.watermark_writes()[-1]["last_issued_utc"], "2026-10-09T12:00:00+00:00")

    def test_empty_or_unknown_only_batch_does_not_advance_watermark(self):
        for items in ([], [item(None), item("invalid")]):
            with self.subTest(items=items), patch.object(self.app, "_fetch_jvn", return_value=items), patch.object(self.app, "_process_one"):
                self.seed_watermark("2026-10-09T12:00:00Z")
                self.app.run_pipeline()
                self.assertEqual(self.watermark_writes(), [])

    def test_partial_failure_keeps_watermark_and_retry_reprocesses(self):
        self.seed_watermark("2026-10-08T00:00:00Z")
        items = [item("2026-10-09T01:00:00Z"), item("Fri, 09 Oct 2026 02:00:00 GMT")]
        with patch.object(self.app, "_fetch_jvn", return_value=items):
            with patch.object(self.app, "_process_one", side_effect=[True, RuntimeError("Synthetic failure")]):
                with self.assertRaisesRegex(RuntimeError, "Synthetic failure"):
                    self.app.run_pipeline()
            self.assertEqual(self.watermark_writes(), [])
            with patch.object(self.app, "_process_one") as process:
                self.app.run_pipeline()
            self.assertEqual(process.call_count, 2)
        self.assertEqual(self.watermark_writes()[-1]["last_issued_utc"], "2026-10-09T02:00:00+00:00")

    def test_watermark_save_failure_propagates_and_retry_recovers(self):
        self.seed_watermark("2026-10-08")
        with patch.object(self.app, "_fetch_jvn", return_value=[item("2026-10-09")]), patch.object(self.app, "_process_one") as process:
            with patch.object(self.container, "upsert_item", side_effect=RuntimeError("Synthetic write failure")):
                with self.assertRaisesRegex(RuntimeError, "Synthetic write failure"):
                    self.app.run_pipeline()
            self.assertEqual(self.app._get_watermark(), datetime(2026, 10, 8, tzinfo=timezone.utc))
            self.app.run_pipeline()
            self.assertEqual(process.call_count, 2)

    def test_unknown_date_preserves_existing_record_fields(self):
        original = item("2026-10-08")
        self.app._process_one(original)
        old = self.container.documents[("CVE-2026-12345", "CVE-2026-12345")]
        old["first_seen_utc"] = "2026-01-01T00:00:00+00:00"
        old["references"].append("https://example.invalid/older-reference")
        old["overview_ja"] = "Existing synthetic summary"
        for raw in (None, "invalid"):
            self.app._process_one(item(raw))
            saved = self.container.writes[-1]
            for key in ("id", "cve_id", "first_seen_utc", "published", "references", "overview_ja", "summary_hash"):
                self.assertEqual(saved[key], old[key])

    def test_watermark_disabled_does_not_read_or_write(self):
        self.app.WM_ENABLE = False
        with patch.object(self.container, "read_item", side_effect=AssertionError("Unexpected read")):
            self.assertIsNone(self.app._get_watermark())
            self.app._set_watermark("invalid")
            with patch.object(self.app, "_fetch_jvn", return_value=[item("2026-10-09")]), patch.object(self.app, "_process_one"):
                self.app.run_pipeline()
        self.assertEqual(self.container.writes, [])

    def test_blob_published_at_is_normalized(self):
        records = self.app._summarize_if_possible([item("Fri, 09 Oct 2026 00:30:00 +0900"), item(None)])
        self.assertEqual(records[0]["publishedAt"], "2026-10-08T15:30:00+00:00")
        self.assertEqual(records[1]["publishedAt"], "")

    def test_http_and_timer_end_to_end_offline(self):
        handlers = {f.get_function_name(): f.get_user_function() for f in self.app.app.get_functions()}
        self.app.BLOB_SAS_URL = "https://example.invalid/synthetic?test-only=true"
        xml = feed("<pubDate>Fri, 09 Oct 2026 00:30:00 +0900</pubDate>")
        request = self.app.func.HttpRequest(method="POST", url="https://example.invalid/vuln-run-now",
                                            body=b'{"max_items": 5}')
        with patch.object(self.app, "_http_get", return_value=xml), patch.object(self.app, "_http_put", return_value=201) as put:
            response = handlers["vuln_run_now"](request)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(json.loads(response.get_body())["count"], 1)
            self.assertTrue(json.loads(response.get_body())["ok"])
            handlers["vuln_hourly"](None)
            self.assertEqual(put.call_count, 2)
            for call in put.call_args_list:
                self.assertIn("Published: 2026-10-08T15:30:00+00:00", call.args[1].decode())
        saved = self.container.documents[("CVE-2026-12345", "CVE-2026-12345")]
        self.assertEqual(saved["published"], "2026-10-08")
        self.assertEqual(self.app._get_watermark().isoformat(), "2026-10-08T15:30:00+00:00")

    def test_http_and_timer_keep_existing_failure_contract(self):
        handlers = {f.get_function_name(): f.get_user_function() for f in self.app.app.get_functions()}
        request = self.app.func.HttpRequest(method="GET", url="https://example.invalid/vuln-run-now", body=b"")
        with patch.object(self.app, "run_pipeline", side_effect=RuntimeError("Synthetic failure")), self.assertLogs(level="ERROR"):
            response = handlers["vuln_run_now"](request)
            self.assertEqual(response.status_code, 500)
            self.assertFalse(json.loads(response.get_body())["ok"])
            self.assertIsNone(handlers["vuln_hourly"](None))

    def test_network_is_blocked_in_fixture(self):
        with self.assertRaisesRegex(AssertionError, "Network access is forbidden"):
            self.app._http_get("https://example.invalid")


if __name__ == "__main__":
    unittest.main()
