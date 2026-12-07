import json
from unittest.mock import patch
from datetime import datetime

from django.urls import reverse

from ..models import ClassificationRule
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase


def _mock_now(mock_datetime, now):
    mock_datetime.now.return_value = now
    mock_datetime.side_effect = lambda *args, **kw: datetime(*args, **kw)


class LogAnalyzerApiWarningTests(LogAnalyzerApiBaseTestCase):

    def setUp(self):
        super().setUp()
        self.client.force_login(self.user)

    def _analyze(self, log):
        """POST the log and return (payload, warnings by code)."""
        response = self.client.post(
            reverse("analyze_log_api"),
            data=json.dumps({"log": log}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        return payload, {warning["code"]: warning for warning in payload["warnings"]}

    def test_analyze_api_returns_incomplete_log_warning(self):
        payload, warnings_by_code = self._analyze(
            "Scan result of Farbar Recovery Scan Tool\n"
            "Some FRST content without end markers"
        )

        self.assertIn("incomplete_logs", warnings_by_code)
        self.assertEqual(payload["summary"]["warning_count"], len(payload["warnings"]))

    def test_analyze_api_returns_alert_warning_from_matched_alert_rule_description(self):
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_ALERT,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="ALERT-LINE",
            description="Investigate this suspicious pattern",
        )

        payload, _ = self._analyze("ALERT-LINE\nOTHER-LINE")

        alert_warnings = [w for w in payload["warnings"] if w.get("title") == "Alert rule matched"]
        self.assertEqual(len(alert_warnings), 1)
        self.assertEqual(alert_warnings[0]["message"], "Investigate this suspicious pattern")

    def test_analyze_api_deduplicates_alert_warnings_for_same_description(self):
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_ALERT,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="ALERT-LINE-1",
            description="Shared alert description",
        )
        ClassificationRule.objects.create(
            owner=self.user,
            status=ClassificationRule.STATUS_ALERT,
            match_type=ClassificationRule.MATCH_EXACT,
            source_text="ALERT-LINE-2",
            description="Shared alert description",
        )

        payload, _ = self._analyze("ALERT-LINE-1\nALERT-LINE-2")

        alert_warnings = [w for w in payload["warnings"] if w.get("title") == "Alert rule matched"]
        self.assertEqual(len(alert_warnings), 1)
        self.assertEqual(alert_warnings[0]["message"], "Shared alert description")

    def test_analyze_api_does_not_warn_low_memory(self):
        cases = [
            (
                "does_not_warn_for_disk_space_above_ten_percent_free_when_other_memory_signals_are_healthy",
                "Percentage of memory in use: 48%\n"
                "Total physical RAM: 16384 MB\n"
                "Drive c: (Acer) (Fixed) (Total:237.36 GB) (Free:41.41 GB) (Model: WDC PC SN520 SDAPNUW-256G-1014) NTFS\n",
            ),
            (
                "accepts_windows_ssd_drive_line_for_memory_check",
                "BIOS: LENOVO KZCN40WW 10/18/2023\n"
                "Motherboard: LENOVO LNVNB161216\n"
                "Processor: 13th Gen Intel(R) Core(TM) i5-13500H\n"
                "Percentage of memory in use: 67%\n"
                "Total physical RAM: 16123.87 MB\n"
                "Available physical RAM: 5196.51 MB\n"
                "Total Virtual: 30459.87 MB\n"
                "Available Virtual: 13730.64 MB\n"
                "Drive c: (Windows-SSD) (Fixed) (Total:951.65 GB) (Free:260.94 GB) (Model: SAMSUNG MZAL41T0HBLB-00BL2) (Protected) NTFS\n",
            ),
            (
                "accepts_drive_c_without_windows_label_for_memory_check",
                "Percentage of memory in use: 48%\n"
                "Total physical RAM: 16107.87 MB\n"
                "Available physical RAM: 8322.04 MB\n"
                "Drive c: () (Fixed) (Total:952.91 GB) (Free:901.65 GB) (Model: SAMSUNG MZVL21T0HCLR-00BL2) NTFS\n",
            ),
            (
                "accepts_drive_lines_prefixed_with_physical_disk",
                "Percentage of memory in use: 63%\n"
                "Total physical RAM: 8066.72 MB\n"
                "Available physical RAM: 2951.59 MB\n"
                "Disk 0 - Drive c: () (Fixed) (Total:180.2 GB) (Free:78.05 GB) (Model: EVM SSD) NTFS\n"
                "Disk 0 - Drive d: (New Volume) (Fixed) (Total:148.05 GB) (Free:42.24 GB) (Model: EVM SSD) NTFS\n"
                "Disk 0 - \\\\?\\Volume{16d1336b-1023-478a-b60c-bae55c2e3cdd}\\ (Recovery) (Fixed) (Total:0.52 GB) (Free:0.06 GB) NTFS\n",
            ),
        ]
        for name, log in cases:
            with self.subTest(name):
                _, warnings_by_code = self._analyze(log)
                self.assertNotIn("low_memory", warnings_by_code)

    def test_analyze_api_warns_low_memory(self):
        # (name, log, message contains, message does not contain, details contain)
        cases = [
            (
                "returns_low_memory_warning",
                "Percentage of memory in use: 91%\n"
                "Total physical RAM: 2048 MB\n"
                "Drive C: (Windows) (Free:50 GB)\n",
                ["RAM usage above 80%"],
                [],
                [],
            ),
            (
                "warns_for_disk_space_below_ten_percent_free_when_other_memory_signals_are_healthy",
                "Percentage of memory in use: 48%\n"
                "Total physical RAM: 16384 MB\n"
                "Drive c: (Acer) (Fixed) (Total:237.36 GB) (Free:20.5 GB) (Model: WDC PC SN520 SDAPNUW-256G-1014) NTFS\n",
                ["below 10%"],
                [],
                [],
            ),
            (
                "warns_for_low_free_space_on_large_drive",
                "Percentage of memory in use: 48%\n"
                "Total physical RAM: 16384 MB\n"
                "Drive c: (Windows) (Fixed) (Total:951.65 GB) (Free:60.94 GB) NTFS\n",
                ["below 10%"],
                [],
                [],
            ),
            (
                "checks_free_space_on_drive_line_prefixed_with_physical_disk",
                "Percentage of memory in use: 63%\n"
                "Total physical RAM: 8066.72 MB\n"
                "Available physical RAM: 2951.59 MB\n"
                "Disk 0 - Drive c: () (Fixed) (Total:180.2 GB) (Free:8.05 GB) (Model: EVM SSD) NTFS\n",
                ["Free space on Windows partition below"],
                ["Memory information incomplete"],
                [],
            ),
            # Some FRST builds write `(Total:465.13 GB GB) (Free:61.04 GB GB)`.
            # Requiring exactly one unit made both captures fail, so free space read as
            # unknown and the report was padded with "Memory information incomplete".
            (
                "reads_drive_sizes_when_frst_repeats_the_unit",
                "Percentage of memory in use: 82%\n"
                "Total physical RAM: 16334.61 MB\n"
                "Available physical RAM: 2814.36 MB\n"
                "Disk 1 - Drive c: () (Fixed) (Total:465.13 GB GB) (Free:61.04 GB GB) (Model: WDBRPG5000ANC-WRSN) NTFS\n"
                "Disk 0 - Drive d: (New Volume) (Fixed) (Total:931.51 GB GB) (Free:112.03 GB GB) (Model: WDC WD10EZEX-22MFCA0) NTFS\n",
                ["RAM usage above 80%"],
                ["Memory information incomplete"],
                ["System drive free space: 61.04 GB of 465.13 GB (13.1%)"],
            ),
            (
                "warns_on_low_free_space_when_frst_repeats_the_unit",
                "Percentage of memory in use: 48%\n"
                "Total physical RAM: 16384 MB\n"
                "Disk 1 - Drive c: () (Fixed) (Total:465.13 GB GB) (Free:12.5 GB GB) NTFS\n",
                ["Free space on Windows partition below"],
                ["Memory information incomplete"],
                [],
            ),
            (
                "flags_memory_incomplete_when_drive_info_missing",
                "Percentage of memory in use: 67%\n"
                "Total physical RAM: 16123.87 MB\n"
                "Available physical RAM: 5196.51 MB\n",
                ["Memory information incomplete"],
                [],
                [],
            ),
        ]
        for name, log, message_in, message_not_in, details_in in cases:
            with self.subTest(name):
                _, warnings_by_code = self._analyze(log)
                self.assertIn("low_memory", warnings_by_code)
                warning = warnings_by_code["low_memory"]
                for text in message_in:
                    self.assertIn(text, warning["message"])
                for text in message_not_in:
                    self.assertNotIn(text, warning["message"])
                for text in details_in:
                    self.assertIn(text, warning["details"])

    def test_analyze_api_multiple_enabled_av_warning(self):
        # (name, log, expected message part, or None when no warning is expected)
        cases = [
            (
                "warns_when_multiple_enabled_av_entries_found",
                "AV: Malwarebytes (Enabled - Up to date) {A537353A-1D6A-F6B5-9153-CE1CF80FBE66}\n"
                "AV: Windows Defender (Enabled - Up to date) {D68DDC3A-831F-4fae-9E44-DA132C1ACF46}\n"
                "AV: ESET Security (Enabled - Up to date) {26E0861C-6FB9-CEF9-E4F0-531986211ACE}\n",
                "Multiple AV products are enabled",
            ),
            (
                "does_not_warn_for_same_av_product_multiple_entries",
                "AV: Kaspersky (Enabled - Up to date) {DABD1ABC-6D70-BB0E-89E6-BFA3FC920FD1}\n"
                "AV: Kaspersky (Enabled - Up to date) {70E35457-C7D9-669C-FEA5-55382EABDC78}\n"
                "AV: Windows Defender (Disabled - Up to date) {D68DDC3A-831F-4fae-9E44-DA132C1ACF46}\n"
                "AV: Kaspersky (Enabled - Up to date) {4F76F112-43EB-40E8-11D8-F7BD1853EA23}\n",
                None,
            ),
            (
                "does_not_warn_for_single_enabled_av_entry",
                "AV: Windows Defender (Enabled - Up to date) {D68DDC3A-831F-4fae-9E44-DA132C1ACF46}\n"
                "AV: ESET Security (Disabled - Out of date) {26E0861C-6FB9-CEF9-E4F0-531986211ACE}\n",
                None,
            ),
        ]
        for name, log, expected_message in cases:
            with self.subTest(name):
                _, warnings_by_code = self._analyze(log)
                if expected_message is None:
                    self.assertNotIn("multiple_enabled_av", warnings_by_code)
                else:
                    self.assertIn("multiple_enabled_av", warnings_by_code)
                    self.assertIn(expected_message, warnings_by_code["multiple_enabled_av"]["message"])

    @patch("fixlist.analyzer.datetime")
    def test_analyze_api_recent_restore_operation_warning(self, mock_datetime):
        # 'now' is April 9, 2026, 14:30:00
        _mock_now(mock_datetime, datetime(2026, 4, 9, 14, 30, 0))
        # (name, restore operation dates, expected warning or None when no warning is expected)
        cases = [
            # A restore operation within the last 7 days triggers a warning.
            # April 8, 2026 at 10:00:00 (1 day ago)
            (
                "warns_for_recent_restore_operation_within_last_week",
                ["08-04-2026 10:00:00"],
                {"message_in": "yesterday", "details0_in": "2026-04-08"},
            ),
            # A restore operation older than 7 days does not trigger a warning.
            # April 1, 2026 at 10:00:00 (8 days ago)
            (
                "does_not_warn_for_restore_operation_older_than_7_days",
                ["01-04-2026 10:00:00"],
                None,
            ),
            # The most recent restore operation is used when multiple exist:
            # 5 days ago and 2 days ago. Should reference April 7, not April 4.
            (
                "uses_most_recent_restore_operation_for_warning",
                ["04-04-2026 10:00:00", "07-04-2026 13:21:33"],
                {"message_in": "2 days ago", "details0_in": "2026-04-07"},
            ),
            # The warning contains the exact date and time of the restore operation,
            # and the details include the full information.
            (
                "restore_operation_warning_contains_correct_timestamp",
                ["05-04-2026 19:25:34"],
                {"details0_in": "2026-04-05 19:25:34", "details_len": 3},
            ),
        ]
        for name, restore_dates, expected in cases:
            with self.subTest(name):
                log = (
                    "==================== Restore Points =========================\n"
                    + "".join(f"{date} Restore Operation\n" for date in restore_dates)
                    + "=====================================================\n"
                )
                _, warnings_by_code = self._analyze(log)
                if expected is None:
                    self.assertNotIn("recent_restore_operation", warnings_by_code)
                    continue
                self.assertIn("recent_restore_operation", warnings_by_code)
                warning = warnings_by_code["recent_restore_operation"]
                if "message_in" in expected:
                    self.assertIn(expected["message_in"], warning["message"])
                self.assertIn(expected["details0_in"], warning["details"][0])
                if "details_len" in expected:
                    self.assertEqual(len(warning["details"]), expected["details_len"])

    @patch("fixlist.analyzer.datetime")
    def test_analyze_api_recent_os_install_warning(self, mock_datetime):
        _mock_now(mock_datetime, datetime(2026, 5, 16, 14, 30, 0))
        os_line = "Microsoft Windows 11 Pro Version 25H2 26200.8457 (X64) (2026-05-15 10:20:31)\n"
        # (name, log, expected warning or None when no warning is expected).
        # Expected keys: message_in, details_in (items of the details list),
        # joined_in / joined_not_in (text of the details joined by newlines).
        cases = [
            (
                "warns_for_recent_os_install_within_last_week",
                os_line,
                {"message_in": ["yesterday", "10:20:31"]},
            ),
            (
                "does_not_warn_for_os_install_older_than_7_days",
                "Microsoft Windows 11 Pro Version 25H2 26200.8457 (X64) (2026-05-08 10:20:31)\n",
                None,
            ),
            (
                "os_install_warning_includes_corroborating_signs",
                os_line
                + "2026-05-16 09:00 - C:\\Windows.old\n"
                "2026-05-16 09:00 - C:\\Windows\\Panther\\setupact.log\n",
                {"details_in": ["Corroborating signs:"], "joined_in": ["Windows.old", "Panther"]},
            ),
            (
                "os_install_warning_flags_user_profile_created_near_install",
                os_line
                + "==================== One month (created) (Whitelisted) =========\n"
                "2026-05-15 17:47 - 2026-05-15 19:17 - 000000000 ____D C:\\Users\\caber\n"
                "==================== One month (modified) ==================\n",
                {"joined_in": ["C:\\Users\\caber created near install date"]},
            ),
            # Only Public/Default profiles are present; should NOT count as corroborating.
            (
                "os_install_warning_skips_system_user_profiles",
                os_line
                + "==================== One month (created) (Whitelisted) =========\n"
                "2026-05-15 17:47 - 2026-05-15 19:17 - 000000000 ____D C:\\Users\\Public\n"
                "2026-05-15 17:47 - 2026-05-15 19:17 - 000000000 ____D C:\\Users\\Default\n"
                "==================== One month (modified) ==================\n",
                {"joined_not_in": ["created near install date"]},
            ),
            (
                "os_install_warning_flags_oldest_created_matching_install",
                os_line
                + "==================== One month (created) (Whitelisted) =========\n"
                "2026-05-16 09:00 - 2026-05-16 09:00 - 000001234 _____ C:\\foo\\bar.txt\n"
                "2026-05-15 11:00 - 2026-05-15 11:00 - 000001234 _____ C:\\foo\\install-time.dll\n"
                "==================== One month (modified) ==================\n",
                {"joined_in": ["Oldest file in 'One month (created)' section dates to install day"]},
            ),
            # Oldest "created" entry is from before install (e.g. preserved user files) - not a fresh-install signal.
            (
                "os_install_warning_does_not_flag_when_oldest_predates_install",
                os_line
                + "==================== One month (created) (Whitelisted) =========\n"
                "2026-05-10 09:00 - 2026-05-10 09:00 - 000001234 _____ C:\\foo\\bar.txt\n"
                "==================== One month (modified) ==================\n",
                {"joined_not_in": ["Oldest file in 'One month (created)' section"]},
            ),
            (
                "os_install_warning_handles_arm64",
                "Microsoft Windows 11 Pro Version 25H2 26200.8457 (ARM64) (2026-05-14 08:00:00)\n",
                {"message_in": ["2026-05-14 08:00:00"]},
            ),
            (
                "does_not_warn_for_future_os_install_date",
                "Microsoft Windows 11 Pro Version 25H2 26200.8457 (X64) (2026-06-01 10:00:00)\n",
                None,
            ),
            # Feb 30 is not a real date
            (
                "os_install_ignores_invalid_date",
                "Microsoft Windows 11 Pro Version 25H2 26200.8457 (X64) (2026-02-30 10:00:00)\n",
                None,
            ),
        ]
        for name, log, expected in cases:
            with self.subTest(name):
                _, warnings_by_code = self._analyze(log)
                if expected is None:
                    self.assertNotIn("recent_os_install", warnings_by_code)
                    continue
                self.assertIn("recent_os_install", warnings_by_code)
                warning = warnings_by_code["recent_os_install"]
                joined = "\n".join(warning["details"])
                for text in expected.get("message_in", []):
                    self.assertIn(text, warning["message"])
                for text in expected.get("details_in", []):
                    self.assertIn(text, warning["details"])
                for text in expected.get("joined_in", []):
                    self.assertIn(text, joined)
                for text in expected.get("joined_not_in", []):
                    self.assertNotIn(text, joined)
