"""Tests for the FRST scheduled-task extractors.

Covers the two shapes FRST emits for `Task:` lines:

- **Binary form**: `Task: {GUID} - System32\\Tasks\\... => C:\\...\\binary.exe [size date] (Company)`
- **Command form**: `Task: {GUID} - System32\\Tasks\\... => Command(N): schtasks.exe -> /args /args`

The command form has no real path; before this fix, the binary extractor's
regex backtracked through `Command(1):` and emitted `filepath="Command"`,
which then polluted the filepath bucket and the analyzer's file path colouring.
"""

from django.test import SimpleTestCase

from ..analyzer import analyze_log_text, parse_rule_line
from ..frst_extractors import (
    extract_any_frst_path,
    extract_frst_scheduled_task,
    extract_frst_scheduled_task_command,
    extract_frst_scheduled_task_job,
    get_frst_entry,
)
from ..models import ClassificationRule
from .log_analyzer_api_shared import LogAnalyzerApiBaseTestCase


COMMAND_LINE = (
    r"Task: {ECD68699-8BD3-4F53-9BB7-424185C713A4} - "
    r"System32\Tasks\AVAST Software\Gaming mode Task Scheduler recovery => "
    r'Command(1): schtasks.exe -> /Change /TN "\MicrosoftEdgeUpdateTaskMachineCore" /ENABLE'
)

BINARY_LINE = (
    r"Task: {C44E3249-F34C-4259-A841-86818C1FE185} - "
    r"System32\Tasks\GoogleUserPEH\RunPlatformExperienceHelper_Daily => "
    r"C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper"
    r"\platform_experience_helper.exe [3971224 2026-04-18] "
    r"(Google LLC -> Google LLC)"
)


class ScheduledTaskBinaryFormTests(SimpleTestCase):
    def test_binary_line(self):
        entry = extract_frst_scheduled_task(BINARY_LINE)
        with self.subTest('extracts_filepath_and_company'):
            self.assertIsNotNone(entry)
            self.assertEqual(entry.entry_type, "scheduled_task")
            # Scheduled-task GUIDs are per-system random — intentionally not captured.
            self.assertEqual(entry.clsid, "")
            self.assertEqual(
                entry.filepath,
                r"C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper"
                r"\platform_experience_helper.exe",
            )
            self.assertEqual(entry.filename, "platform_experience_helper.exe")
            self.assertIn("Google LLC", entry.company)
        with self.subTest('captures_task_path_into_name'):
            self.assertEqual(
                entry.name,
                r"System32\Tasks\GoogleUserPEH\RunPlatformExperienceHelper_Daily",
            )
        with self.subTest('command_extractor_does_not_match'):
            self.assertIsNone(extract_frst_scheduled_task_command(BINARY_LINE))
        with self.subTest('extract_any_frst_path_returns_binary_path'):
            self.assertEqual(
                extract_any_frst_path(BINARY_LINE),
                r"C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper"
                r"\platform_experience_helper.exe",
            )

    def test_two_tasks_with_different_paths_but_same_binary_are_unequal(self):
        line_a = (
            r"Task: {CA037D06-C97D-49EF-BBBB-DF2B661CC4E6} - "
            r"System32\Tasks\NetworkDiagnosticService => "
            r"C:\Windows\system32\wscript.exe [181760 2025-05-14] "
            r"(Microsoft Windows -> Microsoft Corporation) -> "
            r'"%LOCALAPPDATA%\DiagnosticsNET\update.vbs"'
        )
        line_b = (
            r"Task: {5EC7F6AD-9140-467C-A0B3-2B87DACB5717} - "
            r"System32\Tasks\SystemCacheMaintenance => "
            r"C:\Windows\system32\wscript.exe [181760 2025-05-14] "
            r"(Microsoft Windows -> Microsoft Corporation) -> "
            r'"%LOCALAPPDATA%\DiagnosticsNET\updater.vbs"'
        )
        a = extract_frst_scheduled_task(line_a)
        b = extract_frst_scheduled_task(line_b)
        self.assertIsNotNone(a)
        self.assertIsNotNone(b)
        self.assertEqual(a.name, r"System32\Tasks\NetworkDiagnosticService")
        self.assertEqual(b.name, r"System32\Tasks\SystemCacheMaintenance")
        self.assertEqual(a.arguments, r'"%LOCALAPPDATA%\DiagnosticsNET\update.vbs"')
        self.assertEqual(b.arguments, r'"%LOCALAPPDATA%\DiagnosticsNET\updater.vbs"')
        # And critically — the two FrstEntry values must NOT compare equal.
        self.assertNotEqual(a, b)


class ScheduledTaskEmptyCompanyTests(SimpleTestCase):
    """Lines where the (company) parens are empty — typical for unsigned binaries
    in Program Files (x86). Pre-fix, the binary regex truncated filepath at the
    first `(` of `(x86)` and produced garbage company; now both parse correctly."""

    ASUS_LINE = (
        r"Task: {D7B60407-4E11-47AA-9C00-CC0F414753C6} - "
        r"System32\Tasks\ASUS Live Update1 => "
        r"C:\Program Files (x86)\ASUS\ASUS Live Update\UpdateChecker.exe "
        r"[17920 2016-08-01] () [File not signed]"
    )

    def test_asus_line(self):
        entry = extract_frst_scheduled_task(self.ASUS_LINE)
        with self.subTest('parens_in_filepath_do_not_split_the_path'):
            self.assertIsNotNone(entry)
            self.assertEqual(
                entry.filepath,
                r"C:\Program Files (x86)\ASUS\ASUS Live Update\UpdateChecker.exe",
            )
            self.assertEqual(entry.filename, "UpdateChecker.exe")
        with self.subTest('empty_company_parses_as_empty_string'):
            self.assertEqual(entry.company, "")
        with self.subTest('file_not_signed_flag_preserved'):
            self.assertTrue(entry.file_not_signed)
        with self.subTest('extract_any_frst_path_returns_full_path'):
            self.assertEqual(
                extract_any_frst_path(self.ASUS_LINE),
                r"C:\Program Files (x86)\ASUS\ASUS Live Update\UpdateChecker.exe",
            )

    def test_empty_company_no_trailing_marker_still_parses(self):
        line = (
            r"Task: {B615BA87-24F8-40AA-BD14-A2B69D2F3E06} - "
            r"System32\Tasks\water => E:\Emoji\blinkdagger.mp3 "
            r"[62592 2024-10-20] () [File not signed]"
        )
        entry = extract_frst_scheduled_task(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.company, "")
        self.assertEqual(entry.date, "62592 2024-10-20")


class ScheduledTaskTrailingContentTests(SimpleTestCase):
    """Lines with content after (company): trailing args (` -> ...`), `[File not signed]`,
    `<==== ATTENTION`, or a parenthesized comment. Pre-fix, the greedy `\\((.+)\\)` would
    grab the wrong parens; the non-greedy fix anchors company to the first `(...)` after
    `[date]`."""

    # (old test name, line, expected field values)
    CASES = [
        (
            'trailing_args_after_company_ignored',
            r"Task: {58FFDC81-DD4D-40CF-8BC5-157A4DA81EFF} - "
            r"System32\Tasks\GameSettingsDLC => "
            r"C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe "
            r"[455680 2024-02-23] (Microsoft Windows -> Microsoft Corporation) "
            r'-> -ExecutionPolicy Bypass -WindowStyle Hidden -File "%LOCALAPPDATA%\UpdatesWin\updater.ps1"',
            {
                "filepath": r"C:\Windows\system32\WindowsPowerShell\v1.0\powershell.exe",
                "company": "Microsoft Windows -> Microsoft Corporation",
            },
        ),
        (
            'x86_in_filepath_does_not_become_company',
            r"Task: {98652CD2-EAED-4F42-AF89-C099BB801096} - "
            r"System32\Tasks\Lenovo\LenovoNowLauncher => "
            r"C:\Program Files (x86)\Lenovo\LenovoNow\x86\LenovoNow.exe "
            r"[471008 2025-07-22] (Lenovo -> Lenovo)",
            {
                "filepath": r"C:\Program Files (x86)\Lenovo\LenovoNow\x86\LenovoNow.exe",
                "company": "Lenovo -> Lenovo",
            },
        ),
        (
            'trailing_parenthesized_comment_does_not_become_company',
            r"Task: {889624BF-955B-47F6-9CE3-0DE1D130FB25} - "
            r"System32\Tasks\Mozilla\Firefox Background Update A45DC619E7F6FE0D => "
            r"C:\Users\garqu\AppData\Local\Mozilla Firefox\firefox.exe "
            r"[712832 2025-08-28] (Mozilla Corporation -> Mozilla Corporation) "
            r"-> --backgroundtask background (the data entry has 6 more characters).",
            {"company": "Mozilla Corporation -> Mozilla Corporation"},
        ),
    ]

    def test_trailing_content(self):
        for name, line, expected in self.CASES:
            with self.subTest(name):
                entry = extract_frst_scheduled_task(line)
                self.assertIsNotNone(entry)
                for field, value in expected.items():
                    self.assertEqual(getattr(entry, field), value, field)


class ScheduledTaskNoMetadataTests(SimpleTestCase):
    """Lines without the `[size date] (company)` block — e.g. Opera/iTop autoupdate
    tasks that go straight from filepath to `-> args`. The loosened regex must still
    extract the filepath in those cases."""

    # (old test name, line, expected field values)
    CASES = [
        (
            'opera_autoupdate_filepath_extracted',
            r"Task: {BA8A74A5-7674-47BD-AACF-3014A7EC43FC} - "
            r"System32\Tasks\Opera scheduled assistant Autoupdate 1587829581 => "
            r"C:\Users\MZM\AppData\Local\Programs\Opera\launcher.exe "
            r"-> --scheduledautoupdate --component-name=assistant "
            r'--component-path="C:\Users\MZM\AppData\Local\Programs\Opera\assistant" $(Arg0)',
            {
                "filepath": r"C:\Users\username\AppData\Local\Programs\Opera\launcher.exe",
                "date": "",
                "company": "",
            },
        ),
        (
            'quoted_filepath_strips_surrounding_quotes',
            r"Task: {0CA589B3-E2EC-4AE4-BDC1-B6733A344F4E} - "
            r"System32\Tasks\iTop XMS Task (One-Time) => "
            r'"C:\Program Files (x86)\iTop VPN\Pub\itopxmsp23.exe"  -> '
            r"C:\Program Files (x86)\iTop VPN\Pub\\/xms",
            {
                "filepath": r"C:\Program Files (x86)\iTop VPN\Pub\itopxmsp23.exe",
                "filename": "itopxmsp23.exe",
                "company": "",
            },
        ),
    ]

    def test_no_metadata(self):
        for name, line, expected in self.CASES:
            with self.subTest(name):
                entry = extract_frst_scheduled_task(line)
                self.assertIsNotNone(entry)
                for field, value in expected.items():
                    self.assertEqual(getattr(entry, field), value, field)


class ScheduledTaskNestedParensTests(SimpleTestCase):
    """Companies whose own text contains `(...)` like `Intel(R)` or `Lenovo (Beijing)`
    must be captured in full. The OLD non-greedy `\\(([^\\)]*)\\)` regex stopped at
    the first nested `)` and produced truncations like `Intel(R`."""

    # (old test name, line, expected company)
    CASES = [
        (
            'intel_r_with_inner_parens',
            r"Task: {16C4C389-17C9-4FF1-97AD-3767C12CF9D4} - "
            r"System32\Tasks\Intel\Thunderbolt\Start Thunderbolt application on login "
            r"if service is up => "
            r"C:\Program Files (x86)\Intel\Thunderbolt Software\\ConditionalAppStarter.exe "
            r"[226008 2018-12-25] (Intel(R) Client Connectivity Division SW -> Intel Corporation)",
            "Intel(R) Client Connectivity Division SW -> Intel Corporation",
        ),
        (
            'lenovo_beijing_with_inner_parens',
            r"Task: {6122ABCD-0000-0000-0000-000000000000} - "
            r"System32\Tasks\Lenovo\PCManager => "
            r"C:\Program Files (x86)\Lenovo\PCManager\5.1.150.11202\LenovoPcManagerService.exe "
            r"[1450912 2025-11-20] (Lenovo (Beijing) Limited -> Lenovo Corporation)",
            "Lenovo (Beijing) Limited -> Lenovo Corporation",
        ),
    ]

    def test_company_keeps_inner_parens(self):
        for name, line, company in self.CASES:
            with self.subTest(name):
                entry = extract_frst_scheduled_task(line)
                self.assertIsNotNone(entry)
                self.assertEqual(entry.company, company)


class ScheduledTaskNoFileMarkerTests(SimpleTestCase):
    """`(No File)` is an FRST marker and `<==== ATTENTION` is its malware highlight.
    Neither belongs in the captured filepath."""

    def test_no_file_marker_excluded_from_filepath(self):
        line = (
            r"Task: {9CD48070-557E-4DF1-93B2-08526FD35873} - "
            r"System32\Tasks\Cr_286461593 => "
            r"C:\Users\mandy\AppData\Local\Temp\tmpf286461593\KB.14.782.4343.exe  "
            r"(No File) <==== ATTENTION"
        )
        entry = extract_frst_scheduled_task(line)
        self.assertIsNotNone(entry)
        self.assertEqual(
            entry.filepath,
            r"C:\Users\username\AppData\Local\Temp\tmpf286461593\KB.14.782.4343.exe",
        )
        self.assertNotIn("No File", entry.filepath)
        self.assertNotIn("<====", entry.filepath)


class ScheduledTaskTriggeredFormTests(SimpleTestCase):
    """`Task: {GUID} - <path> => {OTHER-GUID}` lines are triggered-task pointers
    (one task launches another), not binary launches. The regex must refuse to
    treat `{OTHER-GUID}` as a filepath."""

    LINE = (
        r"Task: {D2E8BEB4-6AC1-4881-8DAD-33150CE72101} - "
        r"System32\Tasks\Microsoft\Windows\WaaSMedic\PerformRemediation => "
        r"{72566E27-1ABB-4EB3-B4F0-EB431CB1CB32}"
    )

    def test_triggered_form_does_not_match_binary_extractor(self):
        self.assertIsNone(extract_frst_scheduled_task(self.LINE))

    def test_triggered_form_yields_no_path(self):
        self.assertIsNone(extract_any_frst_path(self.LINE))


class ScheduledTaskJobFormTests(SimpleTestCase):
    """Classic AT-style `.job` scheduled tasks (no GUID). FRST emits these as
    `Task: C:\\Windows\\Tasks\\<name>.job => <binary>` for legacy installers like
    X-Rite Device Services and EPSON Scan. The trailing portion after the binary
    can contain raw fields from the .job file (arguments, machine name,
    description, ...) with no separator — the binary ends at the executable
    extension, and the rest is kept as `arguments` so it takes part in matching."""

    XRITE_LINE = (
        r"Task: C:\Windows\Tasks\X-Rite Device Services Software Updater.job => "
        r"C:\Program Files (x86)\X-Rite\Devices\Services\XRD Software Update.exe"
    )

    EPSON_LINE = (
        r"Task: C:\Windows\Tasks\EPSON FF-680W Update.job => "
        r"C:\Program Files (x86)\epson\Epson Scan 2\Update\e_dtsksd.exe"
        "0/EXE_S:EPSON FF-680W,ES0170.DAT /F:UpdateDESKTOP-NM9SJCD\\pablo"
        "ĊSearches for EPSON software updates, and notifies you when "
        "updates are available."
    )

    def test_xrite_extracts_job_path_and_binary(self):
        entry = extract_frst_scheduled_task_job(self.XRITE_LINE)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.entry_type, "scheduled_task")
        self.assertEqual(
            entry.name,
            r"c:\windows\tasks\x-rite device services software updater.job",
        )
        self.assertEqual(
            entry.filepath,
            r"C:\Program Files (x86)\X-Rite\Devices\Services\XRD Software Update.exe",
        )
        self.assertEqual(entry.filename, "XRD Software Update.exe")

    def test_epson_keeps_trailing_job_data_as_arguments(self):
        entry = extract_frst_scheduled_task_job(self.EPSON_LINE)
        self.assertIsNotNone(entry)
        self.assertEqual(
            entry.name,
            r"c:\windows\tasks\epson ff-680w update.job",
        )
        self.assertEqual(
            entry.filepath,
            r"C:\Program Files (x86)\epson\Epson Scan 2\Update\e_dtsksd.exe",
        )
        self.assertEqual(entry.filename, "e_dtsksd.exe")
        self.assertNotIn("EXE_S", entry.filepath)
        self.assertNotIn("EPSON FF-680W", entry.filepath)
        self.assertEqual(
            entry.arguments,
            "0/EXE_S:EPSON FF-680W,ES0170.DAT /F:UpdateDESKTOP-NM9SJCD\\pablo"
            "ĊSearches for EPSON software updates, and notifies you when updates are available.",
        )

    def test_guid_extractor_does_not_match_job_form(self):
        self.assertIsNone(extract_frst_scheduled_task(self.XRITE_LINE))
        self.assertIsNone(extract_frst_scheduled_task(self.EPSON_LINE))

    def test_get_frst_entry_returns_job_entry(self):
        entry = get_frst_entry(self.XRITE_LINE)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.entry_type, "scheduled_task")
        self.assertEqual(
            entry.filepath,
            r"C:\Program Files (x86)\X-Rite\Devices\Services\XRD Software Update.exe",
        )

    def test_extract_any_frst_path_returns_binary(self):
        self.assertEqual(
            extract_any_frst_path(self.XRITE_LINE),
            r"C:\Program Files (x86)\X-Rite\Devices\Services\XRD Software Update.exe",
        )
        self.assertEqual(
            extract_any_frst_path(self.EPSON_LINE),
            r"C:\Program Files (x86)\epson\Epson Scan 2\Update\e_dtsksd.exe",
        )

    def test_job_folder_casing_and_drive_do_not_matter(self):
        target = r" => C:\WINDOWS\explorer.exe"
        entries = [
            extract_frst_scheduled_task_job(r"Task: C:\WINDOWS\Tasks\CreateExplorerShellUnelevatedTask.job" + target),
            extract_frst_scheduled_task_job(r"Task: C:\Windows\Tasks\CreateExplorerShellUnelevatedTask.job" + target),
            extract_frst_scheduled_task_job(r"Task: D:\windows\Tasks\CreateExplorerShellUnelevatedTask.job" + target),
        ]
        self.assertEqual(entries[0], entries[1])
        self.assertEqual(entries[0], entries[2])

    def test_per_install_ids_in_job_names_are_masked(self):
        def job(name, target=r"C:\Program Files (x86)\App\app.exe"):
            return extract_frst_scheduled_task_job(rf"Task: C:\Windows\Tasks\{name}.job => {target}")

        epson_target = r"C:\WINDOWS\system32\spool\DRIVERS\x64\3\E_YTSYXE.EXE"
        epson_a = job("EPSON L3210 Series Update {AF6E14DC-0890-4A39-8C42-9CB318E4BA46}", epson_target)
        epson_b = job("EPSON L3210 Series Update {28F69C72-592D-4803-B8A5-54397702634D}", epson_target)
        self.assertEqual(epson_a, epson_b)
        self.assertEqual(epson_a.name, r"c:\windows\tasks\epson l3210 series update {guid}.job")

        sid_a = job("update-S-1-5-21-829818332-700746577-1875891700-1001")
        sid_b = job("update-S-1-5-21-1111111111-2222222222-3333333333-1002")
        self.assertEqual(sid_a, sid_b)
        self.assertEqual(sid_a.name, r"c:\windows\tasks\update-{sid}.job")

        intel = job("IntelSURQC-Upgrade-86621605-2a0b-4128-8ffc-15514c247132")
        self.assertEqual(intel.name, r"c:\windows\tasks\intelsurqc-upgrade-{guid}.job")

        wps_a = job("WpsExternal_20161117083023")
        wps_b = job("WpsExternal_20190305121500")
        self.assertEqual(wps_a, wps_b)
        self.assertEqual(wps_a.name, r"c:\windows\tasks\wpsexternal_{n}.job")

    def test_different_job_names_stay_distinct(self):
        target = r" => C:\Program Files (x86)\X-Rite\Devices\Services\XRD Software Update.exe"
        self.assertNotEqual(
            extract_frst_scheduled_task_job(r"Task: C:\Windows\Tasks\X-Rite Updater.job" + target),
            extract_frst_scheduled_task_job(r"Task: C:\Windows\Tasks\Evil Updater.job" + target),
        )

    def test_uppercase_extension_parses(self):
        line = (
            r"Task: C:\WINDOWS\Tasks\EPSON L120 Series Invitation {E56FDE2B-2E47-4955-9D1B-6EBE295D17DA}.job"
            r" => C:\WINDOWS\system32\spool\DRIVERS\x64\3\E_YTSLUE.EXE:/EXE:{E56FDE2B} /F:Update"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.filepath, r"C:\WINDOWS\system32\spool\DRIVERS\x64\3\E_YTSLUE.EXE")
        self.assertEqual(entry.filename, "E_YTSLUE.EXE")
        self.assertEqual(entry.arguments, ":/EXE:{E56FDE2B} /F:Update")

    # Real lines from fenris_search_logs.zip, user and PC names replaced.

    def test_attention_marker_is_not_an_argument(self):
        line = (
            r"Task: C:\WINDOWS\Tasks\com_pro_connector.job => "
            r"C:\Users\alice\AppData\Local\Temp\288dg1Oym0YT4j6O\Hub-Distributed.exe <==== ATTENTION"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(
            entry.filepath, r"C:\Users\username\AppData\Local\Temp\288dg1Oym0YT4j6O\Hub-Distributed.exe"
        )
        self.assertEqual(entry.arguments, "")
        self.assertEqual(entry, extract_frst_scheduled_task_job(line.replace(" <==== ATTENTION", "")))

    def test_glued_arguments_after_binary(self):
        line = (
            r"Task: C:\Windows\Tasks\WpsExternal_Personal_interval.job => "
            r"F:\Kingsoft\WPS Office\12.1.0.29162\office6\wpscloudsvr.exe"
            r"/wpscloudlaunch /run_plugin /plugin_name=ktaskschdtool /plugin_entry=ktaskschdtool.dll"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.filepath, r"C:\Kingsoft\WPS Office\12.1.0.29162\office6\wpscloudsvr.exe")
        self.assertEqual(
            entry.arguments,
            "/wpscloudlaunch /run_plugin /plugin_name=ktaskschdtool /plugin_entry=ktaskschdtool.dll",
        )

    def test_working_folder_and_creator_after_a_space(self):
        line = (
            r"Task: C:\WINDOWS\Tasks\MATLAB R2024b Startup Accelerator.job => "
            r"C:\Program Files\MATLAB\R2024b\bin\win64\MATLABStartupAccelerator.exe "
            r"C:\Program Files\MATLAB\R2024bDESKTOP-TEST01\Admin.Sta"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.filename, "MATLABStartupAccelerator.exe")
        self.assertEqual(entry.arguments, r"C:\Program Files\MATLAB\R2024bDESKTOP-TEST01\Admin.Sta")

    def test_guid_named_job_with_installer_arguments(self):
        line = (
            r"Task: C:\WINDOWS\Tasks\{5E9C47D5-C2A3-4B5B-9646-23F9F5362F1A}.job => "
            r"C:\Program Files (x86)\Wizards of the Coast\MTGA\MTGALauncher\Updates\MTGAInstaller_1.0.95.exe"
            "\u03e5"
            r"/i C:\Users\alice\AppData\Local\Temp\MTGAinstall\MTGAInstaller.msi"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, r"c:\windows\tasks\{guid}.job")
        self.assertEqual(entry.filename, "MTGAInstaller_1.0.95.exe")
        self.assertTrue(entry.arguments.startswith("\u03e5/i C:\\Users\\"))

    def test_different_trailing_data_gives_different_entries(self):
        job = r"Task: C:\WINDOWS\Tasks\EPSON XP-235 Series Update {1FA5611D-389C-4414-B6FE-A8F27C24EF78}.job => "
        binary = r"C:\WINDOWS\system32\spool\DRIVERS\x64\3\E_YTSPFE.EXE"
        tail = r":/EXE:{1FA5611D-389C-4414-B6FE-A8F27C24EF78} /F:UpdateWORKGROUP\DESKTOP-TEST01$"
        self.assertNotEqual(
            extract_frst_scheduled_task_job(job + binary + tail),
            extract_frst_scheduled_task_job(job + binary + tail.replace("TEST01", "TEST02")),
        )

    def test_command_target_goes_into_arguments(self):
        line = (
            r"Task: C:\WINDOWS\Tasks\AcerDeviceInfoAgentServiceDelayStart.job => "
            r"sc start AcerDeviceInfoAgentService Changing Information Technology Inc "
            r"Delay start for Acer device info service"
        )
        entry = extract_frst_scheduled_task_job(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, r"c:\windows\tasks\acerdeviceinfoagentservicedelaystart.job")
        self.assertEqual(entry.filepath, "")
        self.assertTrue(entry.arguments.startswith("sc start AcerDeviceInfoAgentService"))
        self.assertIsNone(extract_any_frst_path(line))

    def test_empty_target_still_parses(self):
        entry = extract_frst_scheduled_task_job(r"Task: C:\Windows\Tasks\VoiceControlEngine.job =>")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, r"c:\windows\tasks\voicecontrolengine.job")
        self.assertEqual(entry.filepath, "")
        self.assertEqual(entry.arguments, "")

    def test_guid_form_with_job_suffix_is_left_to_guid_extractor(self):
        line = (
            r"Task: {162CDD36-726C-42E6-B340-A22BE2E35722} - System32\Tasks\Wise Care 365.job => "
            r"C:\Program Files (x86)\Wise\Wise Care 365\WiseTray.exe [8397208 2024-12-11] "
            r"(Lespeed Technology Co., Ltd -> WiseCleaner.com)"
        )
        self.assertIsNone(extract_frst_scheduled_task_job(line))
        entry = get_frst_entry(line)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.name, r"System32\Tasks\Wise Care 365.job")


class ScheduledTaskJobRuleMatchingTests(LogAnalyzerApiBaseTestCase):
    EPSON_TARGET = r"C:\WINDOWS\system32\spool\DRIVERS\x64\3\E_YTSYXE.EXE:/EXE:{X} /F:Update"
    EPSON_A = (
        r"Task: C:\WINDOWS\Tasks\EPSON L3210 Series Update {AF6E14DC-0890-4A39-8C42-9CB318E4BA46}.job => "
        + EPSON_TARGET
    )
    EPSON_B = (
        r"Task: C:\Windows\Tasks\EPSON L3210 Series Update {28F69C72-592D-4803-B8A5-54397702634D}.job => "
        + EPSON_TARGET
    )

    def _save_rule(self, line, status=ClassificationRule.STATUS_CLEAN):
        parsed = parse_rule_line(line, status, "test-suite")
        self.assertEqual(parsed["match_type"], ClassificationRule.MATCH_PARSED_ENTRY)
        ClassificationRule.objects.create(owner=self.user, **parsed)

    def test_rule_matches_the_same_task_on_another_machine(self):
        self._save_rule(self.EPSON_A)

        result = analyze_log_text(self.EPSON_B)["lines"][0]

        self.assertEqual(result["matcher"], "parsed_entry")
        self.assertEqual(result["dominant_status"], ClassificationRule.STATUS_CLEAN)
        self.assertEqual(result["css_class"], "status-c")
        self.assertEqual(result["highlights"], [])
        self.assertFalse(result["fallback_only"])

    def test_same_task_from_another_pc_only_matches_through_the_path(self):
        # The trailing data counts, so another PC name in it is another entry.
        self._save_rule(self.EPSON_A + r"WORKGROUP\DESKTOP-TEST01$")

        result = analyze_log_text(self.EPSON_A + r"WORKGROUP\DESKTOP-TEST02$")["lines"][0]

        self.assertEqual(result["matcher"], "filepath")
        self.assertTrue(result["fallback_only"])

    def test_other_job_with_same_binary_only_matches_through_the_path(self):
        self._save_rule(self.EPSON_A)

        other = r"Task: C:\Windows\Tasks\Something Else.job => " + self.EPSON_TARGET
        result = analyze_log_text(other)["lines"][0]

        self.assertEqual(result["matcher"], "filepath")
        self.assertTrue(result["fallback_only"])

    def test_copied_job_name_keeps_the_line_spelling_unless_masked(self):
        plain = r"Task: C:\WINDOWS\Tasks\CreateExplorerShellUnelevatedTask.job => C:\WINDOWS\explorer.exe"
        result = analyze_log_text(plain)["lines"][0]
        self.assertEqual(
            result["components"]["name"], r"C:\WINDOWS\Tasks\CreateExplorerShellUnelevatedTask.job"
        )

        masked = analyze_log_text(self.EPSON_A)["lines"][0]
        self.assertNotIn("name", masked["components"])


class ScheduledTaskCommandFormTests(SimpleTestCase):
    def test_command_line(self):
        with self.subTest('extracts_full_command_into_arguments'):
            entry = extract_frst_scheduled_task_command(COMMAND_LINE)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.entry_type, "scheduled_task_command")
            self.assertEqual(entry.clsid, "")
            self.assertEqual(entry.filepath, "")
            self.assertEqual(entry.filename, "")
            self.assertEqual(
                entry.name,
                r"System32\Tasks\AVAST Software\Gaming mode Task Scheduler recovery",
            )
            self.assertEqual(
                entry.arguments,
                r'schtasks.exe -> /Change /TN "\MicrosoftEdgeUpdateTaskMachineCore" /ENABLE',
            )
        with self.subTest('binary_extractor_does_not_match'):
            self.assertIsNone(extract_frst_scheduled_task(COMMAND_LINE))
        with self.subTest('get_frst_entry_returns_command_entry'):
            entry = get_frst_entry(COMMAND_LINE)
            self.assertIsNotNone(entry)
            self.assertEqual(entry.entry_type, "scheduled_task_command")
            self.assertEqual(entry.filepath, "")
        with self.subTest('extract_any_frst_path_returns_none'):
            self.assertIsNone(extract_any_frst_path(COMMAND_LINE))
