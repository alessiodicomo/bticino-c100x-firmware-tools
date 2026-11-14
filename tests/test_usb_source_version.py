"""USB updates from an older stock 1.5.x MAIN, accepted only on explicit request."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from classe100x import __main__ as cli
from classe100x.firmware import Payload, PreparedFirmware
from classe100x.source_profiles import USB_SOURCE_VERSIONS, parse_usb_source_version
from classe100x.updater import check_identity
from test_updater import SimulatedDevice, identity

V154, V158 = (1, 5, 4), (1, 5, 8)


def versioned(version, status=4):
    info = identity(status)
    info["firmware"] = tuple(str(part) for part in version)
    return info


class SourceMainDevice(SimulatedDevice):
    """Reports the source version until the main kernel is cleared, then the target."""

    def __init__(self, version=V154, recovery_version=V158):
        super().__init__(initial=versioned(version))
        self.version, self.recovery_version = version, recovery_version
        self.reboot_options = []

    def reboot_and_wait(self, status, **options):
        self.event("reboot-" + str(status))
        self.reboot_options.append((status, options))
        if "invalidate-main-kernel" in self.events and status == 1:
            self.version = self.recovery_version
        elif "commit-btweb_only.ext4.gz" in self.events:
            self.version = V158
        info = versioned(self.version, status)
        check_identity(info, status, **options)
        return info


class ParseTests(unittest.TestCase):
    def test_older_door_entry_versions_only(self):
        self.assertEqual(parse_usb_source_version("1.5.4"), V154)
        self.assertEqual(parse_usb_source_version(" 1.5.0 "), (1, 5, 0))
        for text in ("1.5.8", "1.5.9", "2.3.1", "1.7.19", "1.5", "1.5.x", ""):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_usb_source_version(text)

    def test_target_is_never_a_source(self):
        self.assertNotIn(V158, USB_SOURCE_VERSIONS)


class UsbSourceCliTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(contextlib.chdir(directory))
        old_umask = os.umask(0o077)
        self.addCleanup(os.umask, old_umask)
        self.prepared = PreparedFirmware(Path(directory), "synthetic", tuple(
            Payload(name, 100, "synthetic", 123) for name in (
                "btweb_only.ext4.gz", "btweb_only_recovery.ext4.gz", "uImage.zip",
            )
        ))
        self.prepare = self.enterContext(patch.object(cli, "prepare_firmware"))
        self.prepare.return_value.__enter__.return_value = self.prepared
        self.probe = self.enterContext(patch.object(cli, "ReadOnlyClient"))
        self.client = self.probe.return_value.__enter__.return_value
        self.client.inspect.return_value = versioned(V154)
        self.client.idle.return_value = True
        self.device = SourceMainDevice()
        self.network = self.enterContext(patch.object(cli, "NetworkDevice", return_value=self.device))
        self.usb = self.enterContext(patch.object(cli, "usb_session"))

    def invoke(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["classe100x", *argv]), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                status = cli.main()
            except SystemExit as exc:
                status = exc.code
        self.stderr = stderr.getvalue()
        return status, stdout.getvalue()

    def writes(self):
        return [e for e in self.device.events if e.startswith(("begin", "upload", "commit", "invalidate"))]

    def test_plan_rejects_older_source_without_the_option(self):
        status, _ = self.invoke("plan", "fixture.fwz")
        self.assertEqual(status, 1)
        self.assertIn("received (1, 5, 4)", self.stderr)
        self.network.assert_not_called()

    def test_plan_accepts_the_explicit_source_and_stays_read_only(self):
        status, output = self.invoke("plan", "fixture.fwz", "--source-version", "1.5.4")
        self.assertEqual(status, 0, self.stderr)
        result = json.loads(output)
        self.assertFalse(result["device_writes"])
        self.assertEqual(result["source_firmware"], "1.5.4")
        self.assertIn("no recorded hardware acceptance", self.stderr)
        self.network.assert_not_called()

    def test_plan_with_a_different_source_still_rejects(self):
        self.client.inspect.return_value = versioned((1, 5, 5))
        status, _ = self.invoke("plan", "fixture.fwz", "--source-version", "1.5.4")
        self.assertEqual(status, 1)
        self.assertIn("one of 1.5.4", self.stderr)

    def test_flash_accepts_source_only_before_recovery(self):
        status, _ = self.invoke("flash", "fixture.fwz", "--source-version", "1.5.4")
        self.assertEqual(status, 0, self.stderr)
        sources = frozenset({V154})
        self.assertEqual(self.device.reboot_options,
                         [(4, {"source_versions": sources}), (1, {}), (4, {})])
        events = self.device.events
        self.assertLess(events.index("begin-recovery"), events.index("invalidate-main-kernel"))
        self.assertLess(events.index("invalidate-main-kernel"), events.index("begin-main"))

    def test_flash_stops_if_recovery_does_not_report_the_target(self):
        self.device.recovery_version = V154
        status, _ = self.invoke("flash", "fixture.fwz", "--source-version", "1.5.4")
        self.assertEqual(status, 1)
        self.assertNotIn("begin-main", self.device.events)

    def test_flash_without_option_writes_nothing_on_older_source(self):
        status, _ = self.invoke("flash", "fixture.fwz")
        self.assertEqual(status, 1)
        self.assertEqual(self.writes(), [])

    def test_option_is_usb_only(self):
        status, _ = self.invoke("plan", "fixture.fwz", "--transport", "ssh", "--source-version", "1.5.4")
        self.assertEqual(status, 1)
        self.assertIn("--source-version applies to USB", self.stderr)
        self.usb.assert_not_called()

    def test_invalid_option_value_is_an_argument_error(self):
        status, _ = self.invoke("flash", "fixture.fwz", "--source-version", "1.5.8")
        self.assertEqual(status, 2)
        self.assertIn("Unsupported USB source firmware", self.stderr)
        self.usb.assert_not_called()

    def test_identify_is_read_only_and_accepts_any_version(self):
        status, output = self.invoke("identify")
        self.assertEqual(status, 0, self.stderr)
        result = json.loads(output)
        self.assertEqual(result["firmware"], ["1", "5", "4"])
        self.assertTrue(result["worker_idle"])
        self.assertFalse(result["device_writes"])
        self.usb.assert_called_once()
        self.network.assert_not_called()
        self.prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
