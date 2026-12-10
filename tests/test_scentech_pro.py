"""Scentech Pro DP 23 regression tests from the Low–Middle–Low capture."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from tests.offline import MODULES


PROTOCOL = MODULES.protocol_ble
GW = MODULES.const.DeviceType.SCENT_MARKETING_GW
NAME = "Scentech Pro"

# Reassembled DP 23 commands from the Dec 10 capture, with matching
# notifications. The fixture contains no addresses or login traffic.
LOW_TO_MIDDLE = (
    bytes.fromhex("ff010017af001601010002be0800150002c1090016000101008001012c"),
    bytes.fromhex("ff010017af001601010002c10900160002be080015000201008001012c"),
)
MIDDLE_TO_LOW = (
    bytes.fromhex("ff010017af001601010002be0800150001c1090016000201008001012c"),
    bytes.fromhex("ff010017af001601010002c10900160001be080015000101008001012c"),
)


def report(frame):
    return b"\x00\x01" + frame[2:]


class ScentechProProtocolTests(unittest.TestCase):
    def test_builds_captured_frames_in_both_directions(self):
        protocol = PROTOCOL.get_protocol(GW, name=NAME)
        for before, level, expected in (
            (MIDDLE_TO_LOW[-1], 2, LOW_TO_MIDDLE),
            (LOW_TO_MIDDLE[-1], 1, MIDDLE_TO_LOW),
        ):
            schedule = protocol.parse_frame(report(before))["scentech_schedule"]
            frames = tuple(protocol.build_level_write(block) for block in schedule.with_level(level))
            self.assertEqual(frames, expected)

    def test_schedule_flags_and_times_can_change(self):
        frame = bytearray(MIDDLE_TO_LOW[-1])
        frame[11:16] = bytes.fromhex("3d070b1317")
        frame[17:22] = bytes.fromhex("fe0b0c1618")
        protocol = PROTOCOL.get_protocol(GW, name=NAME)
        schedule = protocol.parse_frame(report(frame))["scentech_schedule"]
        transition, committed = schedule.with_level(2)
        self.assertEqual(transition.tasks, (bytes.fromhex("fe0b0c161802"), schedule.tasks[0]))
        self.assertEqual(committed.tasks, (bytes.fromhex("3d070b131702"), bytes.fromhex("fe0b0c161802")))
        self.assertEqual(committed.trailer, schedule.trailer)

    def test_fragment_gaps_and_truncated_blocks_are_rejected(self):
        protocol = PROTOCOL.get_protocol(GW, name=NAME)
        frame = report(LOW_TO_MIDDLE[-1])
        first, second = protocol.chunk_for_transport(frame, nonce=0xF6)
        for bad_chunk in (b"\xf6\x03" + second[2:], b"\xf7" + second[1:]):
            self.assertEqual(protocol.parse_notification(first), {})
            self.assertEqual(protocol.parse_notification(bad_chunk), {})
            self.assertEqual(protocol.parse_notification(second), {})
        self.assertIsNone(protocol.parse_frame(frame[:-1])["scentech_schedule"])
        self.assertEqual(protocol.parse_notification(first), {})
        self.assertEqual(protocol.parse_notification(second)["scentech_schedule"].level, 2)


class ScentechProDeviceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.device = MODULES.device.ScentDiffuserDevice(
            ble_address="02:00:00:00:00:01", ble_name=NAME, device_type=GW,
        )
        self.device._ble_connect = AsyncMock(return_value=True)
        self.device._teardown_ble_client = AsyncMock()
        self.device._schedule_disconnect = lambda: None
        self._nonce = 0xA0

    def feed(self, frame):
        self._nonce += 1
        for chunk in self.device._protocol.chunk_for_transport(report(frame), nonce=self._nonce):
            self.device._on_ble_notification(0, bytearray(chunk))

    def mock_device(self, answers):
        reports = iter(answers)

        async def send(frame):
            answer = next(reports)
            if answer is not None:
                self.feed(answer)
            return True

        self.device._send_ble_frame = AsyncMock(side_effect=send)

    def sent(self):
        return [call.args[0] for call in self.device._send_ble_frame.await_args_list]

    async def test_select_round_trip_confirms_both_tasks(self):
        hass = SimpleNamespace(data={MODULES.const.DOMAIN: {"entry": self.device}})
        entry = SimpleNamespace(entry_id="entry")
        entities = []
        await MODULES.select.async_setup_entry(hass, entry, entities.extend)
        (entity,) = entities
        self.assertEqual(entity._attr_options, ["Low", "Middle"])
        self.feed(MIDDLE_TO_LOW[-1])
        self.assertEqual(entity.current_option, "Low")
        self.mock_device((MIDDLE_TO_LOW[-1], *LOW_TO_MIDDLE, LOW_TO_MIDDLE[-1],
                          LOW_TO_MIDDLE[-1], *MIDDLE_TO_LOW, MIDDLE_TO_LOW[-1]))
        await entity.async_select_option("Middle")
        self.assertEqual(entity.current_option, "Middle")
        await entity.async_select_option("Low")
        self.assertEqual(entity.current_option, "Low")
        self.assertEqual(self.sent(), [b"\x00", *LOW_TO_MIDDLE, b"\x00",
                                      b"\x00", *MIDDLE_TO_LOW, b"\x00"])

    async def test_stale_cache_is_never_used_for_a_write(self):
        self.feed(MIDDLE_TO_LOW[-1])
        self.mock_device([None])
        with patch.object(MODULES.device, "SCENTECH_PRO_REPLY_TIMEOUT", 0.01):
            self.assertFalse(await self.device.set_intensity(2))
        self.assertEqual(self.sent(), [b"\x00"])
        self.assertIsNone(self.device.state.intensity)

    async def test_bad_transition_does_not_send_commit(self):
        self.mock_device([MIDDLE_TO_LOW[-1], MIDDLE_TO_LOW[-1]])
        self.assertFalse(await self.device.set_intensity(2))
        self.assertEqual(self.sent(), [b"\x00", LOW_TO_MIDDLE[0]])
        self.assertIsNone(self.device.state.intensity)

    async def test_echoes_do_not_replace_final_readback(self):
        self.mock_device([MIDDLE_TO_LOW[-1], *LOW_TO_MIDDLE, MIDDLE_TO_LOW[-1]])
        self.assertFalse(await self.device.set_intensity(2))
        self.assertEqual(self.sent(), [b"\x00", *LOW_TO_MIDDLE, b"\x00"])
        self.assertEqual(self.device.state.intensity, 1)
        self.assertEqual(
            self.device.state.scentech_schedule,
            self.device._protocol.parse_frame(report(MIDDLE_TO_LOW[-1]))["scentech_schedule"],
        )

    async def test_generic_schedule_service_cannot_replace_dp23(self):
        self.mock_device([])
        self.assertFalse(await self.device.set_schedule(0x7F, 0, 0, 23, 59, 10, 120))
        self.assertEqual(self.sent(), [])
