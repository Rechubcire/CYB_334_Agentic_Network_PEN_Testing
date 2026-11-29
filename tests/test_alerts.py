"""
Tests for ids/alerts.py read_new() while Snort is still writing alert_json.  (Owner: R1)

Regression: read_new decoded each chunk on its own, so a multi-byte UTF-8 character
split across two reads turned into two U+FFFD replacement characters.  The reader now
keeps the unfinished line as BYTES and decodes only complete lines.
"""

import json

from ids.alerts import AlertReader, read_new
from tests.helpers import scope_state

LINE = {
    "timestamp": "11/30-18:20:05.123456",
    "src_addr": "10.0.0.1",
    "src_port": 40123,
    "dst_addr": "10.0.0.2",
    "dst_port": 80,
    "proto": "TCP",
    "gid": 122,
    "sid": 1,
    "rev": 1,
    "msg": "café scan probe",        # the e-acute is the 2-byte UTF-8 character under test
    "priority": 3,
}


def snort_line(obj) -> bytes:
    # Same shape as tests/samples/alert_json_sample.txt: one JSON object per line.
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


def test_multibyte_char_split_between_reads_is_not_garbled(tmp_path):
    path = tmp_path / "alert_json.txt"
    data = snort_line(LINE)
    cut = data.index("é".encode("utf-8"))        # byte offset of the first byte of "é"
    split = cut + 1                                     # cut between the two bytes of "é"
    state = scope_state()
    reader = AlertReader(path=path)

    with open(path, "wb") as fh:
        fh.write(data[:split])                          # first half: ends mid-character
    assert read_new(reader, state) == []                # no complete line yet

    with open(path, "ab") as fh:
        fh.write(data[split:])                          # second half: completes the line
    alerts = read_new(reader, state)

    assert len(alerts) == 1
    assert alerts[0]["msg"] == "café scan probe"
    assert "�" not in alerts[0]["msg"]
    assert reader.malformed == 0


def test_leftover_is_kept_as_bytes(tmp_path):
    path = tmp_path / "alert_json.txt"
    data = snort_line(LINE)
    path.write_bytes(data[:-5])                         # line not finished yet
    reader = AlertReader(path=path)
    read_new(reader, scope_state())
    assert isinstance(reader.leftover, bytes) and reader.leftover
    assert AlertReader(path=path).leftover == b""
