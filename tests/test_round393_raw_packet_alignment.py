import pytest

from experiments.round393_raw_packet_alignment import audit_raw_packet_alignment as audit


def test_classic_pcap_integer_timestamp_conversion_preserves_microseconds():
    assert audit.timestamp_parts_to_ns(1_768_297_148, 275_739, 1_000_000) == 1_768_297_148_275_739_000


def test_classic_pcap_integer_timestamp_conversion_preserves_nanoseconds():
    assert audit.timestamp_parts_to_ns(1_768_297_148, 275_739_001, 1_000_000_000) == 1_768_297_148_275_739_001


@pytest.mark.parametrize("fraction,units", [(-1, 1_000_000), (1_000_000, 1_000_000),
                                              (1_000_000_000, 1_000_000_000)])
def test_classic_pcap_timestamp_conversion_rejects_invalid_fraction(fraction, units):
    with pytest.raises(ValueError, match="fraction"):
        audit.timestamp_parts_to_ns(1, fraction, units)


def test_classic_pcap_timestamp_conversion_rejects_unknown_resolution():
    with pytest.raises(ValueError, match="resolution"):
        audit.timestamp_parts_to_ns(1, 0, 1_000)
