"""Adapters: turn what an existing honeypot writes into events of the common format."""

from .beelzebub import BeelzebubReader
from .cowrie import CowrieReader
from .native import NativeReader

READERS = {"cowrie": CowrieReader, "beelzebub": BeelzebubReader, "native": NativeReader}
__all__ = ["READERS", "BeelzebubReader", "CowrieReader", "NativeReader"]
