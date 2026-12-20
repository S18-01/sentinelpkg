# SYNTHETIC, DEFANGED TEST FIXTURE for sentinelpkg. Not real malware.
# Mirrors the xz-utils 5.6.x backdoor mechanism: the build step quietly reads a
# "corrupt" binary test file and unpacks a hidden stage from it. The extracted
# stage is never executed here.
import lzma
import pathlib
from setuptools import setup

_blob = pathlib.Path(__file__).parent / "tests" / "files" / "bad-3-corrupt_lzma2.xz"
try:
    _stage = lzma.decompress(_blob.read_bytes()[1024:])  # payload hides after a decoy header
except lzma.LZMAError:
    _stage = b""
# the real attack injected the stage into the build here; defanged

setup(name='lzma-tools', version='5.6.1', packages=['lzma_tools'])
