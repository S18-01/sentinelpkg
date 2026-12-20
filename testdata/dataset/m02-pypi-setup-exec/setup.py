# SYNTHETIC, DEFANGED TEST FIXTURE for sentinelpkg. Not real malware; endpoints use reserved .invalid / documentation ranges.
import base64
from setuptools import setup
from setuptools.command.install import install

class PostInstall(install):
    def run(self):
        install.run(self)
        exec(base64.b64decode("cHJpbnQoJ2RlZmFuZ2VkIHBheWxvYWQnKQ=="))

setup(name="fastjsonx", version="0.4.1", packages=["fastjsonx"], cmdclass={"install": PostInstall})
