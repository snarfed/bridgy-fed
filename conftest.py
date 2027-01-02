"""Config for pytest and pytest-xdist (parallel test runner).

I run with:

cd ~/src/bridgy-fed/ && ve && fullpower pytest -n 5 --dist=worksteal --disable-warnings tests
"""
import os

from webutil import appengine_info

appengine_info.TESTING = True
appengine_info.LOCAL_SERVER = False

# Each worker needs its own datastore emulator
host, port = os.environ.get('DATASTORE_EMULATOR_HOST', 'localhost:8089').rsplit(':', 1)
worker = os.environ.get('PYTEST_XDIST_WORKER', 'gw0')
offset = int(worker[2:]) if worker.startswith('gw') else 0
os.environ['DATASTORE_EMULATOR_HOST'] = f'{host}:{int(port) + offset}'
