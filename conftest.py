"""Keep the temporary folders of pytest in the project. Give the credential store of the test process.

pytest makes --basetemp without its parent folder. .local_assets/ is gitignored, so a new clone has no such folder.
Make the parent folder before the first test, also when pytest starts in another folder.

maya-auth gives one store and one preload to each process. The fixture ``credentials_store`` makes the fake store
one time and preloads each secret of the test configuration, as ``main`` does at the start of the service.
"""
from pathlib import Path

import pytest
from fakes import FAKE_SECRETS, settings
from maya_auth import CredentialStore, CredentialStoreFactory

from gustaw_security_scanner import cli

BASETEMP: Path = Path(__file__).resolve().parent / ".local_assets" / "pytest"


def pytest_configure(config: pytest.Config) -> None:
    # A --basetemp on the command line has priority.
    if config.option.basetemp:
        return
    BASETEMP.parent.mkdir(parents=True, exist_ok=True)
    config.option.basetemp = str(BASETEMP)


@pytest.fixture(scope="session")
def credentials_store() -> CredentialStore:
    made = CredentialStoreFactory.fake(secrets=FAKE_SECRETS)
    cli.preload(made, settings().credentials)
    return made
