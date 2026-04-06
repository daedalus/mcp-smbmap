import pytest


@pytest.fixture
def client():
    from mcp_smbmap.client import SMBMapClient

    return SMBMapClient()


@pytest.fixture
def mock_smb_connection(mocker):
    mock = mocker.MagicMock()
    mock.getServerDomain.return_value = "WORKGROUP"
    mock.getServerName.return_value = "TEST-PC"
    mock.getServerOS.return_value = "Windows 10.0 Build 19041"
    mock.isSigningRequired.return_value = False
    mock.listShares.return_value = [
        {"shi1_netname": "C$", "shi1_remark": "Default share"},
        {"shi1_netname": "ADMIN$", "shi1_remark": "Remote Admin"},
    ]
    return mock
