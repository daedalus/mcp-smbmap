from unittest.mock import MagicMock, patch


class TestSMBMapClient:
    def test_client_init(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.hosts == {}
        assert client.recursive is False
        assert client.dir_only is False
        assert client.pattern is None
        assert client.verbose is True

    def test_is_ntlm_valid_hash(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert (
            client.is_ntlm(
                "aad3b435b51404eeaad3b435b51404ee:da76f2c4c96028b7a6111aef4a50a94d"
            )
            is True
        )

    def test_is_ntlm_password(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.is_ntlm("password123") is False

    def test_is_ntlm_invalid_format(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.is_ntlm("aad3b435b51404ee") is False

    def test_is_ntlm_empty(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.is_ntlm("") is False

    def test_is_ntlm_invalid_length(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.is_ntlm("abcd1234:abcd1234") is False

    def test_is_ntlm_partial_hash(self):
        from mcp_smbmap.client import SMBMapClient

        client = SMBMapClient()
        assert client.is_ntlm("aad3b435b51404ee:da76f2c4c96028b7") is False

    @patch("mcp_smbmap.client.login")
    @patch("mcp_smbmap.client.init_host")
    def test_connect_success(self, mock_init_host, mock_login):
        from mcp_smbmap.client import SMBMapClient

        mock_init_host.return_value = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "admin",
            "passwd": "password",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "smbconn": [],
            "kdc": "",
        }
        mock_login.return_value = MagicMock()

        client = SMBMapClient()
        result = client.connect("192.168.1.100", "admin", "password")

        assert result is True
        assert "192.168.1.100" in client.hosts

    @patch("mcp_smbmap.client.login")
    @patch("mcp_smbmap.client.init_host")
    def test_connect_failure(self, mock_init_host, mock_login):
        from mcp_smbmap.client import SMBMapClient

        mock_init_host.return_value = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "admin",
            "passwd": "wrong",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "smbconn": [],
            "kdc": "",
        }
        mock_login.return_value = False

        client = SMBMapClient()
        result = client.connect("192.168.1.100", "admin", "wrong")

        assert result is False


class TestEdgeCases:
    def test_list_shares_not_connected(self, client):
        result = client.list_shares()
        assert result == []

    def test_list_path_not_connected(self, client):
        result = client.list_path("192.168.1.100", "C$")
        assert result == []

    def test_get_version_not_connected(self, client):
        result = client.get_version("192.168.1.100")
        assert result is None

    def test_check_signing_not_connected(self, client):
        result = client.check_signing("192.168.1.100")
        assert result is None

    def test_exec_command_not_connected(self, client):
        result = client.exec_command("192.168.1.100", "ipconfig")
        assert "error" in result

    def test_download_file_not_connected(self, client):
        result = client.download_file("192.168.1.100", "C$\\test.txt")
        assert "error" in result

    def test_upload_file_not_connected(self, client):
        result = client.upload_file("192.168.1.100", "/tmp/test.txt", "C$\\test.txt")
        assert "error" in result

    def test_delete_file_not_connected(self, client):
        result = client.delete_file("192.168.1.100", "C$\\test.txt")
        assert "error" in result

    def test_check_admin_not_connected(self, client):
        result = client.check_admin("192.168.1.100")
        assert result == {"is_admin": False, "host": "192.168.1.100"}

    def test_list_drives_not_connected(self, client):
        result = client.list_drives("192.168.1.100")
        assert result == {"local": [], "network": []}

    @patch("mcp_smbmap.client.login")
    @patch("mcp_smbmap.client.init_host")
    def test_connect_null_session(self, mock_init_host, mock_login, client):
        mock_init_host.return_value = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "",
            "passwd": "",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "smbconn": [],
            "kdc": "",
        }
        mock_login.return_value = MagicMock()

        result = client.connect("192.168.1.100", "", "")
        assert result is True

    @patch("mcp_smbmap.client.login")
    @patch("mcp_smbmap.client.init_host")
    def test_connect_invalid_credentials(self, mock_init_host, mock_login, client):
        mock_init_host.return_value = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "admin",
            "passwd": "wrong",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "smbconn": [],
            "kdc": "",
        }
        mock_login.return_value = False

        result = client.connect("192.168.1.100", "admin", "wrong")
        assert result is False

    @patch("mcp_smbmap.client.login_kerberos")
    @patch("mcp_smbmap.client.init_host")
    def test_connect_kerberos(self, mock_init_host, mock_login_kerberos, client):
        mock_init_host.return_value = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "admin",
            "passwd": "password",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "smbconn": [],
            "kdc": "192.168.1.1",
        }
        mock_login_kerberos.return_value = MagicMock()

        result = client.connect(
            "192.168.1.100", "admin", "password", kerberos=True, dc_ip="192.168.1.1"
        )
        assert result is True

    @patch("mcp_smbmap.client.SMBConnection")
    def test_check_signing_disabled(self, mock_smb_conn, client):
        mock_conn = MagicMock()
        mock_smb_conn.return_value = mock_conn
        mock_conn.isSigningRequired.return_value = False

        from mcp_smbmap.client import check_signing

        result = check_signing(mock_conn, "192.168.1.100")
        assert result["signing_status"] == "signing disabled"

    @patch("mcp_smbmap.client.SMBConnection")
    def test_check_signing_required(self, mock_smb_conn, client):
        mock_conn = MagicMock()
        mock_smb_conn.return_value = mock_conn
        mock_conn.isSigningRequired.return_value = True
        mock_conn.signSMB.side_effect = Exception("Signing required")

        from mcp_smbmap.client import check_signing

        result = check_signing(mock_conn, "192.168.1.100")
        assert result["signing_status"] == "signing required"

    def test_upload_file_src_not_exists(self, client):
        client.hosts["192.168.1.100"] = {
            "smbconn": [MagicMock()],
            "passwd": "password",
            "user": "admin",
        }
        result = client.upload_file(
            "192.168.1.100", "/nonexistent/file.txt", "C$\\test.txt"
        )
        assert "error" in result

    def test_disconnect_nonexistent_host(self, client):
        result = client.disconnect("192.168.1.100")
        assert result is None

    def test_disconnect(self, client):
        client.hosts["192.168.1.100"] = {"smbconn": [MagicMock()]}
        client.disconnect("192.168.1.100")
        assert "192.168.1.100" not in client.hosts


class TestPathify:
    def test_pathify_empty(self):
        from mcp_smbmap.client import pathify

        assert pathify("") == "\\"
        assert pathify(None) == "\\"

    def test_pathify_normal(self):
        from mcp_smbmap.client import pathify

        assert pathify("test") == "test"
        assert pathify("test/path") == "test\\path"
        assert pathify("test\\path") == "test\\path"


class TestInitHost:
    def test_init_host_with_valid_ip(self):
        from mcp_smbmap.client import init_host

        host_args = {
            "ip": "192.168.1.100",
            "port": 445,
            "user": "admin",
            "passwd": "password",
            "domain": "WORKGROUP",
            "lmhash": "",
            "nthash": "",
            "kdc_host": "",
        }
        result = init_host(host_args)
        assert result["ip"] == "192.168.1.100"
        assert result["port"] == 445
        assert result["user"] == "admin"


class TestGetShares:
    def test_get_shares_excludes_ipc(self):
        from mcp_smbmap.client import get_shares

        mock_smbconn = MagicMock()
        mock_smbconn.getDialect.return_value = "SMB3"
        mock_smbconn.listShares.return_value = [
            {"shi1_netname": "C$", "shi1_remark": "Default share"},
            {"shi1_netname": "IPC$", "shi1_remark": "Remote IPC"},
        ]
        mock_smbconn.connectTree.return_value = 1

        share_args = {
            "smbconn": mock_smbconn,
            "host": "192.168.1.100",
            "write_check": False,
            "exclude": ["IPC$"],
        }
        result = get_shares(share_args)

        assert "192.168.1.100" in result
        assert "C" in result["192.168.1.100"]
