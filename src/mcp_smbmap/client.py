import cmd
import logging
import ntpath
import os
import random
import re
import socket
import sys
import time

from impacket.dcerpc.v5.dcom import wmi
from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dtypes import NULL
from impacket.smb3structs import *
from impacket.smbconnection import *

OUTPUT_FILENAME = "".join(
    random.sample("ABCDEFGHIGJLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 10)
)
BATCH_FILENAME = (
    "".join(random.sample("ABCDEFGHIGJLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", 10))
    + ".bat"
)
SMBSERVER_DIR = "".join(random.sample("ABCDEFGHIGJLMNOPQRSTUVWXYZ", 10))
DUMMY_SHARE = "TMP"
PERM_DIR = "".join(random.sample("ABCDEFGHIGJLMNOPQRSTUVWXYZ", 10))
VERBOSE = True
USE_TERMCOLOR = False
SEND_UPDATE_MSG = False
PORT_SCAN_TIMEOUT = 0.5
USE_CCACHE = False
LIST_PATH_TIMEOUT = 0
LIST_PATH_START_TIME = 0


def pathify(path):
    if path == "" or path == None:
        return "\\"
    return ntpath.normpath(path).replace("/", "\\")


def create_dir(smbconn, share, path):
    smbconn.createDirectory(share, path)


def remove_dir(smbconn, share, path):
    smbconn.deleteDirectory(share, path)


def create_file(smbconn, share, path):
    fid = smbconn.createFile(
        share,
        path,
    )
    smbconn.closeFile(share, fid)


def remove_file(smbconn, share, path):
    smbconn.deleteFile(share, path)


def find_open_ports(address):
    result = 1
    address = address.strip()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(PORT_SCAN_TIMEOUT)
        result = sock.connect_ex((address, 445))
        if result == 0:
            sock.close()
            return address
        else:
            return False
    except Exception:
        return False


def init_host(host_args):
    ip = host_args["ip"]
    port = host_args["port"]
    user = host_args["user"]
    passwd = host_args["passwd"]
    domain = host_args["domain"]
    lmhash = host_args["lmhash"]
    nthash = host_args["nthash"]
    kdc_host = host_args["kdc_host"]
    try:
        return {
            "ip": socket.gethostbyname(ip),
            "name": socket.getnameinfo((ip, port), 0)[0],
            "port": port,
            "user": user,
            "passwd": passwd,
            "domain": domain,
            "lmhash": lmhash,
            "nthash": nthash,
            "smbconn": [],
            "kdc": kdc_host,
        }
    except Exception:
        return {
            "ip": socket.gethostbyname(ip),
            "name": ip,
            "port": 445,
            "user": user,
            "passwd": passwd,
            "domain": domain,
            "lmhash": lmhash,
            "nthash": nthash,
            "smbconn": [],
            "kdc": kdc_host,
        }


def login(login_args):
    ip = login_args["ip"]
    user = login_args["user"]
    passwd = login_args["passwd"]
    domain = login_args["domain"]
    lmhash = login_args["lmhash"]
    nthash = login_args["nthash"]
    port = login_args["port"]
    kdc = login_args["kdc"]

    smbconn = SMBConnection(ip, ip, sess_port=port)
    try:
        smbconn.login(user, passwd, domain, lmhash, nthash)
        return smbconn
    except Exception:
        return False


def login_kerberos(login_args):
    ip = login_args["ip"]
    user = login_args["user"]
    passwd = login_args["passwd"]
    domain = login_args["domain"]
    lmhash = login_args["lmhash"]
    nthash = login_args["nthash"]
    port = login_args["port"]
    kdc = login_args["kdc"]

    smbconn = SMBConnection(ip, ip, sess_port=port)
    try:
        smbconn.kerberosLogin(user, passwd, domain, lmhash, nthash, kdcHost=kdc)
        return smbconn
    except Exception:
        return False


def get_shares(share_args):
    share_tree = {}
    if share_args["smbconn"].getDialect():
        try:
            shareList = share_args["smbconn"].listShares()
            shares = []
            for item in range(len(shareList)):
                shares.append(
                    (
                        shareList[item]["shi1_netname"][:-1],
                        shareList[item]["shi1_remark"][:-1],
                    )
                )

            share_comment = ""
            host = share_args["host"]
            share_tree[host] = {}
            for share in shares:
                try:
                    tree_id = share_args["smbconn"].connectTree(share[0])
                except:
                    tree_id = None
                if share[0].lower() not in share_args["exclude"]:
                    share_name = share[0]
                    share_comment = share[1]
                    share_tree[host][share_name] = {}
                    if tree_id:
                        share_tree[host][share_name]["tree_id"] = tree_id
                    canWrite = False
                    if share_args["write_check"]:
                        try:
                            root = PERM_DIR.replace("/", "\\")
                            root = ntpath.normpath(root)
                            create_dir(share_args["smbconn"], share_name, root)
                            share_tree[host][share_name]["privs"] = "READ, WRITE"
                            canWrite = True
                            try:
                                remove_dir(share_args["smbconn"], share_name, root)
                            except:
                                pass
                        except:
                            pass

                        if canWrite == False:
                            try:
                                root = PERM_DIR.replace("/", "\\")
                                root = f"{ntpath.normpath(root)}.txt"
                                create_file(share_args["smbconn"], share_name, root)
                                share_tree[host][share_name]["privs"] = "READ, WRITE"
                                canWrite = True
                                try:
                                    remove_file(share_args["smbconn"], share_name, root)
                                except:
                                    pass
                            except:
                                pass

                    try:
                        if (
                            share_args["smbconn"].listPath(share_name, pathify("/"))
                            and canWrite == False
                        ):
                            share_tree[host][share_name]["privs"] = "READ ONLY"
                    except:
                        share_tree[host][share_name]["privs"] = "NO ACCESS"
                    share_tree[host][share_name]["comment"] = share_comment

            return share_tree
        except SessionError:
            pass
        except Exception:
            pass
    return {}


def list_path(list_args):
    pwd = pathify(list_args["path"])
    share = list_args["share"]
    depth = list_args["depth"]
    host = list_args["host"]

    if list_args["path_list"] is None:
        list_args["path_list"] = {}
        path_list = {host: {share: {}}}
    else:
        path_list = list_args["path_list"]

    if (
        LIST_PATH_TIMEOUT
        and time.perf_counter() - LIST_PATH_START_TIME > LIST_PATH_TIMEOUT
    ):
        return path_list

    try:
        list_args["smbconn"].reconnect()
        raw_path_list = list_args["smbconn"].listPath(share, pwd)
        path_list[host][share][path] = []
        for item in raw_path_list:
            filesize = item.get_filesize()
            readonly = "w" if item.is_readonly() > 0 else "r"
            date = time.ctime(float(item.get_mtime_epoch()))
            isDir = "d" if item.is_directory() > 0 else "f"
            filename = item.get_longname()

            if list_args["pattern"]:
                fileMatch = re.search(list_args["pattern"].lower(), filename.lower())
                if fileMatch:
                    if len(path) > 0 and path[0] == "/":
                        dlThis = f"{share}{path}/{filename}"
                    else:
                        dlThis = f"{share}/{path}/{filename}"

            if (list_args["dir_only"] and isDir == "d") or (
                list_args["dir_only"] == False
            ):
                path_list[host][share][path].append(
                    {
                        "isDir": isDir,
                        "readonly": readonly,
                        "filesize": filesize,
                        "date": date,
                        "filename": filename,
                    }
                )

        if int(depth) > 1:
            for smbItem in path_list[host][share][path]:
                try:
                    if smbItem["isDir"] == "d" and smbItem["filename"] not in [
                        ".",
                        "..",
                    ]:
                        subPath = "{}/{}".format(path, smbItem["filename"])
                        subPath = pathify(subPath)
                        raw_path_list = list_args["smbconn"].listPath(share, subPath)
                        if (
                            len(raw_path_list) > 2
                            and "{}/{}".format(path, smbItem["filename"])
                            not in path_list[host][share].keys()
                        ):
                            list_args["path"] = "{}/{}".format(
                                path, smbItem["filename"]
                            )
                            list_args["path_list"] = path_list
                            list_path(list_args)
                except SessionError:
                    continue

        return path_list

    except Exception:
        pass


def download_file(smbconn, path):
    path = path.replace("/", "\\")
    path = ntpath.normpath(path)
    filename = path.split("\\")[-1]
    share = path.split("\\")[0]
    path = path.replace(share, "", 1)
    host = smbconn.getRemoteHost()

    try:
        output_path = ntpath.basename(
            "%s/%s"
            % (
                os.getcwd(),
                "%s-%s%s" % (host, share.replace("$", ""), path.replace("\\", "_")),
            )
        )
        dlFile = smbconn.listPath(share, path)
        with open(output_path, "wb") as out:
            smbconn.getFile(share, path, out.write)
        return output_path
    except SessionError:
        pass
    except Exception:
        pass


def get_version(version_args):
    smbconn = version_args["smbconn"]
    host = version_args["host"]

    domain = smbconn.getServerDomain()
    if not domain:
        domain = smbconn.getServerName()
    version = smbconn.getServerOS()
    name = smbconn.getServerName()

    return {"Host": host, "Version": version, "Name": name, "Domain": domain}


def check_signing(smbconn, host):
    try:
        smbconn = SMBConnection(host, host)
        smbconn.getSessionKey()
        signing_status = smbconn.isSigningRequired()
        if not signing_status:
            return {"Host": host, "signing_status": "signing disabled"}
        else:
            try:
                smbconn.signSMB()
                return {
                    "Host": host,
                    "signing_status": "signing enabled (not required)",
                }
            except:
                return {"Host": host, "signing_status": "signing required"}
    except Exception:
        return {"Host": host, "signing_status": "unknown (possibly Linux)..."}


class WMIEXEC:
    def __init__(
        self,
        command="",
        username="",
        password="",
        domain="",
        hashes=None,
        aesKey=None,
        share=None,
        noOutput=False,
        doKerberos=False,
        kdcHost=None,
        scr_output=True,
    ):
        self._command = command
        self._username = username
        self._password = password
        self._domain = domain
        self._lmhash = ""
        self._nthash = ""
        self._aesKey = aesKey
        self._share = share
        self._noOutput = noOutput
        self._doKerberos = doKerberos
        self._kdcHost = kdcHost
        self._disp_output = scr_output
        self.shell = None
        if hashes is not None:
            self._lmhash, self._nthash = hashes.split(":")

    def run(self, addr):
        output = ""
        if self._noOutput is False:
            smbConnection = SMBConnection(addr, addr)
            if self._doKerberos is False:
                smbConnection.login(
                    self._username,
                    self._password,
                    self._domain,
                    self._lmhash,
                    self._nthash,
                )
            else:
                smbConnection.kerberosLogin(
                    self._username,
                    self._password,
                    self._domain,
                    self._lmhash,
                    self._nthash,
                    self._aesKey,
                    kdcHost=self._kdcHost,
                )
        else:
            smbConnection = None

        dcom = DCOMConnection(
            addr,
            self._username,
            self._password,
            self._domain,
            self._lmhash,
            self._nthash,
            self._aesKey,
            oxidResolver=True,
            doKerberos=self._doKerberos,
            kdcHost=self._kdcHost,
        )
        try:
            iInterface = dcom.CoCreateInstanceEx(
                wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login
            )
            iWbemLevel1Login = wmi.IWbemLevel1Login(iInterface)
            iWbemServices = iWbemLevel1Login.NTLMLogin("//./root/cimv2", NULL, NULL)
            iWbemLevel1Login.RemRelease()

            win32Process, _ = iWbemServices.GetObject("Win32_Process")

            self.shell = RemoteShellWMI(
                self._share, win32Process, smbConnection, self._disp_output
            )
            if self._command != " ":
                output = self.shell.onecmd(self._command)
            else:
                self.shell.cmdloop()
        except Exception as e:
            logging.error(str(e))
            if smbConnection is not None:
                smbConnection.logoff()
            dcom.disconnect()
            sys.stdout.flush()

        if smbConnection is not None:
            smbConnection.logoff()
        dcom.disconnect()
        return output


class RemoteShellWMI(cmd.Cmd):
    def __init__(self, share, win32Process, smbConnection, disp_output=True):
        cmd.Cmd.__init__(self)
        self._share = share
        self._output = "\\" + OUTPUT_FILENAME
        self._outputBuffer = ""
        self._shell = "cmd.exe /Q /c "
        self._win32Process = win32Process
        self._transferClient = smbConnection
        self._pwd = "C:\\"
        self._noOutput = False
        self._disp_output = disp_output

        if self._transferClient is not None:
            self._transferClient.setTimeout(100000)
            self.do_cd("\\")
        else:
            self._noOutput = True

    def get_output(self):
        def output_callback(data):
            self._outputBuffer += data.decode()

        if self._noOutput is True:
            self._outputBuffer = ""
            return

        while True:
            try:
                self._transferClient.getFile(self._share, self._output, output_callback)
                break
            except Exception:
                time.sleep(1)
        self._transferClient.deleteFile(self._share, self._output)
        return self._output

    def execute_remote(self, data):
        command = self._shell + data
        if self._noOutput is False:
            command += (
                " 1> " + "\\\\127.0.0.1\\%s" % self._share + self._output + " 2>&1"
            )
        self._win32Process.Create(command, self._pwd, None)
        self.get_output()

    def send_data(self, data):
        self.execute_remote(data)
        if self._disp_output:
            pass
        lastCmdOutput = self._outputBuffer
        self._outputBuffer = ""
        return lastCmdOutput

    def do_cd(self, s):
        self.execute_remote("cd " + s)
        if len(self._outputBuffer.strip("\r\n")) > 0:
            self._outputBuffer = ""
        else:
            self._pwd = ntpath.normpath(ntpath.join(self._pwd, s))
            self.execute_remote("cd ")
            self._pwd = self._outputBuffer.strip("\r\n")
            self._outputBuffer = ""


class SMBMapClient:
    def __init__(self):
        self.hosts = {}
        self.recursive = False
        self.dir_only = False
        self.pattern = None
        self.verbose = True

    def connect(
        self,
        host,
        username="",
        password="",
        domain="WORKGROUP",
        port=445,
        kerberos=False,
        dc_ip=None,
    ):
        if self.is_ntlm(password):
            lmhash, nthash = password.split(":")
        else:
            lmhash, nthash = ("", "")

        host_args = {
            "ip": host,
            "port": port,
            "user": username,
            "passwd": password,
            "domain": domain,
            "lmhash": lmhash,
            "nthash": nthash,
            "smbconn": [],
            "kdc_host": dc_ip or "",
        }

        init_args = init_host(host_args)
        if kerberos:
            conn = login_kerberos(init_args)
        else:
            conn = login(init_args)

        if conn:
            self.hosts[host] = init_args
            self.hosts[host]["smbconn"].append(conn)
            return True
        return False

    def is_ntlm(self, password):
        try:
            if len(password.split(":")) == 2:
                lm, ntlm = password.split(":")
                if len(lm) == 32 and len(ntlm) == 32:
                    return True
            return False
        except Exception:
            return False

    def list_shares(self, exclude=None):
        if exclude is None:
            exclude = ["IPC$"]

        results = []
        for host in self.hosts:
            if len(self.hosts[host]["smbconn"]) > 0:
                smbconn = self.hosts[host]["smbconn"][0]
                share_args = {
                    "smbconn": smbconn,
                    "host": host,
                    "write_check": True,
                    "exclude": exclude,
                }
                shares = get_shares(share_args)
                if host in shares:
                    for share_name, share_info in shares[host].items():
                        results.append(
                            {
                                "host": host,
                                "share": share_name,
                                "permissions": share_info.get("privs", "NO ACCESS"),
                                "comment": share_info.get("comment", ""),
                            }
                        )
        return results

    def list_drives(self, host):
        result = {"local": [], "network": []}
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return result

        try:
            smbconn = self.hosts[host]["smbconn"][0]
            for share_info in self.list_shares(exclude=[]):
                if (
                    share_info["host"] == host
                    and share_info["permissions"] != "NO ACCESS"
                ):
                    share_name = share_info["share"]
                    try:
                        raw_list = smbconn.listPath(share_name, "\\")
                        result["local"].append({"share": share_name, "type": "drive"})
                    except:
                        pass
        except Exception:
            pass
        return result

    def list_path(self, host, share, path="/", depth=1, dir_only=False, pattern=None):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return []

        smbconn = self.hosts[host]["smbconn"][0]
        list_args = {
            "smbconn": smbconn,
            "host": host,
            "share": share,
            "path": path,
            "path_list": None,
            "depth": depth,
            "dir_only": dir_only,
            "pattern": pattern,
        }
        global LIST_PATH_START_TIME
        LIST_PATH_START_TIME = time.perf_counter()
        result = list_path(list_args)

        files = []
        if host in result and share in result[host]:
            for path_key in result[host][share]:
                for item in result[host][share][path_key]:
                    files.append(
                        {
                            "type": "dir" if item["isDir"] == "d" else "file",
                            "name": item["filename"],
                            "size": item["filesize"],
                            "date": item["date"],
                            "permissions": item["readonly"],
                        }
                    )
        return files

    def get_version(self, host):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return None
        smbconn = self.hosts[host]["smbconn"][0]
        version_args = {"smbconn": smbconn, "host": host}
        return get_version(version_args)

    def check_signing(self, host):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return None
        smbconn = self.hosts[host]["smbconn"][0]
        return check_signing(smbconn, host)

    def exec_command(self, host, command, mode="wmi", share="C$"):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return {"error": "Not connected to host"}

        try:
            if self.is_ntlm(self.hosts[host]["passwd"]):
                hashes = self.hosts[host]["passwd"]
            else:
                hashes = None

            executer = WMIEXEC(
                username=self.hosts[host]["user"],
                password=self.hosts[host]["passwd"],
                hashes=hashes,
                share=share,
                command=command,
                scr_output=True,
            )
            result = executer.run(host)
            return {"output": result}
        except Exception as e:
            return {"error": str(e)}

    def download_file(self, host, path):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return {"error": "Not connected to host"}

        try:
            smbconn = self.hosts[host]["smbconn"][0]
            output_path = download_file(smbconn, path)
            if output_path and os.path.exists(output_path):
                with open(output_path, "rb") as f:
                    content = f.read()
                os.remove(output_path)
                return {"content": content, "path": path}
            return {"error": "Download failed"}
        except Exception as e:
            return {"error": str(e)}

    def upload_file(self, host, src, dst):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return {"error": "Not connected to host"}

        try:
            if not os.path.exists(src):
                return {"error": "Source file does not exist"}

            dst = dst.replace("/", "\\")
            dst = ntpath.normpath(dst)
            dst = dst.split("\\")
            share = dst[0]
            dst_path = "\\".join(dst[1:])

            smbconn = self.hosts[host]["smbconn"][0]
            with open(src, "rb") as f:
                smbconn.putFile(share, dst_path, f.read)
            return {"success": True, "path": dst}
        except Exception as e:
            return {"error": str(e)}

    def delete_file(self, host, path):
        if host not in self.hosts or len(self.hosts[host]["smbconn"]) == 0:
            return {"error": "Not connected to host"}

        try:
            path = path.replace("/", "\\")
            path = ntpath.normpath(path)
            filename = path.split("\\")[-1]
            share = path.split("\\")[0]
            path = path.replace(share, "", 1)
            path = path.replace(filename, "")

            smbconn = self.hosts[host]["smbconn"][0]
            smbconn.deleteFile(share, path + filename)
            return {"success": True, "path": path}
        except Exception as e:
            return {"error": str(e)}

    def check_admin(self, host):
        shares = self.list_shares()
        for share in shares:
            if share["host"] == host:
                if share["permissions"] == "READ, WRITE":
                    return {"is_admin": True, "host": host}
        return {"is_admin": False, "host": host}

    def disconnect(self, host):
        if host in self.hosts:
            for conn in self.hosts[host]["smbconn"]:
                try:
                    conn.logoff()
                except:
                    pass
            del self.hosts[host]
