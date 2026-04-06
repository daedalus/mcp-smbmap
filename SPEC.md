# SPEC.md — mcp-smbmap

## Purpose
MCP server that exposes all smbmap v1.10.8 functionality for enumerating Samba share drives across networks. Provides tools for listing share drives, drive permissions, share contents, upload/download functionality, file name pattern matching, and remote command execution.

## Scope
- Expose all smbmap CLI options as MCP tools
- Support pass-the-hash authentication
- Support Kerberos authentication
- Support file upload/download/delete operations
- Support remote command execution via WMI or PSEXEC
- Support file content searching
- Support recursive directory listing with pattern matching

## Public API / Interface

### MCP Tools

All tools accept the following connection parameters:
- `host` (str): IP or FQDN of target host
- `username` (str, optional): Username for authentication
- `password` (str, optional): Password or NTLM hash (format: LMHASH:NTHASH)
- `domain` (str, optional): Domain name (default: WORKGROUP)
- `port` (int, optional): SMB port (default: 445)

#### 1. list_shares
List all shares on the target host.
- Returns: List of shares with permissions and comments

#### 2. list_drives
List all drives (local and network) on the target host.
- Requires: ADMIN rights

#### 3. list_path
List contents of a share path.
- Parameters:
  - `share` (str): Share name (e.g., 'C$')
  - `path` (str): Path to list (default: root)
  - `recursive` (bool): Recursively list (default: False)
  - `depth` (int): Max depth for recursive listing (default: 1)
  - `dir_only` (bool): List only directories (default: False)
- Returns: List of files/directories with permissions, size, date

#### 4. get_version
Get OS version of the remote host.
- Returns: OS version, name, domain

#### 5. check_signing
Check if host has SMB signing disabled, enabled, or required.
- Returns: Signing status

#### 6. exec_command
Execute a command on the remote host.
- Parameters:
  - `command` (str): Command to execute
  - `mode` (str): Execution method - 'wmi' or 'psexec' (default: wmi)
- Returns: Command output

#### 7. download_file
Download a file from the remote system.
- Parameters:
  - `path` (str): Remote file path (e.g., 'C$\temp\passwords.txt')
- Returns: Content of the downloaded file

#### 8. upload_file
Upload a file to the remote system.
- Parameters:
  - `src` (str): Local source file path
  - `dst` (str): Destination path on remote (e.g., 'C$\temp\payload.exe')
- Returns: Success/failure status

#### 9. delete_file
Delete a remote file.
- Parameters:
  - `path` (str): Remote file path to delete
- Returns: Success/failure status

#### 10. file_content_search
Search for patterns in file contents.
- Parameters:
  - `pattern` (str): Regex pattern to search (e.g., '[Pp]assword')
  - `search_path` (str, optional): Path to search (default: C:\Users)
  - `timeout` (int, optional): Timeout in seconds (default: 300)
- Returns: List of files matching the pattern

#### 11. file_name_search
Search for files by name pattern with auto-download.
- Parameters:
  - `share` (str): Share to search
  - `path` (str): Path to search
  - `pattern` (str): Regex pattern for file names
  - `depth` (int): Max depth (default: 1)
- Returns: List of matching files

#### 12. check_admin
Check if the current user has admin rights on the host.
- Returns: Admin status

### MCP Resources

#### host-info://{host}
Get basic host information.

## Edge Cases
- Handle null sessions (no authentication)
- Handle access denied errors gracefully
- Handle connection timeouts
- Handle invalid credentials
- Handle share access permission denied
- Handle file not found errors
- Handle network interruption during file transfer
- Handle recursive listing timeout
- Handle large directory listings efficiently

## Performance & Constraints
- Connection timeout: configurable (default 0.5s for port scan)
- File search timeout: default 300 seconds
- Recursive list timeout: default 0 (no timeout)
- Maximum file transfer size: limited by remote SMB configuration

## Dependencies
- smbmap>=1.10.8
- impacket
- fastmcp
