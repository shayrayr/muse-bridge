# Phase 2 Runbook - Read-Only Bridge Agent

All steps below are performed locally by Sheheryar. Muse does not create accounts, change ACLs, initialize secrets, or start the agent.

## 0. Verify file hashes independently

```powershell
$root = 'D:\Specialist\AE_Specialist\Muse_Bridge'
Get-ChildItem -Recurse -File "$root\agent" | ForEach-Object { Get-FileHash $_.FullName -Algorithm SHA256 }
Get-FileHash "$root\00_control\bridge_config.json" -Algorithm SHA256
```

Compare every hash with the values Muse reported. Stop on any mismatch.

## 1. Create the dedicated AE_Bridge account (Administrator)

```powershell
net user AE_Bridge * /add
```

Set a strong password only you know. Do not add AE_Bridge to Administrators.

## 2. Apply ACLs (Administrator)

Replace `<MainUser>` with your main Windows account name.

Ownership first. Every protected directory and file must be owned by Administrators, never by the main account, because a Windows owner can normally change the DACL. Set ownership recursively before applying ACLs:

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\agent" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\01_inbox" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\02_approved" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\03_running" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\00_control" /setowner Administrators /T /C
```

Submitted job files are created by the main account, so the main account owns them. The inbox therefore carries an OWNER RIGHTS ACE granting only Synchronize (S) to the owner of created files. This replaces the owner's implicit rights, including READ_CONTROL and WRITE_DAC, so the main account cannot read, overwrite, delete, rename or change the ACL of its own submitted files. Generic Read is never granted to the owner.

Bridge root and read-only trees: owned by Administrators, inheritance removed so parent permissions cannot leak in. Main account gets traverse/read only where listed; AE_Bridge gets read/execute on code, never write, so it cannot modify its own protected source.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge" /setowner Administrators
icacls "D:\Specialist\AE_Specialist\Muse_Bridge" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)RX" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)RX" "OWNER RIGHTS:(OI)(CI)(S)"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\schemas" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\schemas" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)R" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\docs" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\docs" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)R" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\examples" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\examples" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)R" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\projects" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\projects" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)R" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
```

Note: the root grant is then tightened per-folder below; folder-specific ACLs replace inherited rights because each uses /inheritance:r.

Agent code: Administrators full, AE_Bridge read/execute only, main account read-only. Owned by Administrators, so neither the main account nor AE_Bridge can change the DACL or the code.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\agent" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)RX" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
```

Inbox drop-box: main account may create files in this folder only. The grant does not inherit to files, so submitted files cannot be read, overwritten, deleted or renamed by the main account. The inbox directory itself is owned by Administrators, so the main account cannot change its DACL.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\01_inbox" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F" "<MainUser>:(WD,X)" "OWNER RIGHTS:(OI)(IO)(S)"
```

Verify DACL-change denial manually as the main account; both commands must fail with Access is denied, and neither changes anything if they fail:

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\01_inbox" /grant "<MainUser>:F"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\agent" /grant "<MainUser>:F"
```

Approved and running folders: AE_Bridge only.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\02_approved" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\03_running" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

Outbox: AE_Bridge writes, main account reads.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\04_outbox" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R"
```

Archive and quarantine: AE_Bridge full, main account read-only.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\05_archive" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R"
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\06_quarantine" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)F" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R"
```

Control folder: AE_Bridge writes heartbeat and lock, main account reads.

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\00_control" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)M" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
```

The config file itself is then locked so AE_Bridge cannot modify it even though it writes heartbeat and lock files in the same folder:

```powershell
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\00_control\bridge_config.json" /setowner Administrators
icacls "D:\Specialist\AE_Specialist\Muse_Bridge\00_control\bridge_config.json" /inheritance:r /grant:r "AE_Bridge:R" "Administrators:F" "<MainUser>:R" "OWNER RIGHTS:(S)"
```

Also block `agent`, `02_approved`, `03_running` and the secret folder in Muse File System Access settings as a second layer.

## 2b. MCP server runtime protection

The bridge launches `D:\Specialist\AE_Specialist\mcp-server\dist\index.js`. The complete runtime tree, including `dist`, `node_modules`, `package.json` and every other executable dependency, is protected exactly like agent code: owned by Administrators, AE_Bridge Read/Execute only, main account Read only and never writable. Without this, the main account could modify the server the bridge trusts.

```powershell
icacls "D:\Specialist\AE_Specialist\mcp-server" /setowner Administrators /T /C
icacls "D:\Specialist\AE_Specialist\mcp-server" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)RX" "Administrators:(OI)(CI)F" "<MainUser>:(OI)(CI)R" "OWNER RIGHTS:(OI)(CI)(S)"
```

Integrity: at manifest bootstrap the approver computes a SHA-256 tree hash over the whole runtime (sorted relative paths plus per-file hashes) and records it in the HMAC-signed trusted manifest. The agent recomputes and verifies it on every startup and refuses to start on mismatch. The server's reported name and version are checked too, but they are not treated as integrity proof. Any legitimate MCP server update therefore requires the administrator manifest-update flow, which records the new tree hash.

Effective-permission checks as the main account, all must fail with Access is denied:

```powershell
Add-Content 'D:\Specialist\AE_Specialist\mcp-server\dist\index.js' 'x'
New-Item 'D:\Specialist\AE_Specialist\mcp-server\dist\probe.txt' -ItemType File
icacls "D:\Specialist\AE_Specialist\mcp-server\dist\index.js" /grant "<MainUser>:F"
```

## 3. Panel bridge file access

The CEP panel writes `C:\Users\<MainUser>\.ae-motion-mcp\bridge.json`. Grant AE_Bridge read on that single file only, and pass its path when starting the agent and preflight:

```powershell
icacls "C:\Users\<MainUser>\.ae-motion-mcp\bridge.json" /grant "AE_Bridge:R"
$env:AE_MCP_BRIDGE_FILE = 'C:\Users\<MainUser>\.ae-motion-mcp\bridge.json'
```

Note: the panel rewrites this file when it restarts; re-check the grant if preflight fails after a panel restart. Never copy the token anywhere.

## 4. Initialize the secret (as AE_Bridge)

```powershell
runas /user:AE_Bridge "node D:\Specialist\AE_Specialist\Muse_Bridge\agent\src\approver.mjs --init-secret"
```

Then lock the whole secret tree (Administrator). The design rule: Modify on a parent directory lets its holder delete or replace children even when the child file itself is read-only, so AE_Bridge must never have Modify, Write, Delete or Delete-child on the secret directory itself. Only the nonces subdirectory is writable.

Ownership of the directory, the secret file and the nonces subdirectory goes to Administrators first, so AE_Bridge cannot change any DACL:

```powershell
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge" /setowner Administrators /T /C
```

Secret directory: AE_Bridge Read/Execute only, no inheritance to children, so parent permissions cannot be used to delete or replace the secret file:

```powershell
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge" /inheritance:r /grant:r "AE_Bridge:RX" "Administrators:F" "OWNER RIGHTS:(S)"
```

Secret file: AE_Bridge Read only:

```powershell
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin" /inheritance:r /grant:r "AE_Bridge:R" "Administrators:F" "OWNER RIGHTS:(S)"
```

Nonces subdirectory: the only writable part, AE_Bridge Modify, owned by Administrators:

```powershell
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\nonces" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)M" "Administrators:(OI)(CI)F" "OWNER RIGHTS:(OI)(CI)(S)"
```

Verify effective permissions, not just the file ACL. As AE_Bridge, reading the secret must succeed, and creating a new file in the secret directory, writing the secret, deleting it, renaming it and changing either DACL must all fail with Access is denied. None of the failing commands changes anything if it fails:

```powershell
Get-Content 'C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin' -Encoding Byte -TotalCount 1 | Out-Null; 'read ok'
New-Item 'C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\probe.txt' -ItemType File
Add-Content 'C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin' 'x'
```

```powershell
Remove-Item 'C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin'
Rename-Item 'C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin' 'approval_secret.bak'
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin" /grant "AE_Bridge:F"
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge" /grant "AE_Bridge:F"
```

Also confirm the displayed owner and DACL of the directory, the secret file and the nonces subdirectory:

```powershell
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge"
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\approval_secret.bin"
icacls "C:\Users\AE_Bridge\AppData\Local\Muse_AE_Bridge\nonces"
```

Residual trust: AE_Bridge must create nonce markers, so it can also delete them. Nonce replay protection therefore assumes the AE_Bridge account itself is not compromised; it protects against Muse, the main account, crashes and restarts.

## 5. Bootstrap the trusted manifest

Administrator creates the folder with temporary AE_Bridge modify access:

```powershell
New-Item -ItemType Directory -Force 'C:\ProgramData\Muse_AE_Bridge'
icacls "C:\ProgramData\Muse_AE_Bridge" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)M" "Administrators:(OI)(CI)F"
```

Verify approver.mjs hash yourself, then run bootstrap as AE_Bridge and confirm only after comparing every printed hash with step 0:

```powershell
Get-FileHash 'D:\Specialist\AE_Specialist\Muse_Bridge\agent\src\approver.mjs' -Algorithm SHA256
runas /user:AE_Bridge "node D:\Specialist\AE_Specialist\Muse_Bridge\agent\src\approver.mjs --bootstrap-manifest"
```

Administrator locks the manifest read-only for AE_Bridge. Ownership of both the folder and the manifest file itself goes to Administrators, so AE_Bridge, which created the file during bootstrap, cannot change its DACL afterwards:

```powershell
icacls "C:\ProgramData\Muse_AE_Bridge" /setowner Administrators /T /C
icacls "C:\ProgramData\Muse_AE_Bridge\trusted_manifest.json" /setowner Administrators
icacls "C:\ProgramData\Muse_AE_Bridge" /inheritance:r /grant:r "AE_Bridge:(OI)(CI)R" "Administrators:(OI)(CI)F" "OWNER RIGHTS:(OI)(CI)(S)"
icacls "C:\ProgramData\Muse_AE_Bridge\trusted_manifest.json" /inheritance:r /grant:r "AE_Bridge:R" "Administrators:F" "OWNER RIGHTS:(S)"
```

The agent verifies at every startup, non-destructively, that AE_Bridge cannot obtain write access to the manifest file itself, and refuses to start if it can.

Future manifest updates require the administrator to temporarily restore modify access, run `--update-manifest` as AE_Bridge, verify new hashes independently, then re-lock. The agent refuses to start on any hash or signature mismatch.

## 6. After Effects preparation

Open After Effects 2025 with a new empty unsaved project or a copied test project. Never test on an original AEP. Enable Settings > Scripting & Expressions > Allow Scripts to Write Files and Access Network, restart AE if you changed it, and open Window > Extensions > AE Motion MCP. Keep the panel open.

Optional check from the mcp-server folder:

```powershell
node scripts/check.ts --ae
```

## 7. Preflight tests

As main account:

```powershell
node D:\Specialist\AE_Specialist\Muse_Bridge\agent\test\self_test.mjs --preflight-main
```

As AE_Bridge, with AE_MCP_BRIDGE_FILE set in that session:

```powershell
runas /user:AE_Bridge "cmd /c set AE_MCP_BRIDGE_FILE=C:\Users\<MainUser>\.ae-motion-mcp\bridge.json && node D:\Specialist\AE_Specialist\Muse_Bridge\agent\test\self_test.mjs --preflight-bridge"
```

Every line must PASS. Any unexpected result means stop and fix ACLs before proceeding.

## 8. Start the agent (as AE_Bridge, manually)

```powershell
runas /user:AE_Bridge "cmd /c set AE_MCP_BRIDGE_FILE=C:\Users\<MainUser>\.ae-motion-mcp\bridge.json && node D:\Specialist\AE_Specialist\Muse_Bridge\agent\src\bridge_agent.mjs"
```

Stop with Ctrl+C in the agent session. That is the only supported stop method for the main account: `00_control` is read-only for the main account, so it cannot create a STOP file. Only AE_Bridge or an administrator can create `00_control\STOP` to pause claiming new jobs.

## 9. Approve a job (as AE_Bridge)

Muse drops `<job_id>.tmp` then `<job_id>.ready` into 01_inbox. Review and sign locally:

```powershell
runas /user:AE_Bridge "node D:\Specialist\AE_Specialist\Muse_Bridge\agent\src\approver.mjs --approve <job_id>"
```

Approval expires in 15 minutes. The nonce is single-use and permanently consumed before dispatch.
