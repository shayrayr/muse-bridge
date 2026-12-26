# Phase 2 Rollback

Phase 2 does not modify After Effects settings, ae-motion-mcp configuration, or any AEP project, so rollback only removes Phase 2 artifacts. Every deletion below needs Sheheryar's explicit approval.

1. Stop the bridge agent with Ctrl+C in its AE_Bridge session, or create `00_control\STOP` first to pause claiming.
2. Preserve evidence: keep `04_outbox`, `05_archive` and `06_quarantine` until Sheheryar decides they can be deleted. Journals inside archived and quarantined job folders are the execution record.
3. Delete only the Phase 2 implementation files:

```text
agent\package.json
agent\src\bridge_agent.mjs
agent\src\mcp_client.mjs
agent\src\approver.mjs
agent\src\validate.mjs
agent\src\journal.mjs
agent\src\security.mjs
agent\test\self_test.mjs
00_control\bridge_config.json
docs\PHASE_2_RUNBOOK.md
docs\PHASE_2_ROLLBACK.md
```

4. Administrator removes the trusted manifest folder `C:\ProgramData\Muse_AE_Bridge`.
5. Sheheryar removes the secret and nonce storage under the AE_Bridge profile: `AppData\Local\Muse_AE_Bridge`. Muse cannot access or delete it.
6. Administrator optionally removes the AE_Bridge account and restores folder ACLs to their previous state. Record the ACLs before changing them if exact restoration matters.
7. Phase 1 structure, schemas, examples and docs remain untouched.
8. After Effects and ae-motion-mcp need no rollback. Closing the AE Motion MCP panel and turning off the scripting permission are Sheheryar's choice.
