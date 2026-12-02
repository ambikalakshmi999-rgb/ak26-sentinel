# AK26 Sentinel

A local file integrity investigation utility by ALK26. Capture SHA-256 baselines for explicitly configured files, scan again after a known change, then open the detection in the timeline and compare fingerprints in the file evidence pane. The audit list records baseline and scan operations.

![Integrity timeline and file evidence using sample data](docs/workflow.png)

### Investigate a controlled change

Create a disposable text file. On Node 24+, copy `.env.example` to `.env` and list the file’s absolute path in the JSON `WATCH_FILES` array. With a temporary 12+ character `APP_PASSWORD`, run `node --env-file-if-exists=.env server.mjs user workspace-admin admin`. Clear the password variable and start with `npm start`.

Sign in at http://127.0.0.1:3000. Capture the baseline, edit the disposable file and choose Scan configured files. New hash-bearing detections record the observed digest. Older alerts show the original evidence available in their records.

The scanner handles up to 32 configured files of at most 10 MiB each. It stores fingerprints and status transitions, and does not retain file contents or run continuous monitoring. Run `npm test` for scan and role checks.
