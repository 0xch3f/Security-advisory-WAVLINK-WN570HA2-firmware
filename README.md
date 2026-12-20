# WAVLINK WN570HA2 firmware: localhost authentication bypass via `IP-FROM` header

Public security advisory for a localhost authentication bypass in the `ioos` management daemon of WAVLINK WN570HA2 firmware (M70HA2 / V260622).

**Full advisory:** [public-report.md](public-report.md)

## Summary

`ioos` authenticates requests using a client-supplied `IP-FROM` HTTP header and treats `IP-FROM: 127.0.0.1` as fully authenticated, skipping the session-token check in `cgi_protocol_handler`. Any local process that can connect to `127.0.0.1:81` reaches the admin API without a credential. The listener is loopback-only and the shipped `mod_proxy` prepends the real peer address, so the issue is local, not remotely exploitable in the shipped configuration.

- **CWE:** CWE-290, CWE-807
- **Firmware:** `WN570HA2_M70HA2_V260622.bin` (8,388,612 bytes)
- **SHA-256:** `927934253ef363a18601a7fe08fc652644f46ba2ac5d0707b154a08ce7e093ef`
- **`bin/ioos` MD5:** `d36f269b26717d6b6303d74369cecbfa`
- **CVSS 3.1:** 6.1 (confirmed configuration read), 8.4 (reachable write handlers, not exercised)

## Reproduction

Run on a **copy** of the extracted firmware rootfs:

```sh
cp -a <squashfs-root> /tmp/wn570-copy
sh repro/reproduce.sh /tmp/wn570-copy
```

See [public-report.md](public-report.md) for the requests, expected results, and the remote-path control test.

## Status

- 2026-12-18: issue identified, confirmed by disassembly, and tested in emulation.
- 2026-12-19: vendor notified by email.
- 2026-12-19: public disclosure and CVE request (submitted to VulDB).
- CVE: none assigned at time of writing.
