# Security advisory: WAVLINK WN570HA2 firmware (M70HA2 / V260622)

Status: Public security advisory. The vendor was notified.
Report reference: WN570HA2-IOOS-20261219

## Summary

This advisory describes one issue in the WN570HA2 firmware.

| Title | Affected component | CWE | Scope of evidence |
|---|---|---|---|
| Localhost authentication bypass through a client-supplied IP-FROM header | `bin/ioos`: `con_check_read_finish`, `get_head_from`, `cgi_protocol_handler` | CWE-290, CWE-807 | Confirmed: static analysis of the binary plus qemu-mipsel emulation |

The issue is a local authentication bypass. In the configuration shipped on the device it is not remotely exploitable: three separate remote paths were analyzed and found closed (see "Reachability"). It was found by static analysis of the firmware, confirmed by disassembly of `bin/ioos`, and checked by running the unmodified binary under qemu-mipsel (user-mode emulation of the device's MIPS binaries). No physical device was used.

## Relationship to prior work

This finding is distinct from the two published CVEs on the same `ioos` binary family:

- CVE-2026-150421 (WAVLINK WN570HA1-B and WN570HA2 M_V260622): a remote missing-authentication issue in the login path (FirstLogin, CWE-306). That is a different root cause. The issue in this advisory is the localhost-trust handling of the `IP-FROM` header (CWE-290 and CWE-807), a separate code path in `cgi_protocol_handler`.
- CVE-2026-113802 (WAVLINK WL-WN530BE1-A): an unauthenticated OS command injection in `ioos` (the `ovpn_file` handler, reaching `popen`) that chains an `IP-FROM` loopback-trust bypass to run commands remotely. This advisory concerns a different model (WN570HA2 / M70HA2 / V260622) and reaches a different, bounded conclusion. On this firmware the `IP-FROM` bypass is local only, because the shipped `mod_proxy` prepends an authoritative `IP-FROM` and the first match wins (see "Reachability"). The `ovpn_file` and `popen` command-injection sink present on the WN530BE1-A was not found in this model's `ioos`: its only runtime-built shell commands are the MAC black/white-list operations, and the MAC value is emitted as hexadecimal, so it is not injectable.

No CVE is currently assigned to the `IP-FROM` localhost authentication bypass on the WN570HA2, and no assignment is in process with another CNA.

## Affected firmware

- Model: WN570HA2 (the firmware file name also gives M70HA2, V260622).
- File: `WN570HA2_M70HA2_V260622.bin`, 8,388,612 bytes.
- SHA-256: 927934253ef363a18601a7fe08fc652644f46ba2ac5d0707b154a08ce7e093ef
- `bin/ioos` MD5: d36f269b26717d6b6303d74369cecbfa
- Version scope: the firmware's `etc/win_build_time` and the export file name give V260622. `etc/firmware` in the image contains a string for a different product (AX1800, 2020). The version and product mapping could not be confirmed with the vendor.

All function and string addresses below refer to `bin/ioos` at the MD5 above.

## Localhost authentication bypass through a client-supplied IP-FROM header

### Summary

`ioos` authenticates a request by reading a client-style `IP-FROM` HTTP header and treating `IP-FROM: 127.0.0.1` as a fully authenticated identity, which skips the session-token check entirely. Any process on the device that can open a TCP connection to `127.0.0.1:81` therefore reaches the full `ioos` admin API without a credential. The listener binds to loopback only, and the reverse proxy prevents the header from being supplied over the network, so the impact is local.

### Root cause

The serving path is:

```
client --HTTP :80/:443--> lighttpd --mod_proxy--> ioos @ 127.0.0.1:81 --> cgi_protocol_handler --> handler dispatch
```

1. Header parse. `con_check_read_finish` (0x41eeb0) calls `get_head_from` (0x41eb3c) to extract the `IP-FROM` value and stores it in `con->ip_from` (`con+0x54`). `get_head_from` locates the header with an unanchored `strstr(buffer, "IP-FROM")` (needle string at 0x423be0), then copies the text up to the following `\r\n`. There is no start-of-line anchor and no validation of the value.

2. Authentication decision. `cgi_protocol_handler` (0x420280), block at 0x42062c:

```
s1 = con->ip_from                                 ; con+0x54
if (s1 == NULL) goto token_check
if (strcmp(s1, "127.0.0.1") != 0) goto token_check   ; string at 0x421a64
    v0 = 1
    con+0x44 = 1                                  ; AUTHENTICATED, token check skipped
    goto dispatch                                 ; 0x420680
token_check:
    v0 = cgi_token_check(token, ip_from)          ; 0x41fd4c
    if (v0 == 0) { con+0x44 = 1; goto dispatch }  ; valid session
    else           con+0x44 = 0                   ; not authenticated
dispatch (0x420680): ( *(handler_table+4) )(...)
```

`con+0x44 == 1` is the authenticated flag, and the loopback path sets it to 1 with no credential. This flag is set immediately before the handler is dispatched and does not depend on whether the request is a `get` or a `set`; the `get`/`set` distinction is a separate argument check earlier in the function. Both read and write handlers are therefore dispatched once the flag is set.

### Reachability (why the impact is local in the shipped configuration)

Each way to reach the vulnerable check was examined.

1. Direct connection from the LAN or WAN: not possible. `http_start` (0x402e70) builds the listen address by calling `inet_addr("127.0.0.1")` (the string at 0x421a64) and binds the result. The bind address is hardcoded to loopback; the process argument supplies only the port (81). The socket is not reachable off-host.

2. Naive remote header through the proxy: not possible. `usr/lib/lighttpd/mod_proxy.so` is the component that sets `IP-FROM`. For each proxied request it writes the request line first, then its own `IP-FROM: <real peer address>` before any copied client headers. `ioos` selects the first `IP-FROM` via `strstr`, so the real client address wins and a client-supplied `IP-FROM: 127.0.0.1` is ignored. Emulation confirmed this (R1 and R2 below).

3. Request-line smuggling through the proxy: not possible by construction. The only attacker-influenced bytes that precede the proxy's own `IP-FROM` line are in the request target of the request line. For the parser to pick an attacker value, the request target would have to contain the literal `IP-FROM`; the value read then runs to the next `\r\n`, which is the one that terminates the request line, so it always captures the trailing ` HTTP/1.0` and cannot equal `127.0.0.1`. Ending the value earlier would require a `\r\n` inside the request target, which lighttpd rejects as a bad request. No request target can produce a parsed value of exactly `127.0.0.1`.

4. An on-device component that relays attacker input to `127.0.0.1:81`: none found in the shipped firmware. No file other than `ioos` and `mod_proxy.so` references `IP-FROM`, and the only configuration pointing at `127.0.0.1:81` is the lighttpd `mod_proxy` rule. The CGIs under `/cgi-bin/` reach `ioos` over a separate local IPC channel (`/tmp/ipc_ioos` via `ipc_send`), not the TCP port. The `curl`/`wget` callers in the image (for example `usr/bin/ddns_service.sh`, `usr/bin/network_diagnostics.sh`, `bin/curl.sh`, `bin/winstar_ota_upgrade.sh`, and `lib/upgrade/common.sh`) use GET requests without an `IP-FROM` header, and the `ioos` GET path does not parse `IP-FROM` in any case.

Net result: the check is reachable only by a process on the device that can open a TCP connection to `127.0.0.1:81`. Because the listener is a plain AF_INET loopback socket, no peer credential or UID is checked, so the process does not need elevated privileges.

### Reproduction (emulated)

Preconditions: the firmware rootfs extracted, qemu-mipsel with binfmt or chroot, and an unprivileged user and network namespace.

Start `ioos` from the rootfs on `127.0.0.1:81`. Send the following request, with the header placed before `Content-Length`:

```
POST /protocol.csp?fname=sys&opt=baseinfo&function=get HTTP/1.0
IP-FROM: 127.0.0.1
Content-Length: 0

```

Direct-to-backend results (qemu-mipsel, 127.0.0.1:81, unmodified binary):

| # | Request | Result |
|---|---|---|
| C1 | POST baseinfo, no `IP-FROM` | `{"error": 10007}` (not authenticated) |
| C2 | POST baseinfo, `IP-FROM: 127.0.0.1` | device configuration returned (22 device fields; 26 JSON keys including the envelope, for example `"ModelName": "WN570HA2"`, `"CountryCode"`, `"Language"`), no token supplied |
| C3 | POST baseinfo, `IP-FROM: 192.168.0.50` | `{"error": 10007}` (only the loopback value works) |
| C4 | GET baseinfo, `IP-FROM: 127.0.0.1` | `{"error": 10007}` (the GET path does not parse `IP-FROM`) |
| C5 | POST `net/wan_info`, no `IP-FROM` | `{"error": 10007}` |
| C6 | POST `net/wan_info`, `IP-FROM: 127.0.0.1` | `{"error": 10001}` (auth gate passed; the sub-handler returns its own argument error) |

Remote path through the vendor lighttpd and mod_proxy (client on a non-loopback address):

| # | Request | Result |
|---|---|---|
| R1 | via lighttpd, no `IP-FROM` | `{"error": 10007}` |
| R2 | via lighttpd, client sends `IP-FROM: 127.0.0.1` | `{"error": 10007}` (no bypass; the backend log shows `con->ip_from == 192.168.50.10`, the real peer) |

Observation: the `IP-FROM` header takes effect only on a POST with `Content-Length`. A GET does not parse it (C4).

### Impact

- Any local process that can connect to `127.0.0.1:81`, with no credential and no elevated privilege, is treated as authenticated by `ioos` and reaches the full `fname`/`opt` admin API.
- Demonstrated: unauthenticated read of device configuration. `sys/baseinfo` returns 22 configuration fields (26 JSON keys including the envelope, C2); `net/wan_info` passes the authentication gate (C6).
- Reachable through the same gate but not executed during testing: the set-capable handlers. The 86-entry `fname` handler table includes, among others, `login`, `login_account`, `verify_login`, `wan_conf`, `ipv6`, `dhcpd`, `netdiagnostics`, `remote_manage`, `port_forward`, `reset_reboot`, `timing_reboot`, `openvpn_cli`, `openvpn_ser`, `mac_filter`, `StaticLANIP`, and the `wifi_*` family. Handlers also process request and configuration fields such as `password`, `wanObtainMethod`, `lan_dns_manual`, and `dns_analysis`. Because the authentication flag does not distinguish `get` from `set`, a local attacker can reach credential change, WAN, LAN and DNS reconfiguration, remote-management enable, port forwarding and reboot without a token. Write side effects were not exercised in emulation.
- Primary risk: the flaw turns any limited local foothold, for example a second bug in a co-resident service or a compromised non-root process, into full control of the admin API without credentials. It is also a defense-in-depth failure: the only barrier against remote use is the mod_proxy header ordering plus the first-match parse in `ioos`. A second entry point to `:81`, a change to a non-loopback bind, or a refactor of the parser would make it remotely exploitable.

### Severity

Local. The demonstrated impact (unauthenticated configuration read) scores CVSS 3.1 `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (6.1, Medium). The same bypass reaches the write-capable handlers, because the authentication flag does not distinguish `get` from `set`; scored with configuration change, credential reset and reboot, that is `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (8.4, High). The write side effects were not executed in emulation, so 6.1 is the confirmed floor and 8.4 is the reachable ceiling. The final rating should also weigh how a local foothold is obtained on this device. CWE-290 (authentication bypass by spoofing) and CWE-807 (reliance on untrusted inputs in a security decision).

### Suggested fix

- Do not authenticate on a client-supplied `IP-FROM` header. Derive the peer address from the socket (for example `getpeername`), or accept `IP-FROM` only on the proxy's own connection.
- Do not treat `127.0.0.1` as an authenticated identity. Require the session token on every handler, loopback included. If a local trust channel is genuinely needed, use an AF_UNIX socket with `SO_PEERCRED` rather than a header on a TCP loopback port.
- Anchor the parser to start-of-line (match `\r\nIP-FROM:`) so it cannot match inside the request target or another header value.
- In `mod_proxy`, strip any client-supplied `IP-FROM` and `X-Forwarded-For` before inserting the authoritative values.

## Scope

This advisory concerns the single issue described above. Other candidate issues in the same firmware are under separate analysis and, if confirmed, will be disclosed on their own.

## Timeline

- 2026-12-18: issue identified, confirmed by analysis, and tested in emulation.
- 2026-12-19: vendor notified by email.
- 2026-12-19: public disclosure and CVE request.

## Notes on testing

- Static analysis used radare2 on the unmodified `bin/ioos` and `usr/lib/lighttpd/mod_proxy.so`. The function and string addresses above come from that analysis.
- Dynamic confirmation used qemu-mipsel (user mode) on the unmodified `ioos` inside an unprivileged user and network namespace. Behaviour that depends on real hardware (flash, clock, wireless driver) was not tested. Write and set handlers were not executed.
- The firmware is used only for security research on a controlled and owned device. No device on a network not owned was tested.
