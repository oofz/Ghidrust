# Ghidnet — native network investigation (`tool_surface >= 8`)

In-tree **attribute → detect → dig**. No Suricata binary, no `suricata-update`, no Npcap crate, no vendored ET tarball. Prefer MCP or GUI for multi-step sessions (`session_id` is process-local; CLI one-shot cannot reuse it). Check `server_info.network` (`native`, `wave`, `caps` include `et-open` / `ids`, `capture`).

## Surfaces

| Surface | Entry |
|---------|--------|
| MCP | `net_*` tools; `net_rules_update` for ET Open |
| CLI | `ghidrust net help` — `ids\|dig\|playbook\|connections\|owners\|ifaces\|capture\|flows\|detect\|alerts\|rules\|pivots\|ips\|decision\|allowlist\|quarantine\|decompile-target … [--json]` |
| GUI | **Network** menu / **Window → Network** — **IDS starts when the window opens**. Tabs Connections \| Capture \| Alerts \| Rules \| Dig |
| Helper bin | `target/release/ghidrust-netcap` |
| Bundled GNR | `rules/ghidrust-minimal.rules` (always merged into the active pack) |
| Active pack | `GHIDRUST_RULES_DIR` or `%APPDATA%/ghidrust/rules` / `~/.ghidrust/rules` (`et-open/<version>/` + `active.json`) |

CLI, GUI **Download / update ET Open**, and MCP `net_rules_update` share **`install_et_open`**. Detect without an explicit rules path uses **`load_active_ruleset`** (ET pack + minimal).

## MCP tools

| Tool | Args (common) | Notes |
|------|----------------|-------|
| `net_dig` | `path`, `pid`, `host`, `ioc`, `alert_id`, `execute`, `live` | Compile/execute playbook; closed-loop from alert |
| `net_playbook` | same hint fields | Plan only (MCP chain shape) |
| `net_connections` | `pid`, `path`, `proto`, `max` | Socket → owner; airgap refuses |
| `net_owners` | `pid` | Owner detail |
| `net_ifaces` | — | OS adapters (ghidnetcap) + replay |
| `net_capture_start` | `iface`, `filter`, `pid`, `path`, `out`, `replay_path` | Returns `session_id`. Live: fail-closed `privilege_required` |
| `net_capture_stop` / `net_capture_status` | `session_id` | |
| `net_flows` | `session_id`, `max` | Attributed flows |
| `net_detect` | `pcap` or `payload_file`, optional `rules` | Omit `rules` → active ET pack + minimal. IDS records only |
| `net_alerts` | `max` | Severity queue |
| `net_rules_list` / `net_rules_active` | — | `packs.minimal` / `packs.active`, `loaded`, `skipped`, `skip_reasons` |
| `net_rules_update` / `net_rules_install` | `from_archive`, `url`, `et_version`, `dest` | Fetch/install ET Open; activate pack |
| `net_rules_load` / `net_rules_check` | `path` | Directory-aware (file or rules dir) compile-check (`rule_count`, `skipped`) |
| `net_pivots` | `pcap` | DNS / TLS SNI / HTTP / SMB fields |
| `net_ips_status` / `net_ips_enable` / `net_ips_disable` / `net_ips_list` / `net_ips_block` / `net_ips_unblock` / `net_ips_clear` | `ip`, `port`, `id`, `policy_path` | Honest `privilege_required` / `unsupported` when unelevated or non-Windows |
| `net_decision` | `alert_id`, `action` | Apply alert decision (`allow_once` \| `always_allow` \| `block_remote` \| `quarantine`) |
| `net_allowlist` | `op` (`list`\|`add`\|`remove`), `entry` | Manage persistent allowlist entries |
| `net_quarantine_list` / `plan` / `apply` / `restore` / `open` | `id`, `path`, `confirm` | GRNQ vault; apply requires `confirm:true` |
| `net_decompile_target` | `path` or `pid`, optional `va`, `engine` (`stage1`\|`stage0`\|`gpu`), `all` | Resolve target binary/PID and run decompile directly |
| `net_job_get` | `job_id` | **Stub** today (`status: unknown`) — do not rely on async jobs |

## ET Open

Proofpoint Emerging Threats Open rules are compiled **as written**. Unimplemented keywords skip that SID (honest `skipped` count) — do not rewrite ET text.

```bash
ghidrust net rules update et-open --json
ghidrust net rules update et-open --from-archive fixtures/et-open-mini.tar.gz --et-version mini --dest DIR --json
ghidrust net rules list --json
```

MCP: `net_rules_update` `{}` (online) or `{ "from_archive": "…", "et_version": "mini", "dest": "…" }`. GUI: Rules tab **Download / update ET Open**.

Default fetch: `https://rules.emergingthreats.net/open` (`emerging.rules.tar.gz` + `.md5`, version `7.0.3` unless `et_version` set). Optional `et_code` is an ET Pro oink — never log it.

## Detect / IDS vs IPS

Opening the Network host turns **IDS on** for that window: live connection rows + ET detect, with owner **image path** when the OS socket table matches the 5-tuple. **Decompile** loads that PE into Listing and focuses the Decompiler at the playbook address. Closing the window stops IDS. `ghidrust net ids` prints one snapshot and exits (`owner_source` is `frame`, `live_sockets`, or `none`). `ghidrust net ids follow` is a foreground loop in that process until it is killed. There is no cross-process `status`/`stop`.

Actions `alert`, `pass`, and `drop` are **recorded as alerts**. IPS is **OFF** until `net ips enable` or the Network **IPS** switch (or `GHIDRUST_NET_INLINE=1` in tests). IPS blocks **new** ALE connections only for `drop` rules and for **Block** / `net ids block --ip --port --confirm`. ET `alert` rows do not auto-block. `kernel:true` only after `FwpmFilterAdd0` or `FwpmFilterEnum0` on sublayer `ghidrust-ale`; unelevated = `privilege_required`. Auto-quarantine is a second switch, default off, requires IPS and one confirm (`net quarantine auto on` is that confirm). Auto-drill stays off. Ignore/timeout of the Allow/Quarantine prompt = **Allow once** (file untouched). `net_quarantine_apply` requires `confirm:true`. Running image fails closed (`cannot quarantine while running; network remains blocked`). Vault GRNQ01 under `%PROGRAMDATA%/ghidrust/quarantine` (SYSTEM+Admins+owner ACL). Restore round-trips timestamps/ACLs. `ghidrust netd` listens on `\\.\pipe\ghidrust-netd` (`--once` for smoke). Never auto-delete. Grok auto-investigate is opt-in (`GHIDRUST_IPS_GROK=1`) ReadOnly.

**Loaded:** `content` / `pcre`, `nocase`, `distance`/`within` (cursor = previous hit end), sticky buffers `http.uri`/`http.host`/`http.method`/`http.header` / `dns.query` / `tls.sni`, `flow:established|to_server|to_client`, `$HOME_NET` / `$HTTP_SERVERS` / CIDR.

**Skipped SIDs:** `flowbits`/`xbits`/`flowint`, `ja3`/`ja3s`, `lua`, `threshold`/`detection_filter`, `file-data`, `byte_test`/`byte_jump`, unknown `http.*`/`tls.*` buffers.

```bash
ghidrust net detect --pcap capture.grncap --json
ghidrust net detect --payload-file fixtures/et-http-gate.bin --json
ghidrust net detect --pcap capture.grncap --rules rules/ghidrust-minimal.rules --json
```

## Capture (ghidnetcap)

`net ifaces` lists real OS adapters plus `replay`. Live open uses Windows NPF `CreateFile` when a driver is present, else `SIO_RCVALL` raw sockets; Unix packet sockets. Cargo does not link Npcap. Unprivileged live open returns `privilege_required` — never empty fabricated frames. `GHIDRUST_NET_LIVE_STUB=1` errors on live open (tests only). Prefer `replay_path` in CI.

## Workflows

1. **Connections → Dig:** `net_connections` → pick remote/image → `net_dig` with `path` + `host`/`ioc` + `execute`.
2. **Capture → Dig:** `net_ifaces` → `net_capture_start` (`replay_path` in CI) → `net_flows` → `net_capture_stop` → dig owner `path`.
3. **ET Open → Detect → Dig:** `net_rules_update` → `net_rules_list` (inspect `skipped`) → `net_detect` (no `rules`) → `net_dig` with `alert_id` (+ `path` if alert has no owner).
4. **Pivots → Dig:** `net_pivots` → feed DNS/SNI/HTTP/SMB host into `net_dig` `host`/`ioc`.
5. **GUI:** Rules **Download / update ET Open**; Connections/Capture **Dig** → Dig tab **Compile**/**Execute** → **Open in Listing**. Capture **Export path** reveals `out_path`. **Inline block** disabled unless `GHIDRUST_NET_INLINE=1|true`.

## Honesty

- Never invent hosts/IOCs; `pid_confidence=unknown` is not ground truth.
- Airgap: refuses `net_connections` / `net_owners` / `net_ifaces` / `net_capture_*` / `net_flows` / `net_detect`; path-only `net_dig` / `net_playbook` allowed. ET install in airgap: `from_archive` only.
- Do not install Suricata/Wireshark/Npcap crates as a substitute — engines are `ghidrust-net-*`.
- Do not claim Suricata-complete matching, kernel packet IPS, or vNIC divert. Empty detect after a large `skipped` count is honest, not a silent miss of those SIDs.
- Do not apply quarantine without confirm. Do not add a delete tool.
- `net_job_get` is a stub.
