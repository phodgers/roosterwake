# Rooster Wake wire protocol

**Version 2** · Status: **stable** · Last changed: 2026-08-10

This document specifies the protocol between a Rooster Wake device (the "dongle") and a relay.
It is the public contract. Our hosted service implements it, the reference relay in
[`relay-reference/`](relay-reference/) implements it, and any third-party firmware or relay
that implements it correctly will interoperate with both.

Two other documents complete the public surface, and are equally binding:
[`firmware/docs/usbcfg.md`](firmware/docs/usbcfg.md) (the USB serial command set) and
[`firmware/docs/config-format.md`](firmware/docs/config-format.md) (the flash config layout).

If you are implementing a relay, read §3 and §9 carefully — the keepalive design and the
authentication handshake are the two places where a reasonable-looking implementation can be
subtly wrong.

---

## 1. Transport

- **WebSocket over TLS** (`wss://`). Plain `ws://` is permitted only for loopback and
  RFC 1918 addresses, and firmware built for production refuses it otherwise.
- Default endpoint: `wss://relay.roosterwake.com/ws`. Configurable per device; self-hosters
  point it wherever they like.
- **Subprotocol**: the client sends `Sec-WebSocket-Protocol: roosterwake.v1`. A relay that
  understands this protocol MUST echo it. A relay that does not MUST omit the header, and the
  client MUST then close the connection — this is how a device detects that it has been
  pointed at something that is not a Rooster Wake relay (a captive portal, a misconfigured
  reverse proxy, someone's Home Assistant) instead of hanging.
  **The token names the protocol family, not its major version, and does not change when the
  major version does.** Version negotiation is `v` in `hello` answered by close `4000` (§10),
  and it has to happen there: a relay that refused the upgrade over a version it does not speak
  would tell the device it had been pointed at something that is not a relay at all, which is a
  different fault with a different fix. The token stays `roosterwake.v1` for the life of the
  protocol.
  Symmetrically, a relay MUST **refuse the upgrade** (HTTP 400) when the client does not offer
  `roosterwake.v1`, rather than accepting the socket and waiting for a `hello` that will never
  come. Both halves are specified because leaving either undefined lets two conforming relays
  behave differently, and a third-party firmware then works against one and hangs against the
  other.
- **Frames are WebSocket text frames** containing a single JSON object. One object per frame;
  no framing of multiple objects, no newline delimiting.
- **Size limits.** **No frame in either direction may exceed 2048 bytes.** A receiver MUST
  reject a larger frame with close code `1009`. Devices are memory-constrained; this limit is
  a hard part of the contract, not a suggestion.
  Most frames are nowhere near it: every frame that carries a fixed set of fields is a few
  hundred bytes. The frames that can reach the ceiling are `scan_result` and
  `plug_scan_result`, whose lists are as long as the segment is busy, and `folders_result`,
  whose list is as long as somebody's working life — which is why all three are specified to
  drop entries rather than to grow. A single symmetric bound is easier to implement correctly
  than two, and lets both sides size one receive buffer.
- **Encoding** is UTF-8. Relays MUST NOT assume ASCII: the account address in `adopt` is text a
  person typed into a captive portal.

### 1.1 TLS requirements

- TLS 1.2 or better. Devices ship with a curated root bundle covering the common public CAs.
- **SNI is mandatory.** Relays behind virtual hosting (including ours, behind Cloudflare)
  cannot serve the right certificate without it.
- Certificate validity requires a wall clock. Devices SHOULD synchronise time by SNTP before
  the first connection attempt, and MUST NOT silently skip certificate expiry checks because
  the clock is unset.
- Firmware MAY offer a build-time option to trust a custom root or to skip verification, for
  homelab use with self-signed certificates. It MUST default to off and MUST make the state
  visible at runtime. Reference firmware flashes the error LED pattern continuously while
  verification is disabled.

---

## 2. Identifiers and value formats

| Field | Format |
|---|---|
| `device_id` | 16 lower-case hex characters (8 bytes). Derived from the board's unique ID at manufacture. Stable for the life of the device; survives factory reset. |
| `token` | 32 random bytes, 64 lower-case hex characters. Generated at provisioning. **Never transmitted** — see §3. |
| `mac` | Six octets, upper-case hex, colon-separated: `AA:BB:CC:DD:EE:FF`. Relays MUST accept lower-case and `-` separators on input and MUST normalise to this form on output. MUST be a unicast address — see below. |
| `req_id` | Opaque string, 1–36 characters, unique per in-flight request from a given relay. UUIDv4 recommended. Devices echo it verbatim and MUST NOT parse it. |
| `nonce` | 16 random bytes, 32 lower-case hex characters. |

Unknown fields in any frame MUST be ignored. Unknown `t` values MUST be ignored silently —
not answered with an error, not logged as a failure. This is what makes additive protocol
changes safe (§10).

### Wakeable addresses

A `mac` naming a wake target MUST be a unicast address. Three cases are excluded, and a relay
SHOULD reject them at its own edge with `bad_mac` (§6) rather than forwarding them:

* **Multicast/group** — bit 0 of the first octet set. A group is not an interface, so no machine
  can be woken by naming one. `01:00:5E:…` and `33:33:…` are the common accidents, both of which
  come from reading a packet capture.
* **All zeroes** — `00:00:00:00:00:00` means "unspecified".
* **Broadcast** — `FF:FF:FF:FF:FF:FF`. Also multicast by the rule above, but named separately
  because it is typed deliberately, by someone expecting it to wake every machine at once.

A **device MUST refuse them too**, answering `bad_mac`, and since v2 the frame is the only way a
MAC reaches one — there is no stored list any more, so this is the single place the rule can be
applied on that side. Both halves are specified because an unstated constraint is how independent
implementations diverge, and because the failure is silent in the worst way: a magic packet to a
group address is accepted by every layer that touches it, so the device would report `ok:true`
with a full `sent` count for a wake that could never have worked. Note that a
locally-administered address (bit 1 of the first octet) is perfectly wakeable and MUST NOT be
rejected — though a dashboard may reasonably warn that Windows and mobile privacy features
rotate such addresses, which will silently invalidate a saved target.

---

## 3. Connection lifecycle and authentication

Authentication is a **mutual challenge-response**. The device token is never sent over the
wire, in either direction, at any point.

### 3.1 Why it is done this way

An earlier draft had the device send its token in the `hello` frame and the relay prove
itself by returning an HMAC over a device nonce. That is simpler and one round trip shorter,
and it was rejected, because it means the device hands its long-lived bearer credential to
whatever answers the socket. That matters in three real situations:

- A device pointed at a hostile or compromised relay by a misconfigured `relay_url`.
- A homelab device built with certificate verification disabled, where a MITM is trivial.
- A relay operator who should be able to *verify* devices without being *able to impersonate*
  them elsewhere.

With challenge-response, a hostile endpoint learns nothing reusable. It can still relay
attacks in real time while the device is connected to it, which no amount of cleverness at
this layer fixes — but it cannot walk away with a credential that wakes someone's machine
for the next year. The cost is one extra round trip at connect. That is a good trade.

**Enrolment is the one deliberate exception, and it is fenced by the three cases above.**
A device the relay has never seen has no shared secret to prove, so `enrol` (§4) transmits the
token exactly once, on first contact. Read against the list above, that is only safe under two
rules, and both are the device's to enforce because the relay cannot see either:

1. **Only over a connection whose certificate was validated.** A build with verification
   disabled MUST NOT enrol. This is case two, and it is the whole of it.
2. **Only to the relay URL compiled into the firmware.** A device whose `relay_url` has been
   overridden MUST NOT enrol; its operator configures the token on their own relay by hand.
   This is case one, and it is why self-hosting is unaffected by any of this.

Case three then answers itself: the operator of the relay a device enrols with already holds
that token, because §11 requires relays to store it unhashed. Enrolment hands it to nobody who
would not have had it anyway.

After enrolment the token never crosses the wire again, in either direction, for the life of
the device. Every subsequent connection is the challenge-response above.

### 3.2 The handshake

```
 device                                                    relay
   │                                                         │
   │─ hello {v, device_id, nonce_c, fw, board, caps} ───────►│
   │                                                         │  look up device_id,
   │                                                         │  load token
   │◄─────────── challenge  {nonce_s} ───────────────────────│
   │                                                         │
   │  proof_c = HMAC(token, "rw1:c" ‖ device_id ‖ nc ‖ ns)    │
   │──────────────── auth  {proof_c} ───────────────────────►│
   │                                                         │  verify proof_c
   │                                                         │  (constant time)
   │◄──── hello_ack  {ok:true, proof_s, server, now} ────────│
   │                                                         │
   │  verify proof_s; only now is the link trusted           │
```

**Proof construction.** Both proofs are HMAC-SHA256 keyed with the **raw 32 token bytes**
(not the hex string), over the ASCII concatenation of a domain-separation tag, the
`device_id`, and both nonces in hex, in this exact order:

```
proof_c = HMAC-SHA256(token_bytes, "rw1:c" + device_id + nonce_c + nonce_s)
proof_s = HMAC-SHA256(token_bytes, "rw1:s" + device_id + nonce_c + nonce_s)
```

Transmitted as the **first 16 bytes**, lower-case hex (32 characters). The distinct `rw1:c`
and `rw1:s` tags are what stop a proof from one direction being replayed as the other.

**Both sides MUST compare in constant time.** A byte-by-byte early-exit comparison on the
relay leaks the expected proof to a patient attacker.

**Both nonces MUST be freshly random per connection**, from a real CSPRNG. Devices use the
RP2350 hardware TRNG. A relay that reuses `nonce_s`, or a device that reuses `nonce_c`,
breaks the replay protection for everyone.

**First contact substitutes `enrol` for `auth`.** A device that has never completed a handshake
with this relay has no proof to offer, so it sends `enrol {token}` where `auth {proof_c}` would
go. Everything either side of that step is unchanged, including `proof_s`:

```
   │─ hello {v, device_id, nonce_c, …} ─────────────────────►│
   │◄─────────── challenge  {nonce_s} ───────────────────────│
   │─────────────── enrol  {token} ─────────────────────────►│  §3.4 rules
   │◄──── hello_ack  {ok:true, proof_s, server, now} ────────│
```

The relay still returns `proof_s`, computed with the token it has just stored, and the device
still verifies it. That is not ceremony: it is the device's only evidence that the relay kept
the right bytes. An enrolment that appeared to succeed but stored a corrupted token would
otherwise present as a device that authenticates once and never again.

A device knows which frame to send from whether it has ever received `hello_ack {ok:true}` —
reference firmware keeps a flag beside the token. It MUST NOT decide by whether the relay
happens to reject it, because retrying `enrol` after a failed `auth` is how a device with a
displaced token would talk its way back over the top of whoever holds it now.

### 3.3 Failure handling

- If the relay does not recognise `device_id`, it MUST still send a `challenge` with a random
  `nonce_s`, and fail at the `auth` step with `err: "auth"`. Failing early at `hello` turns
  the relay into an oracle for which device IDs exist. Implementations should back the unknown
  case with a throwaway random token so the two paths do the same HMAC work and take the same
  time, and should run the constant-time comparison *before* any "is this device provisioned"
  branch — otherwise short-circuit evaluation quietly reintroduces the oracle this rule exists
  to close.
- If `hello` is malformed — not valid JSON, or missing a required field — the relay replies
  `hello_ack {ok:false, err:"bad_frame"}` and closes with `1008`. It MUST NOT send a
  `challenge` first, because there is no usable `device_id` to challenge against.
  An **oversized** frame is not this case: the size check in §1 happens before any parse, so an
  over-limit `hello` is closed with `1009` like any other over-limit frame, without a
  `hello_ack`. A receiver cannot report a parse result for bytes it declined to read.
- On `auth` failure the relay sends `hello_ack {ok:false, err:"auth"}` and closes with `1008`.
- **A refused `enrol` is reported as `err: "auth"`, identically.** The four outcomes in §3.4
  collapse to two on the wire — accepted, or not — and deliberately so. An `enrol`-specific
  refusal would tell a caller that a given `device_id` exists *and is in use*, which is the
  oracle the first rule in this section exists to close, reopened at a different step.

### 3.4 Enrolment rules

A relay receiving `enrol` for `device_id` D with token T decides on what it already holds:

| State of D | Action |
|---|---|
| Not known | Store T. Accept. Nobody could be harmed: the id was unclaimed. |
| Known, stored token equals T | Accept. This is a device that lost its enrolled flag — a factory reset — and is proving it is the same hardware. |
| Known, token differs, **no owner** | Replace with T. Accept. A record nobody adopted is a reservation, not a possession, and it loses to hardware that has actually turned up. |
| Known, token differs, **has an owner** | Refuse, `err: "auth"`. |

The last row is the only one that protects anybody, and it is the reason a relay cannot simply
trust `enrol`: without it, knowing a `device_id` would be enough to take a working device off
its owner from anywhere in the world.

The third row is what stops that protection becoming a denial of service. Without it, anyone
could enrol ids they do not hold and lock out the boards that later arrive carrying them.
Ownership rather than mere connection is the test, because connecting proves only that
somebody holds *a* token — and in that scenario they chose it.

Relays SHOULD rate-limit enrolment by source address. A relay that does not implement `enrol`
at all is conforming; it simply requires its operator to configure tokens by hand, which is the
normal arrangement for a self-hosted deployment.
- If the device cannot verify `proof_s`, it MUST close immediately with `1008`, MUST NOT send
  any further frames, and MUST back off before retrying (§8). It SHOULD surface the error
  locally — reference firmware shows the error LED pattern, because a device that silently
  retries against a hostile relay forever is worse than one that visibly fails.
- A relay MUST allow only **one live connection per `device_id`**. A successful new
  connection replaces the old one, which is closed with `4001` (§7). This makes recovery from
  a half-dead socket automatic rather than requiring a timeout to expire first.

---

## 4. Frames: device → relay

### `hello` — first frame on every connection

```json
{
  "t": "hello",
  "v": 2,
  "device_id": "a1b2c3d4e5f60718",
  "nonce_c": "9f86d081884c7d659a2feaa0c55ad015",
  "fw": "2.0.0",
  "board": "pico2_w",
  "slot": 0,
  "caps": ["wake", "status", "probe"]
}
```

`caps` declares what this firmware can do, so relays feature-detect rather than sniff version
numbers. A relay MUST NOT send a command whose capability the device did not advertise.

`macs` is optional and lists the hardware addresses of the device's own network interfaces, in
§2's output form, at most eight. It exists for one purpose: a device that runs **on** a machine
rather than beside it — a software emitter — is the only thing that can power that machine down,
and a service has to be able to tell which of the account's machines that is. A device with no
such relationship omits the field, and a dongle always does: its own address is not one anybody
would wake.

**The list is ordered, most wakeable first**, and a device MUST order it: an interface whose
LINK is up — a cable in the socket, a radio associated, not merely an interface the operating
system has brought up — before one carrying no link at all; within each of those, universally-
administered addresses (the U/L bit of the first octet clear — the address an adapter's maker
burned into it) before locally-administered ones; within each of those a wired physical adapter
before a wireless one and either before an interface the device cannot vouch for as a physical
adapter at all; and otherwise the order the operating system enumerated them in. The link leads
because an adapter with nothing plugged into it cannot receive a magic packet however burned-in
its address, and a machine can keep a row of them up permanently — a Mac's Thunderbolt ports and
its anpi bridges are up, burned in and connected to nothing, six or more of them ahead of the
Wi-Fi the machine is genuinely reachable at. Every candidate address stays in the list — a
made-up address is REORDERED, never dropped, because a machine record may already be keyed by
one — and the cap falls after the ordering, so the eight that travel are the eight most
wakeable. The first entry is therefore the address a wake should be
addressed to, which is what lets a service create a machine record from it (§13, 2026-09-02) and
what the wake-readiness facts diagnose against (§13, 2026-08-30). A service MUST still resolve a
machine by ANY entry, never by position: the position says which is the best target today, not
which one an existing record was created from.

> **A relay MUST NOT act on `macs` before the handshake completes.** `hello` arrives before
> anything has been proved, so its contents are a claim, not a fact. Storing them is harmless;
> binding a power command to them is not, because a peer that merely knows a `device_id` could
> otherwise name somebody else's machine as its own. The rule is the same one `caps` has always
> been read under — it is written down here because the consequence of breaking it changed from
> a wasted frame to a machine being switched off by a stranger.

`host` is optional and carries the hostname of the machine the device runs **on**, at most 64
characters — a software emitter reporting what its machine calls itself; a dongle omits it, for
`macs`'s own reason: it does not run on anything. It is presentation, never identity: a service
may use it to *label* the machine (a picker offering "STUDY-PC — aa:bb:…" instead of a device
id) and as a suggested default for a machine's name, and MUST NOT use it as a matching key,
authenticate anything with it, or treat two devices reporting the same hostname as related.
Stored-not-acted like `macs` above. An empty string is not a name and MUST be treated as the
field being absent.

`board` names what the device is: our firmware sends `pico_w` or `pico2_w`, and our agent
`agent-windows`, `agent-linux` or `agent-darwin`. A relay stores at most 32 characters of it. One
thing is read from it beyond display, its KIND: a value beginning `agent-` is a software device,
and anything else is a dongle. Two rules in this document turn on the kind. An `adopt` that would
move an agent to another account is refused (§5 `adopt_ack`), and only an agent is offered `rekey`
(§5 `hello_ack`). So **a relay keeps a device's kind once its record has declared one**: a later
`hello` naming a board of the OTHER kind leaves the record's board as it was, for every reader of
it, because whoever holds a device's token chooses what its `hello` says, and a `hello` must not
be able to switch either rule off. Within one kind the hello's value stands (a dongle reflashed
for a newer board). **An empty string is not a board and MUST be treated as the field being
absent (null)**: stored, it would read as a record that never declared a kind, and the next
`hello` could then choose one.

`slot` is optional and only meaningful on a device that advertises `ota`: it says which of two
firmware slots the running image occupies, `0` or `1`. An image is linked at the address of the
slot it lives in, so a relay offering an update has to pick the variant built for the *other*
slot; it cannot infer that from the version, and offering the wrong one wastes a transfer to be
refused. A device with a single firmware region omits the field, and a relay that sees no `slot`
MUST NOT offer an update.

`stuck` is optional and reports that the device **restarted itself** because it had a working
network and could not reach a relay. It is sent on the first `hello` after such a restart and
then never again, so its presence means "this just happened" rather than "this once happened".

```json
"stuck": {
  "relay": "connecting",
  "unlinked_s": 900,
  "uptime_s": 143000,
  "heap_free": 41232,
  "mem_err": 0,
  "err": "sntp_timeout"
}
```

`relay` is the state the device gave up in, one of `idle`, `backoff`, `connecting`, `connected`,
`auth_failed`. `unlinked_s` is how long it had been unable to reach a relay and `uptime_s` how
long it had been running, both in seconds. `heap_free`, `mem_err` and `err` are optional
diagnostics: free heap in bytes, the count of allocations the network stack refused, and whatever
short error string the device's own network layer last set.

The field exists because this failure erases its own evidence. A device that cannot reach a relay
is, by definition, a device the relay has no record of — nothing was attempted, so nothing was
refused and nothing was logged — and the fix, a restart, discards whatever the device knew. A
device that carries the account across the restart is the only witness there will ever be.

> **A relay MUST NOT treat `stuck` as fact before the handshake completes**, and MUST bound every
> field before storing it. The rule is `macs`'s, for a weaker reason: nothing here can switch a
> machine off, but these values are shown to a person as our own diagnosis of their hardware, and
> a peer that merely knows a `device_id` must not be able to write that. In particular a relay
> SHOULD distinguish a field it could not parse from a zero — `mem_err: 0` says the allocator
> refused nothing and the fault lay elsewhere, which is a finding, while a missing `mem_err` is
> the absence of one.

A relay that does not understand the field ignores it, per §10.

Defined capabilities, each naming the relay→device command it gates:

| Capability | Gates |
|---|---|
| `wake` | `wake` |
| `power` | `power` |
| `rdp` | `rdp_enable` |
| `awake` | `hold_awake`, `release_awake` |
| `session` | `session_start`, `session_stop`, and the advisory `workspaces` push |
| `ready` | `wake_prepare`, `wake_pattern_off` |
| `sshready` | `ssh_setup`, `ssh_toggle` |
| `sshpassword` | `ssh_password_signin` |
| `sshmint` | `ssh_key_mint`, `ssh_keys_list`, `ssh_key_revoke`, `ssh_alias` |
| `sshforget` | `ssh_key_forget` |
| `sshlaunch` | `ssh_launch` |
| `status` | `status` |
| `probe` | `probe` |
| `scan` | `scan` |
| `folders` | `folders` |
| `plug` | `plug_scan`, `plug_set`, `plug_status` |
| `plugfw` | `plug_fw_check`, `plug_fw_update` |
| `ota` | `ota_offer`, and the binary frames that follow it |
| `sched` | reserved for device-side scheduling; no command yet |

`power` is one capability rather than three, and that is deliberate. Sleeping, restarting and
shutting a machine down are the same privilege exercised three ways — a device that can do one
can do all three — so splitting them would let a device advertise a subset that a relay then has
to reason about, for no gain. Where an individual action genuinely is not available (a machine
with no suspend state), the device answers that action `unsupported` when it is asked, which is
the honest place to find out.

**`rdp` is separate from `power` and is not implied by it.** The two are the same order of
privilege — both change somebody's machine rather than merely switching it on — but they are not
the same *availability*: turning Remote Desktop on means Windows registry policy and Windows
Firewall rules, and a device that can suspend its host may have no way to do any of it. Our own
agent advertises `power` on three platforms and `rdp` on Windows alone. Folding the two together
would put an `rdp_enable` on a Linux agent's socket, where §2 requires it to be ignored silently —
so the caller would wait out its timeout and be told the machine did not answer, about a machine
that had answered everything else all day. A separate capability turns that into a refusal before
the frame leaves.

It is one capability rather than one per command for the same reason `power` is: a device that can
turn Remote Desktop on is a device that could turn it off, so splitting them would advertise a
subset a relay then has to reason about, for no gain.

`awake` says the device can hold its host machine out of idle sleep for a bounded time, and gates
both verbs of that arrangement — the hold and its release — as one capability, on `power`'s
reasoning: a device that can stake the hold can clear it. It is gated like `power` and `rdp`
rather than advertised everywhere like `plug`, and for their reason: what it gates changes the
host machine's own behaviour, and our agent implements it on Windows alone. A caller told "this
machine will stay up" about a machine whose agent could only refuse would sleep through exactly
the window the frame existed to protect.

`session` says the device can launch a remote AI coding session — the `claude remote-control`
server — on its host, as the machine's signed-in user, in a workspace directory the account
holder registered in advance. It gates both verbs and the `workspaces` push as one capability,
on `power`'s reasoning: a device that can start the session can stop it, and a list pushed to a
device that could do neither would be configuration for nobody. It is gated like `awake` rather
than advertised everywhere like `plug`, and harder than anything else in this table, because
what it gates runs a process AS THE USER — the launch machinery exists on Windows alone in our
agent, and a platform that advertised it without the machinery would be promising somebody's
coding session with nothing behind the promise.

`ready` says the device can PREPARE its host machine to be woken — switch off the settings
that quietly defeat a magic packet, in the host's own spelling (`wake_prepare`, §5, names them
per platform: on Windows Fast Startup and the adapter's magic-packet switch and wake arming;
on Linux the adapter's wake-on-LAN flag, the device's wakeup switch and the NetworkManager
profile; on macOS Wake for network access) — and gates the command that does it, and
`wake_pattern_off`, the same fixer switching off the adapter setting that wakes a machine on
ordinary traffic (§5). It is
gated like `power`: same order of privilege, and the machinery has to exist in the build — our
agent carries it on Windows, Linux and macOS from 0.18.0 and on nothing else — and §4's rule
keeps the frame off every socket whose device could only refuse it. The wake-readiness FACTS
a device reports beside its connect facts need no capability: facts are answers, not commands,
and they ride
`status_result` under §10's additive rule whether or not the fix verb is available.

`sshready` says the device can SET SSH UP on its host machine — install the daemon where the
platform has one to install, start it and make it start at boot, admit it through the firewall
where the platform has one to admit it through, authorise a public key the caller supplies, and
switch password sign-in off behind that key — and can switch the daemon on and off afterwards.
It gates both commands as one capability on `power`'s reasoning: a device that can set SSH up can
switch it off again, and a subset would be something for a relay to reason about.

It is separate from `ready` rather than folded into it, though the two are gated identically and
carry the same order of privilege, because they answer different questions about different
machinery and a relay choosing what to offer needs to know BEFORE sending: `ready` says a magic
packet will land, `sshready` says an SSH client will. It is gated like `power` for `power`'s
reason — the machinery has to exist in the build; our agent carries it on Windows, Linux and
macOS from 0.23.0 and on nothing else — and §4's rule keeps both frames off every socket whose
device could only refuse them. The SSH FACTS a device reports beside its connect facts need no
capability: facts are answers, not commands, and `sshListening` and `sshPort` have ridden
`status_result` since agent 0.19.0 whether or not the fix verb is available.

`sshpassword` says the device can report what its machine's SSH daemon accepts and put password
sign-in back where its own set-up switched it off. It is a capability of its own rather than a
widening of `sshready`, and the reason is the one this table turns on: a service has to know
BEFORE it sends. A device from the release that introduced `sshready` advertises that word and
would answer `ssh_password_signin` with §2's silent ignore, so a card offering the button on the
strength of `sshready` would leave somebody waiting on a reply that never comes.

One capability for one command. The password FACTS need none of their own — `sshPasswordAuth` and
`sshPasswordsTurnedOffByUs` ride `status_result` like every other fact, and a reader that meets a
member it does not know ignores it rather than waiting on a frame. It is gated like `sshready` for
`sshready`'s reason: the machinery has to exist in the build, because what it does rewrites an
sshd_config and restarts a daemon; our agent carries it on Windows, Linux and macOS from 0.29.0.

`sshmint` says the device can MAKE an SSH key in the profile of whoever is signed in at its host
machine, report the public half, say what its own machine already authorises, take one of those
keys back out, and write the `~/.ssh/config` block that turns a connection line into a name.

It gates four commands as one capability on `power`'s reasoning: a device that can mint a key can
list, revoke and name one, and a subset would be something for a relay to reason about. One
capability is also what a relay can act on here, because all four arrived in the same release and
no build advertises it that would answer any of them with silence. The list and the revoke read
and rewrite the very file `ssh_setup` appends to, and are gated by THIS capability rather than by
`sshready` for the reason capability gates exist at all: a device from the release that introduced
`sshready` advertises it and would answer them with §2's silent ignore.

It is the other side of the same connection `sshready` serves, which is why it is a capability of
its own rather than a widening of that one: `sshready` prepares a TARGET to be reached, and
`sshmint` equips the machine somebody will type AT. A service arranging a connection between two
machines an account already holds picks a different device for each in the same flow, and
"advertises `sshready`" stopped being evidence of either the moment a fleet held devices that
advertise it and would answer a mint with silence — §2's silent-ignore rule, which is what makes
feature detection a capability question rather than a version question.

It is gated like `sshready` for `sshready`'s reason: the machinery has to exist in the build.
Resolving the person at a keyboard and setting the access their private key needs are written per
platform — our agent carries both on Windows, Linux and macOS from 0.28.0 and on nothing else —
and §4's rule keeps the frame off every socket whose device could only refuse it. The TWO-WAY
DISCOVERY facts the reply carries need no capability of their own: they describe the machine that
just minted, and they ride that machine's own answer rather than a second round trip.

`sshforget` says the device can take a minted key's PRIVATE half off the machine that made it.
It is the mint's inverse, and it lives beside `sshmint` rather than inside it on `sshpassword`'s
reasoning: every device from the release that introduced `sshmint` advertises that word and would
answer `ssh_key_forget` with §2's silent ignore, so a service that sent the forget on the strength
of `sshmint` would report a key forgotten from a machine that still holds it.

It exists because a revoke is only half a revoke. Removing a line from the TARGET's
authorized_keys stops the key signing in there, and leaves the private half sitting in the profile
it was minted into, on the machine somebody types at, under an alias that now answers with a
sign-in nobody on screen can explain. A key that is revoked should be revoked everywhere, and a
new one is a press away.

One capability for one command, gated exactly as `sshmint` is and for its reason: what it undoes
is what `sshmint` does — the platform's spelling of an account's home directory and the
confinement inside it — and our agent carries both on Windows, Linux and macOS from 0.30.0.

`sshlaunch` says the device can OPEN an SSH client on its own machine, in the session of
whoever is signed in there. It is the first capability in this table about the machine somebody is
SITTING AT rather than about a machine they are reaching: every other SSH word says what a device
can do to its own machine as a target, and this one says it can put a window in front of the
person looking at it.

It exists because a browser cannot start a program. A service whose page offers "open this in
PuTTY" can copy a command and nothing more, and the person is then looking for a terminal they
have to find themselves. A service that knows which machine the browser is reading on (§11.1) can
instead ask THAT machine's device to do it, and the window opens where they are looking.

It is gated on the device having a launcher for its platform — starting a program as another user,
from a service, is written per platform; our agent carries it on Windows, Linux and macOS from
0.33.0 and on nothing else — AND on the INSTALL having a person's session at all. The second half
is the one that is new: the same build can be a desktop agent on somebody's PC and a headless
emitter in a container, and a device with no desktop MUST NOT advertise this capability, because a
service would offer a button the machine could only refuse. The facts beside it need no capability
of their own: `sshClients` rides `status_result` like every other fact, and a device that
advertises no `sshlaunch` MUST omit it.

`plug` says the device can drive smart plugs on its own segment over local HTTP — discover
them, switch them, read them. It is one capability rather than three for `power`'s reason: a
device that can send one of these requests can send all of them, and a subset would only give
relays something to reason about. It is separate from `scan` even though discovery rides the
same ARP sweep, because the two enumerate different things for different callers — `scan`
lists wake candidates, `plug_scan` lists actuators — and a device may reasonably implement
either without the other. Unlike `power`, the commands act on a *peer* device, and that does
not break §5's no-powering-down-peers rule: a plug is an actuator whose entire published
contract is to be switched by whoever shares its network, not a machine with an owner's
session on it. The agreement `power` refuses to invent is one the plug's own vendor already
made.

`folders` says the device can list the directories the Claude Code CLI already trusts on its
host — read from the signed-in user's own `~/.claude.json` and from nothing else — so a caller
can offer a picker where it would otherwise ask for a typed path, and register only workspaces a
`session_start` will be admitted to rather than refused `not_trusted`. It is a capability of its
own rather than a widening of `session`, and deliberately NOT gated with it: the list is worth
having on a platform where the launcher does not yet exist, because a workspace registered
today is one a session starts in the day the launcher lands there. What gates it instead is the
device's ability to resolve the signed-in user's profile at all — a device that cannot answers
`no_user`, which is a refusal and not a lie. A device advertising it MUST read that one file and
nothing else on disk, and MUST NOT list any folder the file does not name: the capability
exists to say what the CLI trusts, never to browse a machine. An emitter-only device — one
whose `hello` describes nothing about its own host — does not advertise it, on the same grounds
that it omits `macs` and `host`.

A device advertising `power` or `rdp` SHOULD also advertise `macs`. Without it a service can
dispatch the command but cannot tell which machine it would land on.

Unknown entries are ignored.

There is deliberately **no `log` capability**. Diagnostic logging is enabled locally by the
operator and there is no frame by which a relay could turn it on, so advertising it would tell
a relay something it cannot act on. Log frames may arrive from any device whose owner has
enabled diagnostics, and relays MAY discard them.

**A device holds no list of the machines it can wake.** There is nothing here for it to
declare and no frame by which a relay could give it one: every `wake` and every `probe` names
its MAC, and the caller is the side that knows which machines exist. §13 records why.

### `auth`

```json
{ "t": "auth", "proof_c": "3f2a9c81b4e05d7602ff1a8c9d3e4b57" }
```

### `enrol` — sent in place of `auth`, on first contact only

```json
{ "t": "enrol", "token": "a1b2…64 lower-case hex characters…7f" }
```

The **only** frame in this protocol that carries a token, sent at most once in a device's life
against a given relay. §3.1 sets out why the exception is defensible and the two rules a device
MUST satisfy before sending it; §3.4 sets out what a relay does with it. A device that has
already completed a handshake MUST send `auth`.

`token` is the 64-character lower-case hex form, not the raw bytes — the same form
`config-format.md` stores and `usbcfg`'s `SET_TOKEN` accepts. Relays MUST reject any other
length or alphabet as `bad_frame` rather than storing something a later HMAC cannot key with.

### `adopt` — optional, hosted services only

```json
{ "t": "adopt", "email": "someone@example.com" }
```

Sent after a successful handshake by a device that is carrying an account address and has not
yet been told it is adopted. It asks the relay to bind this device to that account.

This exists because the person setting up a device is standing in front of it with a phone and
no route to the internet — the setup access point has no upstream — so the only thing that can
carry their identity out of that moment is the device itself. The address is typed locally,
stored in the device's configuration, and offered on the next connection.

`email` is at most 128 bytes of UTF-8. A relay MUST NOT treat it as authenticated: it is text a
person typed into a captive portal, and establishing that they control that address is the
service's problem, not this protocol's. Relays that offer no accounts SHOULD ignore this frame.

The device repeats it once per connection until acknowledged, and MUST stop and erase the
address once it is. Retrying is deliberate: the first connection after setup is also the one
most likely to be interrupted by a Wi-Fi network still settling.

**A relay answers one `adopt` per connection.** A device offers it at most once per connection
and never retries a refusal on the same one (§5 `adopt_ack`), so a relay MAY drop every `adopt`
after the first on a connection unanswered. Ours does, because each one costs it account lookups
and a refused one costs a record. A device that offers a second address on the same connection
gets no answer to it. Our agent never does, from agent 0.36.4: when its `rekey` naming the
installer's account (`expect_owner`) is answered `unowned` (§5) after the connection's `adopt`
has gone, it saves that address and offers it first on the next connection. Agent 0.36.3 sent it
as a second `adopt` on the same connection, which our relay dropped.

On a relay that offers `rekey` (§5 `hello_ack`), a connection whose `adopt` goes out after the
handshake holds its `rekey` until that `adopt` is answered (§4 `rekey`).

Two optional fields extend the frame for services that hand out **enrolment tokens** — a
reusable credential an installer flag carries, so a fleet of software emitters can bind to one
account with nobody typing an address into each machine:

```json
{ "t": "adopt", "enrol_token": "rw_enrol_…", "host": "warehouse-07" }
```

`enrol_token` names an account the way `email` cannot: precisely, and with the account holder's
prior consent, because the token was minted by them and handed to the installer on purpose. A
frame carrying **both** a token and an email is a token frame — the token identifies an account
exactly, and the email would be a guess standing beside it. Like `email`, the token is at most
64 bytes and MUST NOT be treated as authenticated transport-side; it is a bearer credential,
and everything about validating it — existence, revocation, what the account's plan permits —
is the service's business.

`host` is advisory naming and nothing more: the machine's own idea of its name, offered so a
service that saves the machine can label it something better than a hardware address. It is
untrusted, like every name in §4 — display text, never an identifier, never matched against
anything.

**Relays without accounts ignore both fields.** They ride §10's rule that unknown fields are
ignored silently: a relay that has no account concept — or one that implements the email path
and nothing more — sees an `adopt` frame it already understands, ignores what it does not, and
answers exactly as it always did. A device offering a token to such a relay simply never
becomes adopted by it, which is the same correct outcome §12 records for `enrol` and `adopt`
as a whole.

### `rekey` — optional, agents only

```json
{ "t": "rekey", "id": "5e1c0a9b7d3f2468",
  "token": "c3d4…64 lower-case hex characters…9e", "expect_owner": "user@example.com" }
```

Replaces the device's token with `token`, over a connection the CURRENT token authenticated, and
answered `rekey_ack` (§5). Sent only after the handshake, and only to a relay whose `hello_ack`
carried `rekey` (§5); a relay offers that to software devices alone, so a dongle never sends this
frame.

It exists because an agent's token is a file on a computer, not flash behind a button. A copy of
that file taken while other accounts on the machine could read it authenticates as the machine
for as long as it holds the token. Replacing the token is how a device makes such a copy
worthless. Our agent does it on Windows from agent 0.36.3: when it has never replaced its token,
and on every connection while a replacement is saved and unanswered, or while the account its
installer named stands (`expect_owner`, below).

This is the second frame in this protocol that carries a token, and it is fenced differently from
`enrol` (§3.1). It travels only over a connection whose proof has verified, so the relay it
reaches already holds the device's current token and learns nothing it could not already
impersonate the device with.

| Field | Meaning |
|---|---|
| `token` | The replacement, in §2's form: 64 lower-case hex characters, from a real CSPRNG. |
| `id` | The first 16 hex characters of the SHA-256 of `token`'s TEXT (the 64-character string, not the raw bytes). The relay recomputes it, so a frame whose `id` and `token` disagree is refused; the answer names the swap it belongs to without naming the token. |
| `expect_owner` | Optional, at most 128 characters: the account the device's installer says it belongs to. Present, it makes the swap conditional on the device's account (§5 `rekey_ack`). It is untrusted text and identifies nothing by itself. |

**The device saves the replacement before it sends the frame.** Nothing is offered that is not
already on disk, so there is no moment at which the relay holds a token the device could lose.
An answer can still be lost with the connection, leaving the device unable to tell which token
the relay holds. So while a replacement is saved and unanswered, a device proves with the
REPLACEMENT first. When a relay refuses that proof (`hello_ack` `err: "auth"`, the connection not
closed `4002`), the device reads it as the relay holding the current token, and reconnects at once
proving with that one. Any other refusal says nothing about which token the relay holds, and the
same proof is made again after the ordinary backoff. If the
current token is refused too, the device tries the replacement again after its ordinary backoff
(§8), so a relay that refuses both is asked at the backoff's pace. A relay therefore sees, after a
lost `rekey_ack`, one proof failure followed at once by a good proof from the same device. That
is the expected shape of a swap that did not land, not an attack. A device that reconnects with
the old token offers the SAME replacement again, with the same `id`, which is why a relay answers
a replay (§5 `rekey_ack`).

**One `rekey` per connection.** A device sends at most one; a relay answers any later `rekey` on
the same connection `bad_frame` without reading it.

**After an `adopt`, the `rekey` waits for its answer.** A relay may work on two frames side by
side, and the account check (§5 `rekey_ack`) reads the account the device is on, so a `rekey`
sent beside an `adopt` can be judged before the adoption lands and refused `owner_mismatch` for
the very account the `adopt` was joining. From agent 0.36.4, on a relay that offers `rekey`:

- A connection sends at most one `adopt` (§4 `adopt`).
- When it sent one after the handshake, it offers its replacement only once the `adopt_ack` has
  arrived, whether that answer is `ok` or a refusal. It never sends `rekey` while that `adopt` is
  unanswered.
- An `adopt` left unanswered for 60 seconds ends the connection (close `1000`). The agent
  reconnects, asks again, and offers the replacement after that answer.
- A connection that sent no `adopt` after the handshake offers its replacement at once. If that
  replacement is answered `unowned` (§5), the connection's one `adopt` follows it, asking for the
  account the installer named.

A relay that answers `adopt` promptly, refusals included, therefore sees `adopt`, `adopt_ack`,
`rekey`, `rekey_ack` in that order on a connection whose `adopt` went first.

### `wake_result`

```json
{
  "t": "wake_result",
  "req_id": "8f14e45f-ea0b-4c1a-9f2d-6e3a7c1b5d90",
  "ok": true,
  "sent": 12,
  "ifaces": ["255.255.255.255:9", "192.168.1.255:9", "255.255.255.255:7", "192.168.1.255:7"]
}
```

`ifaces` lists every destination a datagram went to: the limited broadcast address and the
subnet-directed broadcast computed from the device's IP and netmask, each on ports 9 and 7.

**`sent` is exactly `ifaces.length × repeat`** — one datagram per destination per burst, with
`repeat` bursts 100 ms apart (§5, default 3). The example above is four destinations × three
bursts. This relationship is stated rather than left implied because `sent` is the number a
support conversation turns on, and a figure nobody can reproduce from the other fields is
worse than no figure: it looks authoritative and cannot be checked.

**These two fields carry most of the diagnostic value in this protocol.** The dominant
real-world failure is not that the device failed to send — it is that the packet never reached
the segment the target sits on. Twelve datagrams sent, with a subnet broadcast that does not
match the target's subnet, identifies that instantly and turns an unfalsifiable support ticket
into a five-second answer.

On failure: `{"t":"wake_result","req_id":"…","ok":false,"err":"no_link","sent":0,"ifaces":[]}`.

**A relay MAY answer several wakes for one machine together, marked `joined`.** This is the
relay's answer to whoever asked it for the wake, not a frame on this wire: a device sends one
`wake_result` per `wake`, as always, and never sends or reads `joined`. Ours does it because one
dashboard press sends the same wake more than once, seconds apart, and a dongle runs one command
at a time. A wake answered through another for the same MAC on the same connection carries its
own `req_id`, the other wake's outcome, and `joined: true`:

```json
{
  "ok": true,
  "req_id": "…",
  "sent": 12,
  "ifaces": ["255.255.255.255:9", "192.168.1.255:9", "255.255.255.255:7", "192.168.1.255:7"],
  "joined": true
}
```

- **A joined `ok` shares that wake's packets.** An `ok` for a MAC answers every other wake for
  the same MAC still waiting on that connection, with its `sent` and `ifaces`: the packet for the
  machine went out while they waited. A joined wake's own `wake_result`, if it comes later,
  changes nothing.
- **A joined failure shares that wake's refusal.** A `busy` (§6) for a MAC while another wake for
  the same MAC is still in flight on that connection joins that wake rather than being answered,
  and its caller then gets that wake's outcome when it lands: its packets, its refusal or its
  timeout. A wake that has joined another is not one a later `busy` can join, so two `busy`
  refusals for one machine are both answered `busy` at once, the first of them marked `joined`.
- Any other failure answers its own wake alone, and a wake for another MAC is never answered by
  this one.

`joined` is present only as `true`. A caller that does not know it reads an ordinary answer
(§10).

### `power_result`

```json
{ "t": "power_result", "req_id": "…", "ok": true, "action": "sleep" }
```

Answers `power` (§5). `action` echoes the action the device is carrying out, so a caller reading
a transcript can see what was accepted rather than inferring it from the request it sent.

**`ok: true` means accepted and about to run — never completed — and no implementation can make
the stronger claim.** The action being acknowledged tears down the process that would have sent
the acknowledgement: a suspend stops the machine mid-write, a shutdown ends the program, and a
restart does both. So a device MUST send `power_result` and give it time to reach the wire
*before* it acts, and a relay MUST NOT read `ok: true` as evidence that a machine is now asleep.

What actually confirms the outcome is the connection dropping shortly afterwards, which is the
same evidence a relay already has for every other reason a device goes away. That is weaker than
an acknowledgement and it is the truth: the alternative is a frame that can only be sent by a
process that is still running, which is precisely the state the command exists to end.

On failure: `{"t":"power_result","req_id":"…","ok":false,"err":"no_privilege","action":"shutdown"}`.
A failure is reported before anything is attempted, so it is safe to retry.

### `rdp_enable_result`

```json
{ "t": "rdp_enable_result", "req_id": "…", "ok": true, "note": "firewall group enabled" }
```

Answers `rdp_enable` (§5). On success the only other field is `note`, which names which of the
two firewall paths succeeded — `firewall group enabled` for the built-in Remote Desktop rule
group, `firewall rule added` for the device's own explicit fallback rule (§5 says when the
fallback runs). The two leave different artefacts behind in the machine's firewall console, and
the reply is the only place that answer survives for whoever diagnoses the machine later. There
are no other success fields: the command has one outcome and it either happened or it did not.

**`ok: true` means the change is DONE — the exact opposite of `power_result` above, and the
difference is not an inconsistency between the two.** `power_result` precedes its action only
because the action destroys the process that would otherwise send it; that is the strongest claim
available there, not a preference. Nothing about enabling a listener destroys anything. The device
is still running, still connected, and still able to say which of the settings actually landed —
so a device MUST do the work first and report it, and MUST NOT send this frame as an acceptance.

The reason to insist is what the answer is used for. "Remote Desktop is on" is a sentence somebody
acts on by opening a client against a machine they cannot see; if it means "we asked", the failures
show up as a client that hangs, from a machine that looks switched off. An acceptance here would be
throwing away an answer the device already has.

A relay MUST NOT read `ok: true` as evidence that the machine is reachable *from where the relay
is*. What the device is reporting is the state of the machine's own settings, and reaching it is
still a matter of the network in between.

On failure, `err` carries a §6 code — `unsupported`, `no_privilege`, `busy` or `internal` — and two
optional fields say what a code cannot:

```json
{ "t": "rdp_enable_result", "req_id": "…", "ok": false, "err": "internal", "step": "firewall",
  "note": "the Windows Firewall still blocks Remote Desktop — netsh said: No rules match…" }
```

`step` names which part of the work stopped, and it is worth carrying because **the states these
failures leave behind are genuinely different**:

| `step` | What the machine is left in |
|---|---|
| `policy` | Nothing changed. It stopped at the setting that admits Remote Desktop at all. |
| `nla` | Nothing was opened. The device requires authentication *before* it admits connections (§5), so a stop here leaves the machine no more open than it was found. |
| `firewall` | **Remote Desktop is now ON, and the firewall still drops it.** The machine will accept a connection the moment its firewall lets one through; until then a client sees exactly what it would see if the machine were switched off. |

The `firewall` row is why the field exists. A caller that flattened these three into "it failed"
would send somebody to diagnose a dead machine that is in fact listening — and would leave the
half-changed state unreported, which is the one outcome the owner has to know about to act.

`step` is omitted where the device cannot attribute the failure; a caller MUST NOT infer a state
from its absence, and MUST NOT treat an unrecognised value as one of the three.

`note` is one short sentence for a person: the tool's or the policy's own words, not a paraphrase,
because whoever has to fix the machine is better served by what Windows actually said. It is
untrusted like every string in §4 — a relay SHOULD bound it and MUST NOT interpret it — and a
device MUST keep it well inside §1's 2048-byte frame limit. Reference behaviour is 300 characters.

A device MUST answer a second `rdp_enable` that arrives while one is running with `busy` rather
than queueing it, on the same grounds as `scan`: two interleaved runs could read a half-applied
machine as a settled one.

A device that receives an `rdp_enable` with no `req_id` answers **nothing at all** — `req_id` is
echoed verbatim and a frame without one has nowhere for an answer to go. Same rule as `wake` and
`power`, same silence.

### `wake_prepare_result`

```json
{ "t": "wake_prepare_result", "req_id": "…", "ok": true,
  "steps": { "fast_startup": "done", "adapter": "done" },
  "note": "the driver's magic-packet setting takes effect after the adapter restarts or the next boot" }
```

Answers `wake_prepare` (§5), **after** the work — `rdp_enable_result`'s rule exactly: nothing
about writing power settings destroys the process that replies, so `ok: true` means the
machine's wake settings ARE what the caller asked for, never that a request was accepted.

`steps` is the per-step ledger, always present with both members, each one of three values:

| Value | Meaning |
|---|---|
| `done` | The device changed the setting. |
| `already` | The setting was already right; nothing was written. |
| `failed` | The device could not put the setting right. |

`already` counts toward success — the caller asked for a machine in this state and has one, and
"changed nothing" is the evidence a previous attempt landed. **`ok` is `false` exactly when
either step is `failed`**, with `err` carrying a §6 code (`unsupported`, `no_privilege`, `busy`
or `internal`); both steps still arrive on failure, because a caller must see which half to
diagnose AND whether the other half landed — a machine with Fast Startup now off but an adapter
that will not arm is half-repaired, and flattening that into "it failed" hides a repair that
happened. An unrecognised step value MUST be treated as `failed`, never as a success.

`note` carries the one truth a success must not bury. On Windows, a changed driver property is
read at driver start, so it takes effect only after the adapter restarts or the machine next
boots — and a device MUST NOT restart the adapter itself, because its own relay connection runs
over that adapter and the restart would cut the socket mid-reply, turning a repair into an
outage. The note says so in a person's words. On Linux, the settings take effect at once and the
note is sent only when NetworkManager's profile could not be updated — the device itself
re-applies the setting at every start and resume then, and the note says so. On macOS the
setting takes effect at once and a success carries no note. On failure it carries the failing
step's own sentence instead. Untrusted like every string in §4; bounded well inside §1's
ceiling.

A second `wake_prepare` while one runs is answered `busy` rather than queued (`rdp_enable`'s
grounds), and a frame with no `req_id` is answered nothing at all — the same silence as every
acting command here.

### `wake_pattern_off_result`

```json
{ "t": "wake_pattern_off_result", "req_id": "…", "ok": true,
  "note": "Wake on pattern match is off for the adapter's next start; it takes effect after the adapter restarts or the next boot" }
```

Answers `wake_pattern_off` (§5), **after** the work, `wake_prepare_result`'s rule: switching a
driver setting off destroys nothing, so `ok: true` means no physical adapter is left with Wake on
pattern match on. An adapter that already had it off counts, so a machine with nothing to switch
answers `ok` with no `note`.

On success `note` says when the change takes effect: a driver reads the setting when it starts,
and the device never restarts an adapter itself (§5 `wake_prepare`), so the setting holds from
the adapter's next restart or the machine's next boot. `ok: false` carries `err` — `unsupported`
(the platform has no such setting the device can switch), `no_privilege`, `busy` or `internal` —
and `note` carries the failing adapter's own sentence. The adapters that could be switched still
were: one adapter's refusal does not stop the others. `note` is untrusted like every string in
§4; a relay keeps one line of it (ours, 160 characters).

After any attempt the device sends a `report` (§4) whose connect facts were read afresh, so
`wakeOnPattern` says what the attempt left: an adapter that was switched leaves the list, and one
that refused stays on it.

### `ssh_setup_result`

```json
{ "t": "ssh_setup_result", "req_id": "…", "ok": true, "listening": true, "port": 22,
  "steps": [
    { "step": "install",  "outcome": "already", "detail": "an SSH server is already installed" },
    { "step": "service",  "outcome": "done",    "detail": "ssh.service is running and starts at boot" },
    { "step": "key",      "outcome": "done",    "detail": "the key is authorised for the console user" },
    { "step": "auth",     "outcome": "done",    "detail": "password sign-in is off and key sign-in is on" }
  ] }
```

Answers `ssh_setup` (§5), **after** the work — `rdp_enable_result`'s rule exactly: nothing about
installing a daemon and appending a key destroys the process that replies, so `ok: true` means
SSH IS set up on this machine, never that a request was accepted.

`steps` is the per-step ledger, an ARRAY in the fixed order `install`, `service`, `firewall`,
`key`, `auth`, each entry carrying `step`, `outcome` and an optional `detail` in the command's
own words. The three outcomes are `wake_prepare_result`'s: `done` (the device changed
something), `already` (it was already right; nothing was written), `failed` (it could not be put
right). An unrecognised outcome MUST be treated as `failed`.

Unlike `wake_prepare_result`'s ledger this one is **not always complete, and its incompleteness
is the report**: a sequence STOPS at the first failed step, and the steps that never ran are
ABSENT rather than present with some third value, because reporting a step nobody attempted
would be a claim about a machine nobody looked at. A step a platform has nothing to do for is
also absent — Linux and macOS carry no `firewall` step at all (§5 says why) — so a reader
MUST key on `step` and MUST NOT read the array positionally. An EMPTY array means nothing was
attempted, which is what a refused `public_key` looks like.

`already` counts toward success, `wake_prepare_result`'s rule and for its reason. **`ok` is
`false` exactly when a step is `failed` or the key was refused before the machine was touched.**

`listening` and `port` are the `connect` block's own `sshListening` and `sshPort`, RE-READ after
the sequence rather than served from a cache, so this one frame says whether the daemon is
actually answering. `listening` is a boolean or absent, absence meaning the device could not
tell — never rendered as `false`, which is a different answer and the one that sends somebody
looking. They ride a failure as well as a success, because "we could not set it up AND nothing is
listening" is a different sentence from "we could not set it up".

`err` accompanies `ok: false` and is one of: a wall word from the `sshSetupWall` vocabulary
(§5) where one applies; `bad_key` where the `public_key` was not exactly one OpenSSH public-key
line, decided BEFORE anything on the machine was touched; `busy` (§6) where another SSH command
is in flight; and otherwise the failing step's own `detail`. Untrusted like every string in §4,
and bounded well inside §1's ceiling — a device MUST trim its own reply rather than send an
over-limit frame, and SHOULD trim the details of steps that did not fail before it trims the one
that did.

A second `ssh_setup` while one runs is answered `busy` rather than queued, and so is an
`ssh_toggle`: the two commands move the same service, so they share one lock. A frame with no
`req_id` is answered nothing at all — the same silence as every acting command here.

### `ssh_toggle_result`

```json
{ "t": "ssh_toggle_result", "req_id": "…", "ok": true, "listening": false, "port": 22 }
```

Answers `ssh_toggle` (§5), after the work, on `ssh_setup_result`'s reasoning. There is
deliberately NO per-step ledger: a toggle is one state change with one answer, where a set-up is
a sequence whose halves can land separately. `listening` and `port` are re-read the same way, so
a caller that asked for "off" can see that nothing answers any more.

`err` accompanies `ok: false`: a wall word where one applies, `bad_frame` (§6) where the frame
carried no `on` member — a machine switched off because a field was missing is the accident that
refusal exists to prevent — `busy`, or the failing command's own sentence.

### `ssh_password_signin_result`

```json
{ "t": "ssh_password_signin_result", "req_id": "…", "ok": true, "password_auth": true }
```

Answers `ssh_password_signin` (§5), **after** the work, on `ssh_setup_result`'s reasoning:
rewriting a configuration file and restarting a daemon does not destroy the process that replies,
so `ok: true` means the machine's password posture has already moved.

`password_auth` is what the DAEMON says about password sign-in afterwards — the `connect` block's
own `sshPasswordAuth`, re-read on this same second rather than inferred from the write, so a
caller learns from one frame whether the change landed. It is ABSENT where the daemon could not be
asked, on that member's rule exactly: `ok: true` still means the work was done, and an absent
`password_auth` means the daemon was not in a position to confirm it. **A reader MUST NOT render
its absence as `false`.**

`err` accompanies `ok: false` and is one of `not_ours`, `no_key` (§6), `no_privilege`, `busy`,
`bad_frame` where the frame carried no `on` member, `unsupported`, or the failing operation's own
sentence in the machine's words.

### `ssh_key_mint_result`

```json
{ "t": "ssh_key_mint_result", "req_id": "…", "ok": true,
  "public_key": "ssh-ed25519 AAAAC3Nz… roosterwake PHIL",
  "fingerprint": "SHA256:4kA6…", "path": "C:\\Users\\phil\\.ssh\\id_ed25519_roosterwake",
  "account": "PHIL\\phil", "outcome": "existing", "repaired": ["key_mode", "owner"],
  "ssh_url_handler": "Termius", "ssh_client": true }
```

Answers `ssh_key_mint` (§5), **after** the work — `ssh_setup_result`'s rule exactly: writing two
files in somebody's profile does not destroy the process that replies, so `ok: true` means a key
EXISTS at `path`, never that a request was accepted.

`outcome` is `created` or `existing`, and `existing` is a first-class success rather than a
flavour of failure: "changed nothing" is the evidence an earlier press landed, and pressing the
button twice is a thing people do.

`repaired` rides an `existing` outcome and names what the pass had to PUT BACK about the files the
device itself created, from the closed vocabulary `dir_mode`, `key_mode`, `public_mode`, `owner`
and `acl`. It is a POSITIVE FINDING: a device that repaired nothing MUST omit it rather than send
an empty list, so its presence always means somebody's file was changed. Each word appears at most
once however many of the three paths it was put right on — an owner wrong on the key, on its
public half and on the directory around them is one drift and one repair, and naming it three
times would report the mechanism rather than the state. It rides a REFUSAL too, where it says how
far the repair got before the machine stopped it: a repair made on the way to a failure was still
made. A caller SHOULD show it, and a service SHOULD keep it: a permission change made on somebody's
computer with no trace anywhere is one nobody can audit afterwards.

`public_key` is the WHOLE `authorized_keys` line, comment included, which is the form the target
machine has to be given it in — a caller passes it to `ssh_setup` unchanged. `fingerprint` is
OpenSSH's own `SHA256:…` spelling, unpadded, so a person can compare it against what their own
machine prints without translating anything. A device MUST derive both from the private file
rather than from any `.pub` beside it: those two can disagree, and only one of them is what the
machine will sign in with.

`account` names who the key was minted for — `DOMAIN\user` on Windows, the bare account name
elsewhere. A caller SHOULD show it: a person can see for themselves that a key exists, and cannot
see that it went to the wrong account.

`path` rides a success as information and the `foreign_key_at_path` refusal as the REMEDY. In that
refusal it is the only actionable thing in the frame, and a device MUST send it.

`ssh_url_handler` and `ssh_client` are the two-way discovery facts §5 describes, and describe the
machine that ran the command rather than any target. Both are positive findings or absent: a
reader MUST NOT render a missing `ssh_url_handler` as "no handler" — macOS declares it absent by
design — and MUST NOT render a missing `ssh_client` as `false`.

`err` accompanies `ok: false`: `no_user_session` where no session on the machine has a user in it,
`foreign_key_at_path` (with `path`) where a file the device did not write is in the way, `busy`
where a mint is already running, `unsupported` from a device with no mint, and otherwise the
failing operation's own sentence, one line and bounded well inside §1's ceiling — an access the
device could not put back is one of those sentences, and a key whose access is wrong MUST NOT be
answered `ok: true` with a public half, because a caller would show a connection line for a
sign-in that cannot work.

**The reply is bounded, and a device that must trim gives up the least useful field first.** Every
field here is short on an ordinary machine — an ed25519 line and its fingerprint are fixed width —
but a home directory on a network path is not, and a frame over §1's 2048 bytes costs a `1009`
close and takes the device off the network to report a result nobody receives. The handler goes
first (the connection line works without it), then the account, then the repair ledger — which
the device's own log keeps whatever the frame carries — and then the path and the error word; the
key and its fingerprint are never given up, because a frame that arrives without them was not
worth sending.

### `ssh_keys_list_result`

```json
{ "t": "ssh_keys_list_result", "req_id": "…", "ok": true,
  "path": "/home/phil/.ssh/authorized_keys",
  "keys": [
    { "fingerprint": "SHA256:4kA6…", "type": "ssh-ed25519", "comment": "roosterwake PHIL" },
    { "fingerprint": "SHA256:9tR2…", "type": "ssh-rsa" }
  ],
  "dropped": 0 }
```

Answers `ssh_keys_list` (§5): what the device's host machine currently authorises, one entry per
key line of the file OpenSSH reads.

**This is what makes a revocation possible at all.** The minted key's per-machine comment exists
so a person can delete one line to revoke one machine — and without this frame the only way to
delete that line is to sign in over SSH and edit the file, which is exactly what somebody locked
out cannot do.

**No key bodies, ever.** A fingerprint identifies a key exactly, is what `ssh_key_revoke` names,
and is what `ssh-keygen -l` prints on the person's own machine. A body is several hundred bytes
inside a frame with a 2048-byte ceiling and identifies nothing more. `fingerprint` is OpenSSH's
own unpadded `SHA256:…` spelling and a device MUST NOT invent another.

`type` is the algorithm as the line names it. `comment` is whatever the line carried, and it is
untrusted display text under §4's rule: it is what makes "one line per machine" legible, it is
never an identifier and a device MUST NOT match on it.

**Lines the device did not write are listed like any other.** This is a view of the machine's real
state, not of any service's bookkeeping — a key somebody added by hand is exactly the key a person
opening this list needs to see. A caller that knows nothing about a fingerprint states its origin
as unknown rather than omitting the row.

**There is no per-line time, and a device MUST NOT invent one.** An `authorized_keys` file records
none: the only timestamp the machine holds is the file's own, which is the same for every line in
it and would be a value each row had not earned. A caller that wants to say when a key appeared
takes it from its OWN record of installing that fingerprint, and says nothing for a key it has no
record of — which is the only answer available for one somebody added by hand.

`path` names the file that was read, and a caller SHOULD show it. On Windows it is the machine-wide
administrators file, and a person who cannot find a key from their own `~/.ssh` in the list
deserves to know which file the answer is about rather than conclude the key is gone.

`keys` is `[]`, never null, on a machine that authorises nothing — including one whose file does
not exist, which is a SUCCESS and not a refusal: a machine that has never been set up authorises
nothing, and that is an answer. A file that exists and cannot be READ is the refusal, because the
two send a person to different places.

**`dropped` is how many entries were left out to fit §1's ceiling, and a caller MUST say so.** At
roughly ninety bytes an entry about twenty fit, and a real `authorized_keys` on a shared machine
overruns — which is exactly the machine somebody opens this list to audit. A device gives up what
a reader needs least first: the COMMENTS, longest first and dropped whole rather than shortened,
because a comment is display text whose absence reads as "unknown" while half of one is a claim
about which machine a key belongs to; then the path; and only then whole entries, from the tail,
each counted into `dropped`. **A key list that silently hides a key is the failure this frame
exists to prevent** — the hidden key is one nobody can revoke, and the list would be evidence that
it is not there.

`err` accompanies `ok: false`: `no_user_session` where there is no account whose file could be
read, `unsupported` from a device with no such file to read, and otherwise the failing read's own
sentence.

### `ssh_key_revoke_result`

```json
{ "t": "ssh_key_revoke_result", "req_id": "…", "ok": true,
  "fingerprint": "SHA256:4kA6…", "path": "/home/phil/.ssh/authorized_keys",
  "outcome": "removed" }
```

Answers `ssh_key_revoke` (§5), **after** the work — `ssh_setup_result`'s rule: rewriting a file
does not destroy the process that replies, so `ok: true` means the file on disk no longer
authorises that key.

`outcome` is `removed` or `not_found`, and **`not_found` is a SUCCESS**. The caller asked for a
machine that does not authorise that fingerprint and has one; making it a refusal would send
somebody looking for a fault where there is none.

`fingerprint` is echoed so a caller with several in flight can tell which was answered, and `path`
names the file, on the list's reasoning.

`err` accompanies `ok: false`: `bad_fingerprint` where the frame named something a key could never
be identified by, `no_user_session`, `busy` while another SSH command is in flight, `unsupported`,
and otherwise the failing operation's own sentence.

### `ssh_alias_result`

```json
{ "t": "ssh_alias_result", "req_id": "…", "ok": true,
  "alias": "office-pc", "path": "C:\\Users\\phil\\.ssh\\config",
  "outcome": "written", "account": "PHIL\\phil" }
```

Answers `ssh_alias` (§5), after the work. `outcome` is `written` or `already`, and `already` is a
first-class success on `ssh_key_mint_result`'s reasoning: a block that is already there and says
what the device would have written is the evidence an earlier press landed.

`alias` is the name a person types after `ssh`. `path` is the config file, and it rides every
refusal as the REMEDY — `alias_taken` and `alias_shadowed` both mean "open this file and look at
it". `account` is whose config file was written, on `ssh_key_mint_result`'s reasoning.

`err` accompanies `ok: false`: `bad_alias` for values the device will not write into a config
file, `alias_taken` where a `Host` block of that name names something else, `alias_shadowed` where
an earlier block would supply one of the block's own keywords first, `no_minted_key` where there
is no key at the path the block would name, `no_user_session`, `busy`, `unsupported`, or the
failing operation's own sentence. **Every one of them costs the alias and nothing else**: the
`-i` form of the connection line needs no alias and always works, and a caller falls back to it.

### `ssh_key_forget_result`

```json
{ "t": "ssh_key_forget_result", "req_id": "…", "ok": true,
  "fingerprint": "SHA256:…", "account": "PHIL\\phil",
  "path": "C:\\Users\\phil\\.ssh\\id_ed25519_roosterwake",
  "outcome": "forgotten", "removed": ["key", "ppk", "public", "alias"] }
```

Answers `ssh_key_forget` (§5), **after** the work, on `ssh_key_mint_result`'s reasoning: nothing
about unlinking two files destroys the process that replies, so `ok: true` means the key is NOT on
this machine.

`outcome` is `forgotten` or `already`, and **`already` is a success**: nothing stood at the path,
so the key is gone whichever key it was. A second press, or a press on a machine whose owner
deleted the files by hand, lands there.

`removed` names what this press actually took away, from the closed vocabulary `key` (the private
half), `ppk` (the PuTTY twin beside it), `public` (the public half) and `alias` (the
`~/.ssh/config` block naming it), in the order it went — the two copies of the credential first,
because if only some of the acts can happen those are the ones that matter. **It is `[]`, never
`null`**, and it rides a REFUSAL as well as a success — a forget that removed the key and then
could not rewrite the config file has still changed the machine, and a caller that only read it on
success would show nothing about a machine that moved.

`account` is the account as this machine spells it and `path` is where the key was looked for, so
a caller can say which profile the key came out of.

`err` accompanies `ok: false`: `bad_frame` (§6) for a frame with no `fingerprint`, one that is not
a `SHA256:…` fingerprint, or no `user`; `no_such_user` where the account does not resolve on this
machine; `not_that_key` (with `path`) where what stands at the mint's path is not the key named
and NOTHING was touched; `no_privilege` where the operating system refused the unlink; `busy`
while a mint or an alias is running; `unsupported`; or the failing operation's own sentence.

### `ssh_launch_result`

```json
{ "t": "ssh_launch_result", "id": "…", "ok": true, "client": "putty" }
```

```json
{ "t": "ssh_launch_result", "id": "…", "ok": false, "client": "putty",
  "reason": "no_session", "error": "nobody is signed in at this machine" }
```

Answers `ssh_launch` (§5), **after** the launch, on `ssh_setup_result`'s reasoning: nothing about
opening a client destroys the process that replies, so `ok: true` means the operating system
ACCEPTED the launch rather than that a request was received.

**`ok: true` does not mean the person is connected.** The client is detached — the device starts it
and never waits for it — so a refused host key, a wrong password or a machine that is not
listening is between them and the client from that moment on. What the device promises is the
window.

**It does not use §6's `err` shape, and that is deliberate.** Every other result in this document
reports a device that tried to change its machine; this one reports whether a window appeared in
front of a person who is looking at a browser on that same machine, and the four answers that
question has are closed and small enough to be the whole reply:

- **`no_session`** — nobody is signed in at the device's machine, so there is nowhere a window
  could open. A statement about the machine now, not about what it has installed.
- **`not_installed`** — the client is not on the machine, or is on it with no terminal emulator to
  open it in. The `sshClients` fact says this before anybody presses, and this is what a press
  gets when that fact has gone stale.
- **`refused`** — a field failed validation, and NOTHING was launched. `error` names the field.
- **`failed`** — the launch was attempted and the operating system refused it. `error` carries the
  operating system's own sentence.

`reason` and `error` ride `ok: false` and nothing else; a service that meets a `reason` outside
the four MUST treat it as `failed` rather than render it. `client` is echoed on BOTH branches,
because a card with two buttons has to know which one answered.

`id` is the command's `id`, echoed verbatim — this pair uses `id` rather than §2's `req_id`, and a
device MUST NOT answer a frame that carries none, because there is nowhere for the answer to go.

### `awake_result`

```json
{ "t": "awake_result", "req_id": "…", "ok": true, "held": true, "until": 1756400000 }
```

Answers both `hold_awake` and `release_awake` (§5) — one frame type, because the two commands
report the same fact: whether a keep-awake hold now stands, and until when.

**Sent after the work, on `rdp_enable_result`'s reasoning rather than `power_result`'s.** Nothing
about staking or clearing an idle hold destroys the process that replies — a machine held awake
is a machine that is conspicuously still running — so `ok: true` means the state is **set**,
never that a request was accepted. The sentence a caller builds from it, "this machine will stay
up until then", has to be true when it is printed.

`held` says which state was set: `true` with `until` for a placed hold, `false` with no `until`
for a release. `until` is unix seconds, the deadline the device actually armed — a caller SHOULD
read it back rather than recomputing `now + seconds` on its own clock, because the device's clock
is the one the deadline lives on.

A release that finds no hold standing is still `ok: true, held: false`: it cleared a state that
was already clear, and there is deliberately no error for it — the caller asked for a machine
that may sleep, and has one.

On failure: `{"t":"awake_result","req_id":"…","ok":false,"err":"bad_frame","held":false}`. A
failed hold changes nothing — no state was set, no deadline armed — so it is safe to retry.

### `session_result`

```json
{ "t": "session_result", "req_id": "…", "ok": true, "running": true,
  "env_url": "https://claude.ai/code?environment=env_01AB23CD", "workspace_id": 7,
  "started_at": 1756480000, "hold_until": 1756494400 }
```

Answers both `session_start` and `session_stop` (§5) — one frame type, the `awake_result`
precedent: the two commands report the same fact, whether a remote AI session now runs on this
machine, and under what URL.

**Sent after the work, on `rdp_enable_result`'s reasoning rather than `power_result`'s.**
Nothing about launching or killing the session destroys the process that replies — the session
is a child, detached on purpose — so `ok: true` on a start means the session is **running** and
`env_url` was read from the CLI's own output, never assembled from anything else. The sentence
a caller builds from it — "continue coding at this URL" — has to be true when it is printed.

`running` says which state was set: `true` with the session's facts for a start, `false` with
none of them for a stop. A stop that finds nothing running is still `ok: true, running: false`
— the caller asked for a machine with no session, and has one; `release_awake`'s idempotence
rule exactly.

`started_at` and `hold_until` are unix seconds on the **device's** clock, the clock the
deadlines live on — read back, never recomputed on the caller's. `hold_until` is the same
deadline the `awake` machinery reports as `awake_until`: a session start stakes the one
keep-awake hold, replacing any hold already standing (§5 `session_start` says why that is the
right rudeness).

On failure: `{"t":"session_result","req_id":"…","ok":false,"err":"…","running":false}`, with
the `err` vocabulary of §6's session table. `detail` rides only on `err: "session_failed"` —
one line of the CLI's own words, the tool's sentence rather than a paraphrase, untrusted like
every string in §4, bounded by the device (reference behaviour is 200 characters) and well
inside §1's frame ceiling. A failed start changes nothing — no process left running, no hold
staked, no state recorded — so it is safe to retry.

### `status_result`

```json
{
  "t": "status_result",
  "req_id": "…",
  "rssi": -52,
  "uptime_s": 84321,
  "ip": "192.168.1.42",
  "netmask": "255.255.255.0",
  "fw": "2.0.0",
  "reset_reason": "power_on"
}
```

`ip` and `netmask` are the two fields worth reading together: the subnet broadcast a wake goes
to is computed from them, so a target on a different subnet is visible here before anybody
sends a packet.

A device that advertises `power` MAY add a `machine` block describing the host it runs on:

```json
"machine": { "host": "studio-pc", "os": "windows 10.0.26200", "wake_from_off": "no",
             "wake_note": "Fast Startup is on", "sessions": 1 }
```

| Field | Meaning |
|---|---|
| `host` | The machine's own name, for display. Untrusted, like every name in §4. |
| `os` | Operating system and version, one short string. |
| `wake_from_off` | `yes`, `no` or `unknown` — can this machine be woken again once it is fully off? |
| `wake_note` | One sentence (at most 200 characters) naming what the device actually found, when it found something. |
| `sessions` | Interactive user sessions, or absent when the device cannot tell. |

`wake_from_off` is the field this block exists for, and it is a **safety** field rather than a
diagnostic one. Waking a machine is harmless; shutting one down can make it unwakeable, because
wake-from-S5 is frequently disabled in firmware and, on Windows, Fast Startup turns a shutdown
into a hybrid hibernate that most adapters will not wake from. A caller that offers "shut down"
without reading this is offering to strand somebody's machine somewhere they cannot reach it.

`unknown` is a first-class answer and MUST NOT be rendered as either of the other two. The tools
that read these settings are not present on every system and do not always answer honestly; a
device that cannot tell says so, and a caller that guesses on its behalf will eventually guess
wrong in the direction that costs a journey.

How a device arrives at the answer is its own business; for the record, our Windows agent
derives it since 0.16.1 from the network adapters themselves rather than from Fast Startup
alone. Fast Startup on is still `no`, on Microsoft's documentation that a hybrid shutdown is the
transition on which Windows explicitly disables wake-on-LAN. With it off, an adapter counts when
it is wired, its driver is set to wake on a magic packet, the deepest wake state Windows recorded
for it from the firmware reaches S4, and the driver's own shutdown-wake switch (`S5WakeOnLan` on
Realtek silicon, `EnablePME` on Intel's) is on — `yes` if any adapter counts, `no` if none can (a
Wi-Fi-only machine is `no`: a radio holds no association through a power-off), and `unknown` for
a wired adapter whose vendor's switch the agent cannot name, because not knowing a spelling is
not evidence about hardware. The note names the adapter that settled it and why.

`sessions` is advisory and exists so a caller can say "somebody is logged in" before it shuts a
machine down. It counts sessions, never people, and never reports who they are.

A device that advertises `awake` adds **`awake_until`** — unix seconds — while a keep-awake hold
stands, and omits it otherwise:

```json
"awake_until": 1756400000
```

This is the honest oracle for a dashboard, and the reason it exists beside `awake_result.until`:
the reply was true when it was sent, but the hold it reported may since have been replaced,
released or expired, and this field says what stands **now**. Absence means no hold — never
"cannot tell", because the device is the side that owns the deadline.

A device that advertises `session` adds a **`session`** block while a remote AI session runs,
and omits it otherwise — `awake_until`'s reasoning, one member over:

```json
"session": { "workspace_id": 7, "env_url": "https://claude.ai/code?environment=env_01AB23CD",
             "started_at": 1756480000, "hold_until": 1756494400 }
```

A `session_result` was true when it was sent, but the session it reported may since have been
stopped, died on its own, or outlived an agent restart — the session deliberately survives one
(§5 `session_start`) — and this block reports what stands at the moment of asking, from state
the device verified against the actual process at startup. Absence means no session; never
"cannot tell".

A software device — one that runs ON a machine rather than beside it — also reports a
**`connect`** block: the facts an owner needs to reach the machine from outside (its bare
`user`, the addresses worth typing, whether Remote Desktop is on and listening, whether an SSH
daemon is listening and on which port, the remote-desktop tools installed under `remoteTools`
— a closed vocabulary: `chrome-remote-desktop`, `anydesk`, `parsec`, `rustdesk`, `teamviewer`,
`sunshine` — whether the Chrome Remote Desktop host is running and signed in under `crdHost`,
whether each remote-desktop host on the machine is running and ready to take a connection under
`hosts`, and the wake-readiness members §5 `wake_prepare` describes). Its members are camelCase,
and every one is optional under `machine`'s rule: an absent member means the device could not
read the fact, never a guess.

**`addresses`** is ordered too, and a device MUST order it: an overlay address in the CGNAT
range 100.64.0.0/10 — a mesh address, the one that reaches the machine from anywhere — before an
RFC 1918 LAN address, and within each of those the addresses of the machine's interfaces in
`hello.macs`'s own wake order, an interface with no hardware address of its own last. So the
first entry is the address worth offering first, and the first LAN address belongs to the
interface a wake is aimed at rather than to whichever one the operating system enumerated first
— which is the difference between naming a laptop's wired address and naming the wireless one
that goes away the moment its owner unplugs the dock. A device that could not read its addresses
omits the member, and a device whose interfaces are up while none holds an address yet — the
seconds after a resume, before a lease arrives — MUST omit it rather than send an empty list,
and SHOULD re-read sooner than its usual cadence rather than serving that reading until the
cadence next comes round.

The SSH pair (agent 0.19.0), read on Windows, macOS and Linux alike: **`sshListening`**
(boolean) is whether a TCP listener is up on the SSH port right now, and **`sshPort`**
(integer, 1–65535) is the port the machine's `sshd_config` names — 22 when it names none.
Both are omitted when there is no `sshd_config` to read, so a missing pair is "no SSH daemon
we could find", never "port 22, not listening". They are `rdpListening`/`rdpPort` for the
second daemon, and a dashboard that shows one pair beside the Remote Desktop facts shows the
other in the same place.

**`sshClients`** (agent 0.33.0) is which SSH clients the device can OPEN on its own machine, from
the closed vocabulary `putty`, `winscp`, `ssh`, `sftp`, `vscode`, always in that order. It is the
fact beside `ssh_launch` (§5), and unlike every other SSH member here it describes the machine
somebody is SITTING AT rather than a machine they are reaching — a service reads it for the device
its dashboard is being read on (§11.1) and offers those buttons and no others.

A client is listed when it is installed AND openable, which is one question rather than two: a
command-line client needs a window put round it, and a machine with no terminal emulator to open
one in is a machine where pressing the button could only answer `not_installed`. `putty` and
`winscp` are Windows programs and are never listed elsewhere.

**`vscode`** (agent 0.36.0) is Visual Studio Code opened on the TARGET through its own remote-SSH
extension, and it is listed only where BOTH the editor and that extension are present: the editor
alone cannot open a machine over SSH, so a device that listed it on the program's presence would
be offering a button that opens a local window and connects to nothing. It is the one word here a
service cannot fall back from — the others each have a command line a person can be handed
instead, and this client's whole mechanism is an argument inside the program — so a service that
does not see the word MUST leave the choice out rather than offer it disabled.

**An empty array is a FINDING and an absent member is not.** `[]` means the device looked and this
machine has no SSH client; the member missing means it could not look — a device with no launcher,
or one that advertises no `sshlaunch`. A service MUST NOT render the absence as an empty list: the
two lead to different sentences, "no SSH client on this computer" against "we cannot tell from
here", and only one of them is an instruction to install something.

Three of them answer a LIVE question, and are specified here because a dashboard acts on them
the moment they arrive:

```json
"connect": { "os": "windows", "user": "phili", "remoteTools": ["chrome-remote-desktop"],
             "activeSession": true, "activeSessionKind": "chrome-remote-desktop" }
```

**`activeSession`** (boolean) is whether a remote session of ANY kind the device knows how to
see is connected and active right now — the state that genuinely keeps a machine from
sleeping, and the one a dashboard swaps its keep-awake meter for an "in use" chip on. A merely
signed-in console — somebody who locked the screen and walked away — MUST NOT be reported as
one: nothing about that session keeps the machine awake, and "in use" against it would be a
confident answer to the wrong question. Absent means the device could not read it; `false`
means it looked and found none. It began as Windows Remote Desktop alone, and that was found
wanting on the machine the chip was built for: Chrome Remote Desktop streams the console over
WebRTC and creates no Windows remote session, so its owner connected by it and the chip never
fired. Since agent 0.16.2 it covers every tool the device can see a live connection for, and
gains a companion:

**`activeSessionKind`** names which — exactly one of `rdp`, `claude-code`, `ssh`,
`ssh-transfer`, `chrome-remote-desktop`, `anydesk`, `parsec`, `rustdesk`, `teamviewer`,
`sunshine`: Remote Desktop, a Claude Code remote-control session, an SSH shell, a file transfer
over SSH, then the `remoteTools` vocabulary verbatim. `claude-code` (agent 0.17.0) is not a
connection to the machine but a process running on it — the `claude remote-control` CLI, driven
from a phone — which holds no power request of its own, so a device that reports it SHOULD hold
the machine awake itself for as long as the process runs (ours stakes a ten-minute `hold_awake`
floor and renews it). It is sent when, and only when, `activeSession` is `true`; a device MUST
omit it beside `false` or an absent `activeSession`, and a caller MUST NOT infer a session from
a kind alone. The vocabulary is closed for the reason every enum in this document is — a
service renders what it can name — and a device that can see a session it has no name in this
list for sends `true` with no kind, never a name outside the list.

The two SSH kinds (agent 0.19.0) are sessions the operating system holds nothing for, on any
platform: **`ssh`** is an interactive shell over SSH — a channel for which a pty was allocated
— and **`ssh-transfer`** is any SSH channel with no terminal: sftp, scp, rsync, git over SSH,
sshfs, a port forward, an `exec` request. Because neither is a connection the OS counts as
"in use", both are governed by an ACTIVITY rule rather than an existence rule, and the rule
is part of the contract: a remote SSH session is ACTIVE only when it showed activity inside
the last ten minutes — keystrokes on its terminal, CPU time in its process tree (a build
running in a shell nobody is typing into is activity), or bytes moving through a transfer —
and `activeSession` is `true` for it only while it is ACTIVE. A session that is present but
has shown nothing for ten minutes is reported as `activeSession: false` (no kind beside it,
as always), and the device holds nothing for it: an sshfs mount left up overnight, or a shell
somebody forgot, must not keep a machine out of sleep. While a session IS active the device
holds the machine awake itself, `claude-code`'s arrangement — ours stakes the same ten-minute
floor and renews it on every active poll — and when the session ends (or goes idle) the
session-end grace applies, so the machine sleeps ten minutes after the last thing happened,
never during it. The device's precedence when more than one session is up is the order the
vocabulary is listed in: a person's shell outranks a background copy.

**`activeSessionProgram`** (string, agent 0.21.0) names the program moving the bytes, and is
sent beside `activeSessionKind: "ssh-transfer"` and nothing else: exactly one of `sftp` (the
sftp subsystem, which is what an sshfs mount runs on this side of the link), `scp`, `rsync`,
`git` (any of the git servers a fetch or a push runs) and `vscode`, so a dashboard can say
"rsync over SSH" where it could only say "file transfer over SSH". It is positive-or-absent, the
rule every name in this document follows: a device sends it only for a program in the set, so a
port forward, an `exec` request running something else, and a transfer whose program the device
cannot see send no member at all — and a service MUST read the absence as "a file transfer,
program unnamed" rather than as a further value or an error. A device MUST omit it beside
every other kind, beside `activeSession: false` and beside an absent `activeSession`, for the
reason `activeSessionKind` is omitted there: a program named for a session the same frame says is not
running is a sentence about nothing. Where more than one transfer is active it names the one
whose activity is most recent, which is the session the kind is speaking about.

**`vscode`** (agent 0.36.0) is the one word in that set which names no transfer. Visual Studio
Code's remote server runs on an exec channel with no terminal, which is what `ssh-transfer`
means on this wire, so it arrives under that kind and would otherwise be reported as a file
transfer — which is not what the person is looking at. A service that renders the program name
MUST spell this one as the product ("VS Code over SSH") and MUST NOT call it a transfer; a
service that predates the word drops it and keeps the wording it already had. The hold is the
kind's own and is unchanged: the machine is held while the session is ACTIVE and sleeps ten
minutes after the last activity, an idle editor window included.

**`remoteIdle`** (boolean, agent 0.19.0) is the other half of that rule made visible: `true`
when a remote SSH session is present but idle under the rule above. It is sent only when true
— a device MUST omit it otherwise, and a service MUST read absence as "nothing idle", never as
unknown — and it is independent of `activeSession`: a machine can carry `activeSession: true`
of one kind (Remote Desktop, say) and `remoteIdle: true` for a forgotten shell beside it. A
dashboard reads it to explain a sleep that is about to happen ("somebody is connected over
SSH but idle, so the machine may sleep under them") without calling the machine in use.

How a device arrives at the answer is its own business; for the record, our agent asks its
questions in order and stops at the first yes. On Windows: the session manager's own Remote
Desktop state; then whether a tool's per-connection process is running (Chrome Remote
Desktop's `remoting_desktop.exe`, which exists exactly while a client is connected — its
always-on service process proves only that the tool is installed); then the Claude Code
question; then the SSH questions; then, only when those found nothing and a `remoteTools`
entry is installed, the power manager's request ledger (`powercfg /requests`), where a
`[PROCESS]` entry under SYSTEM or DISPLAY whose executable is a known tool's is that tool
holding the machine awake — and an entry from anything else, a browser playing a video or a
game, is not a session and does not count. A ledger the device was refused is an absent
`activeSession`, not a `false` one. The Claude Code question is asked on every platform the
agent ships for, from the process table's command lines: a `claude` (or `node` running Claude
Code's `cli.js`) process whose arguments carry the remote-control subcommand or its aliases
(`rc`, `remote`, `sync`, `bridge`) or the `--remote-control`/`--rc` flag; a miss counts only
after thirty seconds without a sighting, because the CLI's own updater on Windows replaces
the process rather than re-executing it. The SSH questions are asked on every platform too,
from the SSH daemon's own record of each connection: on Linux and macOS OpenSSH (7.x through
9.x; the split session binary of 9.8 writes `sshd-session:` in the same shape) titles the
per-connection process `sshd: user@pts/N` for a shell and `sshd: user@notty` for a channel
with no terminal, and the title alone decides the kind — the child beneath a `notty` session
(`sftp-server`, `rsync --server`, `scp`, `git-upload-pack`) names the program for the log, so
a transfer program the reader has never heard of still counts; Dropbear sets no title and is
read from its process tree instead (a `dropbear` under a `dropbear` is a connection, its child
holding a controlling terminal a shell, any other child a transfer). On Windows OpenSSH sets
no title either, so the tree decides: the session is the deepest `sshd.exe` of a per-connection
chain, counted only once somebody has authenticated (it runs under a person's account, or it
has children), and a console host (`conhost.exe`, `OpenConsole.exe`) as its direct child means
a pseudo-terminal was allocated and the session is a shell whatever runs inside it; otherwise
a transfer program (`sftp-server.exe`, `scp.exe`, `rsync.exe`) anywhere beneath it names a
transfer, a shell image as a direct child with no console host is an exec running a shell and
read as one, and anything else is a channel with no terminal. Activity is the terminal's
last read where there is a terminal (the clock `w` reads), CPU time burned by the session's
process tree between two readings above a small rate (fifty milliseconds per twenty-second
poll), bytes moved by the transfer program between two readings above a rate where the
platform counts them (Linux and Windows do; 256 KiB per poll), and the session's own start on
first sight — connecting is an act; a session whose CPU the platform would not report is
counted active, because a session the reader cannot judge is no evidence that nobody is using
the machine. On macOS and Linux the Claude Code and SSH questions are the only ones our agent
can answer, so `false` there means "no Claude Code session and no active SSH session" and
nothing about Screen Sharing, VNC or xrdp. Additive under §10: `v` stays 2, and
a service that predates the kind keeps reading the boolean it always had. A change in the
`activeSession` pair between samples, and a change in `remoteIdle`, are the events our agent
announces on its own, with a `report` (below), rather than leaving them to the next sample.

**`wakeSource`** (object, agent 0.12.0) is the operating system's own answer to the question a
half-worked wake leaves behind: what actually brought this machine up? It is the only fact in
this document that can show a magic packet landed, and it is an INSTRUMENT — a service SHOWS it
(ours on the machine's row, on hover) and nothing in this protocol acts on it. No capability
gates it; any software device that can read its platform's ledger reports it.

```json
"wakeSource": { "kind": "adapter", "name": "Intel(R) Ethernet Connection (2) I219-V",
                "at": 1757404800 }
```

**`kind`** is a closed vocabulary of five, and the word the fact exists for is `adapter`: the
source the ledger named is one of this machine's own network adapters, which is the wake path
proven end to end — the packet arrived, the driver acted, and any earlier failure lies
elsewhere. The other four say what "not that" actually was, each with its own word rather than a
shrug: `device` for a wake by something real that is not a network adapter (a keyboard, a
mouse); `button` for the press a hand proves — the power button, and the ACPI fixed-feature wake
a lid is filed under — which on a machine somebody had just sent packets to is the opposite
finding, the broadcasts ignored and a hand doing the waking; `timer` for a wake the machine
scheduled for itself (a Windows wake timer, an RTC alarm): nothing physical woke it and no
packet did either; and `unknown` for a ledger that positively said something this vocabulary
cannot name, an empty wake history included. `unknown` is the ledger's word for that and MUST
NOT be read as absence, which is a different answer entirely.

**`name`** is the operating system's OWN words for the source, verbatim, because it is the
string somebody will recognise from the tool their machine shows it in — at most 128 UTF-16 code
units, and a device trims to the bound rather than sending more (a `timer` carries the reason
the ledger attributes the wake to, which is a sentence long enough to reach it). It is omitted
where it would only repeat the kind, which is `button` and `unknown`. A name a service will not
take is dropped ALONE, never with the source: a wake with an unreadable name is still a wake.

**`at`** is unix seconds OF THE WAKE, and it is what the fact is joined by. It is the operating
system's own timestamp where the platform's ledger dates its entries — macOS' power log does,
and its stamp outranks anything a reader could put on it; otherwise it is the moment the resume
callback fired, which is the wake to within that callback's latency; otherwise, for the wake
that was a boot, the moment the OS's own uptime counter puts the boot at. A wake nothing could
date carries no `at` — and a source with no `at` is not a source: it is refused rather than
stamped with a plausible clock, and a service MUST ignore a `wakeSource` whose `at` is not a
positive integer, because a source with no clock joins nothing and ages into nonsense.

The fact is read once per WAKE, never per frame — the ledger changes only when the machine wakes
— and the finding is then reported on every `status_result` and `report` until the next one. A
device reads it on every RESUME, and once at START for the wake that raised no resume at all: a
machine coming back from hibernation, from a full power-off, or through the switch that feeds it
boots rather than resumes, and those are exactly the machines a proof of the wake path is worth
most for. The start read counts only inside a boot window — ours is five minutes of the OS's own
uptime, past which an agent restarted by an update on a long-running machine did not start at a
wake — and it NEVER overwrites a resume's finding: the resume dated itself, and that outranks
anything a start-up read could say. A resume whose read fails CLEARS the previous finding rather
than leaving it standing under a newer wake, honestly absent beating confidently stale.

Absence means the device could not say, the block's standing rule, and here it is never a
default: a platform with no ledger, a ledger that would not read, a machine that has not slept
since it booted and a process that has not yet seen a wake all send nothing. How a device
arrives at the answer is its own business; for the record, ours reads Windows' `powercfg
/lastwake`, which names a source and dates nothing; on Linux the kernel's record of the
interrupt that ended the last suspend (`/sys/power/pm_wakeup_irq`, named through
`/proc/interrupts`), which dates nothing either and holds nothing at all on a machine that has
not suspended since boot; and on macOS the last `Wake from … due to …` line of `pmset -g log`,
which carries the log's own timestamp. On each, `adapter` is claimed only where the named source
IS one of this machine's own adapters — the driver descriptions on Windows, the interface names
on the other two — and an inventory that would not read degrades the answer to `device`, never
up to `adapter`. Windows has answered since agent 0.12.0; Linux, macOS, the boot reading and the
`timer` word arrived in the build after 0.31.0.

What a service may do with it is a join, and our relay's is the reference: a `kind: "adapter"`
source whose `at` is NEWER than the last one stored for that machine — the same wake is
re-reported on every frame for as long as the machine stays up, so the stored clock is what
tells a fresh wake from an echo of the last one — is paired with the newest successful wake the
service sent to one of that machine's own addresses within the 900 seconds BEFORE it, and that
pairing is the proof the press worked. Fifteen minutes is what the slowest leg needs: one press
sends the packet several times over a dozen seconds, and a machine coming out of hibernation or
off a plug's power-on takes its whole boot to reach the point where its OS records the source.
Every other kind stamps nothing and is still stored and shown, because "a hand woke it" is the
finding a person most needs after a wake they believed they had sent.

**`lastWake`** (object, agent 0.36.3, Windows) is Windows' own record of the most recent RESUME:
the Power-Troubleshooter's resume event, read after each resume.

```json
"lastWake": { "at": 1764806400, "source": "Intel(R) Ethernet Connection (7) I219-V" }
```

It answers a different question from `wakeSource`. `wakeSource` asks whether a packet proved the
wake path. `lastWake` says WHEN the machine last came up and what Windows blames, which is the
evidence a service needs about a machine that will not stay asleep. `at` is unix seconds of the
wake, from the record's own wake time (the record's creation time when that is missing). `source`
is Windows' wording for the cause: a device's friendly name, or, for a timer wake, the program that
set the timer. It is at most 128 bytes, and it is `unknown` when the record names no cause. Both
members always travel together; a record nothing dates is not sent.

**A record counts for a resume only inside a window around it.** The ceiling is five minutes after
the observed resume, because an event log is writable by more than the kernel. The floor is five
minutes before it, OR the moment the device saw the machine go to sleep before that resume,
whichever is LATER. The observed suspend is the floor because it is the exact line between this
wake and the previous one: a machine put back to sleep a minute after it woke has a previous wake
well inside the five minutes, and only the sleep tells the two records apart. A suspend the device
did not see, or one stamped after the resume, leaves the five minutes alone.

The kernel writes the record some seconds after the resume, so the device's first read may find
only the previous wake's record. That one is not sent. The device reads again (ours a minute and
three minutes after the resume, with the adapter re-read below) and sends a `report` when it finds
the new one. A held record older than a newer resume's floor is dropped. So absence means "no
record for a resume this device saw", never "no wake". A relay keeps it only whole: ours takes
`at` only as an integer within 30 days before and ten minutes after its own clock, and `source`
only as a non-empty string with no control character, cut to 128. A bad value drops `lastWake`
alone.

`lastWake` and `wakeOnPattern` (§5 `wake_prepare`) are the members a device leaves out FIRST when a
frame carrying the connect block would pass §1's 2048 bytes. Ours drops `lastWake`, then
`wakeOnPattern`, and sends the rest, because an over-limit frame is not sent at all and a status
without them beats no status. That is safe because their absence already reads as "not known".

**`crdHost`** (object, the agent build after 0.31.0) answers the one question a service has to
ask before it hands somebody over to Chrome Remote Desktop's web client: is that tool's host
running on this machine, and has it signed in to Google?

```json
"crdHost": { "service": "running", "signedIn": true, "since": 1757600000 }
```

It exists because the two facts a service already had are both true SECONDS BEFORE the hand-off
will work. The device is connected and `remoteTools` names `chrome-remote-desktop` — and the host
signs in to Google on its own schedule after the machine comes up, some seconds behind the agent.
A hand-off inside that window opens the web client, lists the machine as offline, and stays wrong
until the person reloads the page: a press that works, looking broken. A service SHOULD wait for
the positive fact rather than for a timer, because a timer is a guess about somebody else's
network.

**`service`** is a closed vocabulary of three. `running`: the host service is up, so there is a
process for the second question to be about. `stopped`: the host is installed on this machine and
is not running. `absent`: there is no host installed — a FINDING, and the one a dashboard writes
"this machine has no Chrome Remote Desktop" from. A word outside the three is never sent.

**`signedIn`** is whether that host has signed in. It is sent whenever `service` is, `false`
included: a running host that has not signed in yet is exactly the state the wait is for, and it
must be readable as an answer rather than inferred from a missing key. The two members travel
together or not at all — a device that could not establish the sign-in sends no `crdHost`.

**`since`** is unix seconds of the reading that first saw `signedIn` turn true after a false or
an unknown one, and it stands unchanged for as long as the host stays signed in. It is omitted
beside `signedIn: false`, where there is no moment to name. It is what tells one sign-in from the
next; it is not a duration and not a deadline.

Absence means the device could not read the fact, the block's standing rule, and here it is
never `absent`: a platform with no reader, a socket table that would not read and a process this
device could not look inside all send nothing. A service MUST NOT read a missing `crdHost` as
"no host" — that is the difference between "there is nothing to hand over to" and "we do not know
yet", and only the first of the two is a reason to stop waiting.

How a device arrives at the answer is its own business; for the record, ours reads the host's own
process and the connection it holds. `service` is `running` where that process exists — Windows
asks the Service Control Manager for the `chromoting` service's state and, in the same call, the
process it runs as; macOS and Linux look for the host process itself, because the host is
registered per user there and no system-wide job state would answer for it — and `stopped` where
the platform's install marker is present without it. `signedIn` is the signalling channel the
host keeps open to Google for as long as it is signed in: a connection from the host's own
process to a remote peer on port 443, over TCP (established) or UDP (a connected socket, which is
what that channel is on a network that allows HTTP/3 — read on a real machine where the host held
no TCP connection at all). Nothing else in that process talks 443, and no file, registry value or
log line anywhere says "signed in", so the socket is not a proxy for the fact: it is the only
local evidence of it there is.

And only a socket the host opened SINCE THE WAKE is evidence of this sign-in. An operating system
does not tear its sockets down when it suspends, so for seconds to minutes after a resume its
tables still list the channel the host held before the sleep — a device that counts any socket
answers `signedIn: true` the instant a machine wakes, and the hand-off it unblocks opens a web
client that lists the machine offline. A device MUST therefore judge the evidence against the last
RESUME. How it tells one socket from another is its own business — ours reads the creation
timestamp the platform records where there is one, and remembers the socket's kernel identity from
the reading before the sleep where there is not. A device MAY accept a socket that predates the
resume once a bounded grace has passed, so that a nap shorter than the channel's own idle timeout
does not leave a signed-in host reported as signed out for the rest of the session; ours allows
sixty seconds. `since` is stamped from the new socket, so it dates this sign-in and not the one
before the sleep.

A device that has only just STARTED has no such instant and MUST NOT invent one. A restart is not
a wake: the machine around it has been awake all along, and a device that treated its own start
like a resume would report a host somebody signed in hours ago as signed out for the length of its
grace — which is a service being told something false about a machine nothing has happened to.
Every socket a device finds at start is ordinary evidence.

The cadence is the other half, and it is part of what makes the fact worth waiting on. A device
SHOULD read it once before its first frame, so the first `status_result` of a machine's life
carries it; then every five seconds while `service` is `running` and `signedIn` is false, for at
most ten minutes measured from the start and from every resume; then once a minute for as long as
the device runs, so a host somebody signed out of or stopped is noticed inside a minute. A
machine whose reading is `absent` leaves the fast cadence at once — there is nothing there to wait
for. A device MUST send a `report` (below) on every change of `service` or `signedIn`, which is
what lets a service WAIT on the fact instead of polling for it; a change of `since` alone is not a
change, because `since` moves only when `signedIn` turns true. And a RESUME starts the window
again and clears the held reading with it: the channel does not survive a sleep, the host signs
in again afterwards, and a `since` from before the sleep would date a sign-in that has since
happened twice.

A resume also obliges the device to SAY the fact again, and this is the rule a service depends on
most. §4's absent-means-unknown is read by a service as "keep what you hold", so a member a frame
omits leaves the value from before the sleep standing — which after a wake is exactly the value
that is wrong. So a device MUST re-read `crdHost` after a resume and re-report it on its first
readable reading, whatever that reading says: agreement with the pre-sleep state is not silence
here, it is this machine saying the fact again about the machine it is now. The re-read MUST reach
the service on the first frame that can carry it — the `status_result` of the reconnection a
resume forces, where a device reconnects, or a `report`, or both — and a device whose reading is
not ready when that frame goes out SHOULD take one for the frame rather than send the block
without the member. A service MUST NOT treat the value it held across a machine's sleep as current
for that machine.

Additive under §10: `v` stays 2, and a service that never expected the member reads its absence
exactly as it always did.

**`hosts`** (object, agent 0.36.0) asks `crdHost`'s question of every remote-desktop host on the
machine at once: is that host's service running, can it take a connection right now, and when did
it first become able to?

```json
"hosts": {
  "rdp": { "service": "running", "ready": true, "since": 1757600000 },
  "chrome-remote-desktop": { "service": "running", "ready": false },
  "teamviewer": { "service": "running" }
}
```

It exists because the gap `crdHost` closes is not Chrome Remote Desktop's alone. A machine that
has just come up is connected, and its device has said so, seconds before Windows' own Remote
Desktop server has bound its port or a streaming host has started listening — so a hand-off that
fires on the connection alone opens a client that is refused, on a machine that is working
perfectly. A service SHOULD wait for the positive fact about the host it is handing over to,
rather than for a timer, because a timer is a guess about somebody else's machine.

**The keys** are a closed vocabulary: `rdp`, `chrome-remote-desktop`, `sunshine`, `anydesk`,
`parsec`, `rustdesk`, `teamviewer` — the `remoteTools` vocabulary plus `rdp`, which is Windows'
own Remote Desktop server and so is never an installed tool. A device MUST NOT send a key outside
it, a service MUST drop one, and a device sends only the words it has a reading for: an absent key
is "could not read", exactly as an absent member is.

**`service`** is `crdHost`'s closed three, with its meanings unchanged. `running`: the host's
service is up, so there is something for the second question to be about. `stopped`: it is
installed on this machine and is not running. `absent`: it is not installed — a FINDING, and the
one a dashboard writes "this machine has no Sunshine" from.

**`ready`** is whether that host can take a connection NOW: a listener bound on the port the host
serves, or for `chrome-remote-desktop` the sign-in `crdHost` reports. It rides beside `service`
wherever the device has a deterministic LOCAL signal for it, `false` included, because a service
that has started and is not yet accepting is exactly the state a wait is for.

It is OPTIONAL, and its absence means the device could not establish it — never "not ready". Four
of the words send `service` alone for a reason that will not change: `anydesk`, `parsec`,
`rustdesk` and `teamviewer` connect OUT to their makers' rendezvous services, so whether one of
them is reachable is the vendor's fact and not the machine's, and nothing the device can read
locally answers it. A service MUST NOT render a missing `ready` as a negative, and SHOULD NOT wait
on a host whose readiness is unknown: that wait has nothing that could end it, and the person is
left looking at a spinner until it times out.

**`since`** is unix seconds of the reading that first saw `ready` turn true after a false or an
unknown one, and it stands unchanged for as long as the host stays ready — `crdHost.since`'s rule
exactly. It is omitted beside `ready: false` and beside an absent `ready`, where there is no moment
to name. It is what tells one readiness from the next, and it is what lets a service refuse a
reading that dates itself before the press it is answering.

**Each entry is whole or nothing.** A `service` a device cannot read means no entry for that word,
and an entry whose members do not fit their rules is one a service drops — but only that entry:
the member is a reading per host, and a malformed `sunshine` is no reason to throw away a good `rdp`
beside it. An absent `hosts` is the block's standing rule, "could not read", and never "no hosts".

**`crdHost` keeps riding beside it, and the two MUST NOT disagree.** A device that reads the Chrome
Remote Desktop host SHOULD send both, the map's `chrome-remote-desktop` entry mirroring `crdHost`
with `ready` = `signedIn` and the same `since`, because a service may read either: this member is
additive and every service written before it reads the older one. `hosts` deprecates nothing.

**A reading does not survive the socket it arrived on**, and this is `crdHost`'s rule extended to
the whole map. A listener read before a sleep is the same ghost as a sign-in read before one: an
operating system does not tear its sockets down when it suspends, the machine's tables still
describe the session that ended, and a service that believes them hands somebody over to a host
that is not there. So a device MUST judge socket evidence against the last RESUME (`crdHost`'s
arrangement, including its bounded grace) and MUST re-read `hosts` after a resume and re-report it
on the first frame that can carry it, whatever the reading says — agreement is not silence here,
it is this machine saying the fact again about the machine it is now. A service MUST NOT treat a
value it held across a machine's sleep as current. A LISTENER needs no freshness rule of its own:
a port is bound at the moment it is read or it is not. Our relay drops both `hosts` and `crdHost`
from the machine's stored facts at every hello for the same reason, so what a dashboard reads
between a reconnect and the next reading is an absence rather than a ghost.

**The cadence** is the other half, and it is what makes the fact worth waiting on. A device SHOULD
read the map once before its first frame; then every five seconds while ANY word is `running` with
`ready` false, for at most ten minutes measured from the start and from every resume; then once a
minute for as long as the device runs. It MUST send a `report` on every change of any word's
`service` or `ready`, which is what lets a service WAIT on the fact instead of polling for it; a
change of `since` alone is not a change, because `since` moves only when `ready` turns true.

Additive under §10: `v` stays 2, and a service that never expected the member reads its absence
exactly as it always did.

### `probe_result`

Sent in response to `probe`, and repeated as the probe progresses. `state` is one of
`waiting`, `up`, `timeout`.

```json
{ "t": "probe_result", "req_id": "…", "ok": true, "state": "up", "elapsed_s": 34, "method": "arp" }
```

`ok` is `false` when the probe could not be started at all, with `err` carrying a code from §6
and `state` omitted — a `probe` naming an unparseable MAC otherwise has nowhere to report
`bad_mac`, and would either be answered with a misleading `timeout` or silently dropped:

```json
{ "t": "probe_result", "req_id": "…", "ok": false, "err": "bad_mac" }
```

### `scan_result`

Sent once, in answer to `scan`.

```json
{
  "t": "scan_result",
  "req_id": "…",
  "ok": true,
  "gateway": "192.168.1.1",
  "truncated": false,
  "hosts": [
    { "ip": "192.168.1.20", "mac": "AA:BB:CC:DD:EE:FF", "name": "DESKTOP" }
  ]
}
```

`hosts` is ordered by address, lowest first. `name` is present only for a host that answered a
name query — a NetBIOS node status query, which Windows and Samba answer, or an mDNS reverse
lookup, which names macOS, desktop Linux and most phones — and is omitted otherwise. A host
that answers both is reported under its NetBIOS name. It is untrusted input from an
unauthenticated peer on the local segment: a relay or dashboard MUST treat it as text to
display, never as an identifier, and MUST NOT match a device or account against it.

`gateway` is the device's default route where it knows one. It is what lets a caller mark the
one entry on the list that is a router rather than a candidate to wake.

**`truncated` is `true` when hosts were found that did not fit.** §1's 2048-byte ceiling binds
this frame more tightly than any other in the protocol, and a busy segment can answer with more
hosts than it can carry. A device MUST drop hosts rather than exceed the limit, and MUST set
`truncated` when it drops any. A device that drops SHOULD keep named hosts in preference to
unnamed ones: the list exists so that somebody can find one particular machine on it, and a
host that answered a name query is far likelier to be that machine than one that did not.

`ok: false` carries `err` from §6 in place of `hosts` — `no_link` when the device is not
joined to a network, `busy` when another operation holds the radio.

```json
{ "t": "scan_result", "req_id": "…", "ok": false, "err": "no_link" }
```

### `folders_result`

Sent once, in answer to `folders`.

```json
{
  "t": "folders_result",
  "req_id": "…",
  "ok": true,
  "user": "phili",
  "folders": [
    { "path": "C:\\Users\\phili\\Documents\\cloud-cut", "name": "cloud-cut",
      "trusted": true, "used_at": 1756950000 },
    { "path": "C:\\Users\\phili\\Documents\\scratch", "name": "scratch",
      "trusted": false, "used_at": null }
  ]
}
```

`user` is the bare account name — no domain, no provider prefix, the `connect.user` spelling —
of the signed-in console user whose profile was read: the same user a `session_start` runs as,
resolved the same way, so the list a caller picks from is the list a session will be admitted
to. `folders` is every directory that user's own `~/.claude.json` names **and that exists on
disk at the moment of asking** — the device stats each one and drops the ones that are gone,
because a picker offering a folder that no longer exists is a `session_start` that fails
later for a reason the person cannot see. `[]`, never null, when the file names nothing that
survives.

Per folder: `path` is the absolute directory in the host's own spelling, `name` its last
segment (a root shows as itself), `trusted` the CLI's own trust-dialog flag for that
directory — `false` when the build that wrote the file recorded none, never guessed from
anything else — and `used_at` unix seconds of the newest timestamp the file carries for the
folder, or **`null` when it carries none**. Null is present, not omitted, and never zero: a
caller must be able to tell "never stamped" from "stamped at the epoch" and from a field it
does not know about. Current CLI builds stamp nothing per folder, so `null` is the common
case and the order below falls to name.

`folders` is ordered `used_at` newest first, unstamped folders after every stamped one, then
by `name`. **At most 64 entries, and never past §1's ceiling** — which binds first at any
plausible path length. Whichever bound binds, a device MUST drop entries rather than exceed
either, and SHOULD drop **untrusted folders first, oldest first within each**: the list exists
so somebody can start a session, and a session starts only in a trusted folder. There is no
`truncated` flag, deliberately — a folder the device could not carry is one the person can
still type, and the picker is a convenience over the path field, not a replacement for it.

**The privacy contract, stated whole.** A device answering this frame reads exactly one file
— `~/.claude.json` of the resolved user — and stats the directories it names. It reads no
directory, no other file, no other user's profile, and nothing about any folder's contents;
what leaves the machine is the path, its last segment, the CLI's own flag and the CLI's own
timestamp. `path` and `name` are the person's own paths, untrusted text under §4's rule: a
relay MUST bound them (reference behaviour: a path at most 512 bytes, the `workspaces` bound)
and MUST NOT treat one as anything but a candidate for the person to register.

`ok: false` carries `err` from §6 in place of `user` and `folders` — `no_user` when there is no
signed-in console user whose profile could be resolved, `no_claude` when that profile has no
`~/.claude.json`, `unreadable` when it has one the device cannot parse, `internal` otherwise.
A refusal carries no path and no detail: the code names the remedy and nothing about the disk.

```json
{ "t": "folders_result", "req_id": "…", "ok": false, "err": "no_user" }
```

### `plug_scan_result`

Sent once, in answer to `plug_scan`.

```json
{
  "t": "plug_scan_result",
  "req_id": "…",
  "ok": true,
  "truncated": false,
  "plugs": [
    { "mac": "00:00:5E:00:53:02", "ip": "192.168.1.60", "model": "SNPL-00112UK",
      "gen": 2, "name": "rack plug", "channels": 1, "fw": "2.0.0" }
  ]
}
```

`mac` is in §2's output form and is the plug's identity — the field a caller stores and names
in every later `plug_set` and `plug_status`, because the `ip` beside it is only where that
identity was seen today. `model` and `gen` are the device's own claims from `GET /shelly`
(Gen1 answers with a `type`, Gen2+ with `model` and `gen`), passed through so a registry on
the service side can decide what the hardware is; `gen` is the figure the device reported,
not clamped to 2. `channels` is the device's own figure where it states one (Gen1
`num_outputs`) and `1` otherwise — a caller with a registry knows better than the sweep does.
`name` is present only where the device offered one and is untrusted display text under
exactly `scan_result`'s rule: never an identifier, never matched against.

`fw` is the firmware the device reported in the same answer (`ver` on Gen2+, `fw` on Gen1,
verbatim) and is best-effort: absent where the device offered none, and absent from every
implementation that predates it. A service holding a minimum-version policy reads this to
decide whether to offer or perform an update before the switch is put to work.

`truncated` is `true` when plugs were found that did not fit — this is the other frame §1
names as able to reach the 2048-byte ceiling, and it drops entries rather than exceed it.
There is no named-first preference: everything listed already identified itself as a plug.

`ok: false` carries `err` from §6 in place of `plugs`: `no_link` when the device is not on a
network, `busy` when another plug operation holds the sweep's sockets.

### `plug_result`

Sent once, in answer to `plug_set` — **after the action completes**, which is the one
deliberate inversion of `power_result`'s reply-before-action rule. `power` replies first
because the action destroys the process that would reply; nothing here destroys anything —
the actor is beside the plug, not behind it — so the strong claim is available and a caller
about to trust that a hung machine has been power-cycled deserves it. For `state: "cycle"`
that means the reply arrives only after the *on* leg, several seconds after the frame.

```json
{ "t": "plug_result", "req_id": "…", "ok": true, "state": "on" }
{ "t": "plug_result", "req_id": "…", "ok": false, "err": "plug_unreachable", "presence": "absent" }
```

`state` is the state the plug was left in, present only on success — and it is **observed,
never assumed**. Gen1 devices echo the relay's new state in the set response itself; Gen2's
`Switch.Set` answers `was_on`, the *previous* state, so a device MUST follow a Gen2 set with
a confirming `Switch.GetStatus` and report what that read saw. A driver that echoed `was_on`
would report every successful `on` as `off`; one that echoed the request would report a plug
whose overpower protection re-tripped as happily on. On a healthy plug the confirming read
sees the requested state; when it does not, the caller gets the truth instead.

A `cycle` that has cut power and cannot complete or confirm the restore MUST retry the
restore on a fresh short budget — our firmware makes three further attempts a second apart —
before reporting failure. Past the cut, a first-miss failure is not an error report, it is a
machine left off at the wall over one lost segment. `ok: false` after that budget means the
restore really could not be confirmed, and carries `err` from §6, including the two
plug-specific codes.

When `err` is `plug_unreachable` — and only then — the frame MAY carry **`presence`**, which
says how the reach failed: `"mute"` means the plug's MAC was positively seen on the segment
during this attempt (an identity-confirmed probe answer, or an active ARP answer from the
re-resolve) yet the operation still failed — powered and associated, but not speaking HTTP;
`"absent"` means a re-resolve ran and the MAC was not found on the segment at all. Omitted
means unknown — the failure was local, before any resolve could run. A cached ARP entry MUST
NOT count as seen: passive history is not presence, and a stale entry would report a vanished
plug as merely mute. The field is additive: devices predating it never send it, and a
consumer MUST tolerate its absence.

### `plug_status_result`

Sent once, in answer to `plug_status`.

```json
{ "t": "plug_status_result", "req_id": "…", "ok": true, "on": true,
  "apower_w": 41.25, "voltage": 237.5, "energy_wh": 6.5, "rssi": -52 }
{ "t": "plug_status_result", "req_id": "…", "ok": false, "err": "plug_unreachable" }
```

`on` is the relay channel's state. The metering fields — instantaneous power in watts, mains
voltage in volts, lifetime energy in watt-hours — are **omitted where the hardware does not
measure them**, never sent as zero: zero watts is a reading (a machine off at the wall, which
is a finding), and "this plug cannot read watts" must not impersonate it. Gen1 plugs report
power and energy but not voltage; Gen1 energy counters are converted from the device's
watt-minutes before they get here, so the unit on the wire is always watt-hours. Values are
plain JSON numbers with at most three decimal places.

`rssi` is the plug's own Wi-Fi signal in dBm, a plain integer, present only on successful
results and only when the device reported it — Gen1 states it in the `/status` body itself,
Gen2+ answers a separate `Wifi.GetStatus` read whose failure never fails the status: the
switch state and metering are the product, the signal a bonus fact. Omitted under the same
rule as the metering fields, and additive — older devices never send it, and a consumer MUST
tolerate its absence.

An `err` of `plug_unreachable` carries the optional `presence` field under `plug_result`'s
rules.

```json
{ "t": "ota_accept", "id": "6f1c…", "slot": 1 }
{ "t": "ota_reject", "id": "6f1c…", "err": "board" }
```

The answer to `ota_offer`. `slot` is the inactive slot the image will be written into, reported
so an operator can see which half of the device an update landed in; a relay has no decision to
make with it.

`err` on a rejection is one of the codes in §6, or one of the image-specific ones: `magic`,
`format`, `flags`, `length`, `board`, `version`, `signature`. `same_version` means the offer
names the version already running; `on_trial` means the running image has not yet confirmed
itself and the slot holding the last known-good image must not be overwritten.

### `plug_fw_check_result`

Sent once, in answer to `plug_fw_check`.

```json
{ "t": "plug_fw_check_result", "req_id": "…", "ok": true,
  "current": "1.4.4", "latest": "2.0.0", "has_update": true }
{ "t": "plug_fw_check_result", "req_id": "…", "ok": true,
  "current": "2.0.0", "has_update": false }
{ "t": "plug_fw_check_result", "req_id": "…", "ok": false, "err": "plug_unreachable" }
```

`current` is the build the device reports it is running, verbatim in the device's own dialect
(Gen2's plain `1.4.4`, Gen1's long build string). `latest` is present only when the vendor's
check named something newer — never an echo of `current` — and `has_update` travels as its
own boolean because the DEVICE saw the vendor's answer and the relay did not: a Gen1 `/ota`
reply echoes `new_version` even when nothing is newer, and deriving the flag by comparison
upstream would re-learn that mistake.

An `err` of `plug_unreachable` carries the optional `presence` field under `plug_result`'s
rules.

### `plug_fw_update_result`

Sent once, in answer to `plug_fw_update`, on acceptance.

```json
{ "t": "plug_fw_update_result", "req_id": "…", "ok": true }
{ "t": "plug_fw_update_result", "req_id": "…", "ok": false, "err": "plug_unreachable" }
```

`ok: true` means the plug ACCEPTED the update order and nothing more. The flash and the
reboot happen on the device's own schedule; the reads that follow will fail while it does,
and that failing is the update working. `ok: false` carries `err` from §6 including the two
plug-specific codes; an `err` of `plug_unreachable` carries the optional `presence` field
under `plug_result`'s rules.

### `ota_result`

```json
{ "t": "ota_result", "id": "6f1c…", "ok": true, "bytes": 503040, "ms": 9120 }
{ "t": "ota_result", "id": "6f1c…", "ok": false, "err": "digest", "bytes": 262144, "ms": 4400 }
```

Sent once the last payload byte has been written, or as soon as the transfer fails.

**On success the device stages the slot and restarts, closing with `1000` and reason
`updating`.** A relay SHOULD expect the reconnection to carry the new `fw` in its `hello`, and
SHOULD treat the same version coming back as the update having been rolled back — the device
gets three boots to reach a relay before the loader returns to the previous image, so a failed
update announces itself by the old version reappearing rather than by silence.

A failure leaves a partly written inactive slot, which is harmless: nothing points the loader at
it, and the next offer starts from the beginning. **There is no resume.** Resuming means trusting
an offset supplied by the relay, and the saving is one transfer of half a megabyte.

### `pong`

Only in response to a relay-initiated `ping`. See §9 — this is **not** the device's own
keepalive.

### `log` — optional, opt-in

```json
{ "t": "log", "level": "warn", "msg": "join failed: badauth", "at_s": 421 }
```

Devices MUST NOT send `log` frames unless the operator has enabled diagnostics. Levels are
`debug`, `info`, `warn`, `error`. Relays MAY discard them.

### `bye` — optional

```json
{ "t": "bye", "reason": "suspend" }
```

Deliberate silence, announced. A device that knows it is about to stop talking — the machine
under a software emitter is suspending or shutting down, or the emitter process is being stopped
— MAY say so before it goes, so a relay can tell silence-by-design from a device that died
mid-sentence. `reason` is `suspend`, `shutdown`, `stop` or `uninstall`.

`shutdown` and `stop` describe different worlds and a device MUST NOT send one for the other.
`shutdown` says the MACHINE is going down — a shutdown and a restart are the same event here,
because from a relay's side both are the process ending and the machine leaving the network, and
the restart's own return is the next authentication. `stop` says that the emitter process
stopped and makes no claim about the machine at all: it is still up, still on the network, and
still answering everything except this. A device whose operating system will tell it which is
happening MUST send the one that is true; a device that cannot tell MUST send `stop`, which is
the reason that claims nothing. The distinction earns its MUST because a relay has nowhere else
to learn it from: an emitter that went quiet without saying its machine went with it is
indistinguishable from one that is no longer installed, and a machine shut down for the night
should not be reported as a machine that has lost its emitter.

`uninstall` is the one reason that is not about silence. It says this emitter is being removed
from the machine and will never speak again, and it exists because none of the others could
carry that meaning: a service restart says `stop` and a reboot says `shutdown`, so a relay
acting on either would retire live emitters nightly. A sender MUST send it only while the
software is actually being removed, and MUST still complete the removal if the frame cannot be
delivered —
an uninstall that a network fault could block is a worse failure than a stale record.

Fire-and-forget: no reply, no `req_id`, and the sender MUST NOT wait for anything before
proceeding — the whole point is that the process may be frozen milliseconds later. A relay MAY
ignore the frame entirely (an unknown `t` is already ignorable under §10, which is what makes
this additive). A relay that acts on it SHOULD treat the announcement as spent the next time the
same device completes authentication: the device speaking again is the proof the goodbye no
longer describes the world.

The frame is advisory and unauthenticated in what it CLAIMS (any authenticated device can say
`suspend` while meaning anything), so a relay MUST NOT attach consequences to it beyond
expectation-setting — suppressing a "device went quiet" alarm is the intended use; extending an
entitlement, skipping a check, or holding resources open is not.

`uninstall` is the single exception, and it is safe for a reason worth stating: every other
reason makes a claim about the WORLD, which a device is in no position to prove, while this one
makes a claim about ITSELF. The most it can do is end the device that authenticated to send it,
so the worst a lying device achieves is its own retirement. A relay MAY therefore retire the
sending device on `uninstall` — and MUST NOT let it reach any other device, account or record. A dongle has no reason to send
it: firmware cannot see a power cut coming, and that asymmetry is the signal's value — absence
of a `bye` before silence is what distinguishes a failure worth reporting.

### `report` — optional

```json
{ "t": "report",
  "machine": { "host": "studio-pc", "os": "windows 10.0.26200", "wake_from_off": "no" },
  "connect": { "os": "windows", "user": "phili", "remoteTools": ["chrome-remote-desktop"],
               "activeSession": false },
  "awake_until": 1756400000 }
```

A status sample the device sends **unprompted**, because something in it has just changed. It
carries the `machine` block and the `connect` block a `status_result` would carry at that
moment — the same members under the same rules, and a device MUST build them by the same means
it builds them for `status_result`, so that a `report` can never say what the next sample would
not — and `awake_until` on exactly `status_result`'s terms: present while a keep-awake hold
stands, absent otherwise. Nothing else: no `req_id` (nothing answers it), no `uptime_s`, `ip`,
`fw` or `session`. A relay MAY treat the frame as a status sample that arrived early.

**Sent at most on a change.** A device MUST NOT send `report` periodically, and MUST NOT send
one whose blocks it has no reason to believe differ from the last it sent or answered with —
the relay's own `status` sample is the cadence for everything else, and a device that reported
on a timer would have reinvented the sample with worse manners. What counts as a change is the
device's business; our agent (since 0.16.3) sends it for three kinds today: the
`connect.activeSession` pair — a remote session starting, ending, or changing kind — because
that is the one fact the dashboard renders the moment it arrives and the one a person notices
being minutes stale; (since 0.19.0) remote presence changing — `connect.remoteIdle`
appearing or going, an SSH session going idle or waking up with no transition of
`activeSession` beside it — for the same reason; and (in the build after 0.31.0)
`connect.crdHost` changing, which is the fact a hand-off to Chrome Remote Desktop's web
client waits on and the one case where a service is waiting for a report rather than
rendering one. A session ending also puts ten minutes of keep-awake grace on the meter
(never shortening a longer hold that already stands), and the report carries the resulting
`awake_until`, so the deadline the relay tracks is right on the same frame that clears the
chip. The transition semantics our agent applies, for the next implementer: the first reading
after the device starts SEEDS its picture without a report (an agent that starts mid-session
does not announce that session as beginning, nor one it found absent as ending); a reading the
device could not make is never a transition in either direction and never disturbs the last
one; and a change seen while the device has no authenticated connection is not queued — the
report is dropped, and the next `status_result` carries the truth.

Fire-and-forget, `bye`'s arrangement exactly: no reply, no `req_id`, the sender waits for
nothing, and no capability advertises it — capabilities gate relay→device commands, and this
travels the other way. Additive under §2/§10: a relay that does not understand it MUST ignore
it, and a relay MUST NOT require it or infer anything from its absence — a device that never
sends one is a device whose facts it learns at the sample cadence, which was the whole contract
before this frame existed. A relay that acts on it SHOULD do with the blocks exactly what it
does with `status_result`'s: persist the `connect` facts, take the deadline, refresh whatever it
renders from them.

---

## 5. Frames: relay → device

### `challenge`

```json
{ "t": "challenge", "nonce_s": "2c26b46b68ffc68ff99b453c1d304134" }
```

### `hello_ack`

```json
{
  "t": "hello_ack",
  "ok": true,
  "proof_s": "b1946ac92492d2347c6235b4d2611184",
  "server": "roosterwake-relay/1.0",
  "now": 1785283200,
  "features": ["wake", "status"],
  "meter_end": "sleep",
  "rekey": 1
}
```

`now` is relay wall-clock as a Unix timestamp. Devices MAY use it to sanity-check their SNTP
result. Devices MUST NOT use it *instead* of SNTP for certificate validation — by the time
this frame arrives, the certificate has already been accepted.

`features` is optional and lists the subset of this device's capabilities the service will
currently act on — the intersection of what the device offers with what the operator's
arrangement with the service includes. It exists so a device can tell somebody standing in front
of it *why* nothing happens, instead of leaving them to discover it by trying: "shutdown is not
included on this plan" is an answer, and a command that vanishes silently is not.

**It is advisory and a device MUST NOT enforce it.** A device that refused a command absent from
`features` would be applying a policy it cannot verify, on a machine its operator controls, on
the say-so of whatever it is connected to. The service is the only side that can decide what it
will do, so it decides at the point of sending. A relay that reports no `features` is telling a
device nothing, which is what a self-hosted relay with no account model should say.

`meter_end` is optional and carries the `meter_end` verdict (§5) for devices advertising
`awake`: what the device does when a keep-awake hold runs out and nobody is using the machine.
It rides the acknowledgement so a hold re-armed from the device's own persistent state at
startup — which may expire before any other frame arrives — obeys the service's current word.
The same value is sent on every `hold_awake` and pushed as its own frame whenever it changes;
absence here means the service has said nothing, and a device that has never been told does
nothing at expiry.

`rekey` is optional and says this relay takes the `rekey` frame (§4) from this device: `1` when it
does, absent otherwise. A device MUST NOT send `rekey` on a connection whose `hello_ack` did not
carry it; ours reads `1` or `true` as yes. It is a member of its own rather than an entry in
`features`, because `features` echoes capabilities a relay does not gate, and a relay that
predates the frame could otherwise announce it back. **A relay offers it only to an agent**: the
board the device's record held before this connection and the board this connection is held to
(§4 `hello`) must both be an agent's, so a `hello` naming an agent's board cannot get a dongle's
token rotated.

Rejection: `{ "t": "hello_ack", "ok": false, "err": "auth" }` followed by close `1008`.

### `features`

```json
{ "t": "features", "features": ["wake", "status", "power"] }
```

Replaces the list last carried by `hello_ack`, for the case where the arrangement changes while
the device is connected. There is no reply and no `req_id`: nothing depends on it arriving, and
a device that never receives one simply keeps reporting what it was told at connection time.

Sent whenever the set changes, not on a schedule — a device on a plan nobody has touched in a
year receives exactly one of these, in its `hello_ack`.

### `meter_end`

```json
{ "t": "meter_end", "action": "sleep" }
```

What the device does when a keep-awake hold runs out and nobody is using the machine — `sleep`,
`shutdown` or `leave` — pushed to devices advertising `awake` in the `features` shape exactly:
advisory, no reply, no `req_id`, replace semantics, sent at connection time in `hello_ack`, on
every `hold_awake`, and as this frame whenever the verdict changes. A device SHOULD persist the
last value it was told, for the reason `hello_ack` gives: the hold that expires first after a
restart is the one re-armed from the device's own state, and it must obey the word the service
gave last.

**The verdict is the service's, and the reason is what it knows.** A hold that lapses tells the
operating system nothing — the idle timers simply resume from wherever the machine's own policy
left them, and on a great many machines that policy is "never" — so the machine a person woke
from a phone for ten minutes' work is still up the next morning. The right thing to do at expiry
is to put the machine back where it was found, and *where it can be found again* is a fact about
the machine's adapters and about what feeds it, which the service holds and the device does not:
a wired machine a magic packet wakes goes back to `sleep`; a Wi-Fi-only machine whose radio holds
no association through sleep, fed by a smart plug the service knows about, gets a clean
`shutdown` — the plug stays on, and the next wake is the plug's; a Wi-Fi-only machine with
nothing feeding it is `leave`, because putting it into any state it cannot be rescued from is
the one outcome worse than leaving it up. `leave` is also what the account holder chooses when
they would rather the operating system decided, and what a service sends a device it cannot
place on any machine.

**Idle is the device's finding, and every leg is required.** A device MUST act only when it has
established, at the moment the hold lapses, that: no remote session of any kind it can see is
connected (the `activeSession` question, answered `true` or `false` — a reading it could not
make is not `false`); no remote AI session it started is running; nobody has used the machine's
input devices since the hold began or within the last ten minutes, whichever is the shorter
window; and nothing else holds a power request against the machine — a playing audio stream, a
download, another program's stay — beyond the device's own hold, which it has just released. A
leg it cannot read is a leg that failed: the device leaves the machine up and says why in its
own log, because "could not tell" is not evidence that nobody is there. The action itself runs
the device's own power path — the `bye` first, the same reason `power` would give — and is
never reported on the wire as a command's outcome, because no command asked for it: the
service sees the goodbye and the silence, exactly as it sees a machine that slept on its own.

**What the verdict never does.** It never touches the plug — a `shutdown` verdict is a clean
operating-system shutdown by the device on the machine it runs on, and the switch feeding that
machine stays on. And it never forces: a hold placed by anybody — the service, the device's own
graces — that is still standing is simply not expired, and the person adding time from a
dashboard is the person the verdict yields to.

### `workspaces`

```json
{ "t": "workspaces", "list": [
  { "id": 7, "label": "cloud-cut", "path": "C:\\Users\\phili\\Documents\\cloud-cut",
    "provider": "claude" }
] }
```

The directories a remote AI session may be started in, pushed to devices advertising `session`
— the `features` shape exactly: advisory, no reply, no `req_id`, sent whenever the account
holder's list changes and once at connection time, and **`list` REPLACES the previous list
whole**. It is the entire truth, never a delta; an entry the push no longer carries is a
workspace the owner deleted, gone from the device too.

The split between this push and `session_start` is the security arrangement, and it is the
point: the command names only an `id`, and the directory that id resolves to arrived HERE, from
the service, out of the account holder's own configuration — so no command, however confused or
hostile its origin, can aim the device's CLI at a path by naming one. A device SHOULD persist
the list, because the push and the command travel at different times and a start arriving on a
fresh connection must resolve against what the relay said last.

Bounds a device MUST hold the list to: at most 32 entries, `label` at most 64 characters,
`path` at most 512. An entry past any bound is **dropped, with a local log line** — never
truncated, because a truncated path is a different directory and a session started in almost
the right place is worse than one refused. `label` and `path` are the owner's own words and
paths, untrusted like every string in §4; `provider` names whose CLI serves the workspace.

### `adopt_ack`

```json
{ "t": "adopt_ack", "ok": true, "state": "bound" }
```

Answers `adopt`. `state` is one of:

| `state` | Meaning |
|---|---|
| `bound` | The device now belongs to that account. |
| `pending` | The address has no account yet. The service has taken responsibility for the request — typically by inviting the address to create one — and the device's part is over. |

Both are `ok: true` and both mean the same thing to the device: stop offering, erase the
address. `pending` is reported separately only so a device can say something more useful than
"done" on a local status page.

An `adopt` that carried an `enrol_token` (§4) is answered `bound` and never `pending` — the
token was minted by an account holder, so the account exists by construction.

A `bound` answer, from either the token path or the plain email path, MAY carry one optional
field, `machine`, reporting what the service did about saving the device's host as a wakeable
machine:

```json
{ "t": "adopt_ack", "ok": true, "state": "bound", "machine": "created" }
```

| `machine` | Meaning |
|---|---|
| `created` | The host was saved to the account's machine list, named from `host` or its first hardware address. |
| `exists` | A machine with that address was already on the list. Its stored name is untouched — the owner's words, not the installer's. |
| `quota` | The account's machine allowance is full. The bind stands; the machine was not saved. |
| `none` | The device reported no hardware addresses, so there was nothing to save by. |

All four are advisory: the device's part ended at `bound`, and the field exists so an installer
log can say which machines arrived wake-ready. A device that does not understand it ignores it,
per §10.

A refusal is `{ "t": "adopt_ack", "ok": false, "err": "bad_frame" }` for an address that is not
plausibly one, or `"internal"`. The token path adds three refusals of its own — `bad_token`,
`not_entitled`, `device_limit` (§6). A device MUST NOT retry a refusal on the same connection; a
relay that does not implement adoption simply never answers, and the device gives up at the
end of the connection.

**An agent is never moved to another account by its own `adopt`.** A relay answers
`{ "t": "adopt_ack", "ok": false, "err": "not_adoptable" }` to an `adopt`, by address or by
token, that would bind a device another account owns to a different account, when that device
is an agent — its record holds an agent's board, or this connection's `hello` named one (§4
`hello`) — or when its record has never declared a board at all, because an owned device not
known to be a dongle is not moved either. The refusal comes before anything else is decided,
before a request for an address with no account could be parked for a later sign-up to bind.

The reason is the token. An agent's token is a file on a computer, readable by whatever can read
that file, so holding it proves nothing about owning the machine; a dongle's reaches flash only
through physical access, which is why a dongle may still re-bind by this frame. Nothing
legitimate is lost: reinstalling an agent mints a new device id, which adopts with no owner; the
address or token an agent offers is erased once acknowledged; and an owner who releases an agent
leaves it on no account, where any account may adopt it.

The connection stays open after the refusal, and the device goes on serving the account that
owns it. It treats `not_adoptable` as any other `adopt_ack` refusal: never retried on the same
connection, offered again on the next. Telling the owner is the service's business and is not on
the wire; ours writes one entry in the owning account's Activity per agent per hour, naming the
machine and never the address that asked.

### `rekey_ack`

```json
{ "t": "rekey_ack", "id": "5e1c0a9b7d3f2468", "ok": true }
```

```json
{ "t": "rekey_ack", "id": "5e1c0a9b7d3f2468", "ok": false, "err": "owner_mismatch" }
```

Answers `rekey` (§4). `id` echoes the frame's `id` when it was 16 lower-case hex characters, and
is `null` when it was not. There is no `replay` member, and a device MUST NOT look for one: a swap
answered again is `ok` like the first, nothing on the wire tells the two apart, and a device acts
on `id`, `ok` and `err` alone. The frame's members are exactly `t`, `id`, `ok` and, on a refusal,
`err`.

**The swap is a compare-and-swap on the token this connection proved.** A relay replaces its
stored token with `token` only while its record still holds the token this connection's proof
verified, and from then on proves with the new one. So a holder of a copied token who swapped
first leaves the genuine device's connection `stale` rather than racing it, and a copy holder
whose connection proved the old token cannot swap after the genuine device has. A relay decides,
in this order:

| Step | Answer |
|---|---|
| The device is not an agent: the record's board before this connection, or the board this connection is held to, is not an agent's (§4 `hello`) | `unsupported` |
| `id` is not 16 lower-case hex; `token` is not §2's form; `expect_owner` is present and not a non-blank string of at most 128 characters; `id` is not the first 16 hex of the SHA-256 of `token`'s text; or `token` IS the token this connection proved | `bad_frame` |
| The record is gone or revoked | `stale`, then close `1008` |
| The record already holds `token`: the swap landed and its answer was lost | the account check below, when `expect_owner` is present; otherwise `ok`, nothing written |
| The record holds neither `token` nor the token this connection proved | `stale`, then close `1008` |
| `expect_owner` is present | the account check below |
| The device's token was replaced in the last 86 400 seconds | `rate_limited` |
| Otherwise | the swap, and `ok` |

A second `rekey` on the same connection is answered `bad_frame` without being read, and a failure
of the relay's own storage is `internal`. A replay is never `rate_limited`: the limit applies to a
swap, and a replay writes nothing. **One rotation per device per 24 hours**: an agent rotates
once, and a loop is a defect to cap.

**The account check (`expect_owner`)** is the installer's: our dashboard's Windows update line
names the account the machine is on, and the agent sends it for as long as the installer's record
stands. It is decided BEFORE the daily limit and before any write, and identically on the fresh
and replay branches — whoever moved the record to the offered token may have planted it there, and
an `ok` would tell the device the installer's check had passed. Addresses compare as addresses,
case ignored.

| The device's record | Answer |
|---|---|
| On an account, the same address as `expect_owner` | the swap goes on: `ok` (a replay: `ok`, nothing written) |
| On an account, a different address | `owner_mismatch` |
| On no account, with its own request to join exactly that address waiting because the address has no account yet | `unowned`; nothing is swapped |
| On no account, any other case | `owner_mismatch` |
| Any, with no `expect_owner` in the frame | no check: the swap goes on whatever account the device is on |

`owner_mismatch` names no owner, and does not say whether any account holds the device. A device
on no account with no such request is refused like one on another account: an identity on no
account may be one whose token another party holds, and joining it to the named account would
hand that party a machine on it.

What the device does with each answer:

| Answer | The device |
|---|---|
| `ok` | Makes the replacement its token; the old one no longer connects. The installer's account is answered, and its record is cleared. |
| `rate_limited` | Drops the replacement and keeps the current token: the relay answers a replacement it already holds `ok`, never this, so proving with the replacement would only be refused. The account check comes before the limit, so a device that reaches it has passed any check the frame asked for, and the installer's record is cleared. |
| `unowned` | Keeps its identity AND the replacement: the account is checked before the relay looks at which token it holds, so this answer does not say which one that is. It asks to join the account its `rekey` named (`expect_owner`) with `adopt` (§4 — one per connection), and the installer's record STANDS, so the next connection checks again; it is spent by `ok` or `rate_limited`. From agent 0.36.4 (§4 `rekey`, "After an `adopt`, the `rekey` waits for its answer"): when this connection's `adopt` asked for that same address and was acknowledged, it sends nothing; otherwise, when this connection's `adopt` already went, it saves the address and offers it first on the next connection; and only when this connection has sent no `adopt` does it send one, saving the address too. |
| `owner_mismatch` | Sets its identity aside and joins the named account as a NEW device: a fresh `device_id` and token, enrolled on the next connection (§3.2) and adopting the named address. No `bye` `uninstall`: the old registration stays on the account that holds it, for that account to remove. The connection that carried the old identity ends. A device sets at most one identity aside per process run; a later `owner_mismatch` in the same run keeps the identity it has and checks again on the next connection. |
| `stale` | The relay has closed the connection `1008`; neither of this device's tokens is the record's any more, and the device needs enrolling again. |
| `bad_frame`, `unsupported`, `internal`, any other | Keeps the replacement saved and offers it on the next connection. |

**A failed clear of the installer's record changes nothing on the wire.** The device carries on
as before, and its next connection sends `expect_owner` again: the relay answers it `ok` at most
once a day and `rate_limited` otherwise, so a record that cannot be removed costs one `rekey` per
connection and never a loop. After an `owner_mismatch` whose record cannot be cleared, the device
carries on as the FRESH identity in the same run: it says `bye` `stop` for the identity it set
aside, closes `1000`, and its next connection enrols the fresh one and offers `adopt` for the
named address. A relay does not offer `rekey` on that enrolling connection — the record held no
board before it — so the account is checked again on a later one (`unowned` while the request to
join waits).

An answer that does not arrive is honoured whenever it does; meanwhile the replacement stays saved,
and the next connection proves with it first (§4 `rekey`).

### `wake`

```json
{ "t": "wake", "req_id": "…", "mac": "AA:BB:CC:DD:EE:FF", "repeat": 3 }
```

`repeat` is optional, 1–5, default 3 — the number of bursts. Devices MUST clamp out-of-range
values rather than rejecting the request.

**`mac` is required.** A `wake` without one is answered `ok:false, err:"bad_frame"` (§6) —
it is a missing required field, not a request to be interpreted. The caller is the only side
that knows which machines exist, so a device asked to wake nothing in particular has nothing
to fall back to and no way to guess; a relay that lets a caller omit the MAC must resolve one
itself before the frame leaves.

### `power`

```json
{ "t": "power", "req_id": "…", "action": "sleep" }
```

Asks the device to change the power state of the machine it runs on. Only sent to devices
advertising the `power` capability.

`action` is **required** and is one of:

| `action` | Meaning |
|---|---|
| `sleep` | Suspend to RAM. The machine stays wakeable by the same magic packet that woke it. |
| `restart` | Reboot. |
| `shutdown` | Full power off. |

Anything else — a missing `action`, an unknown string, a non-string — is answered
`ok:false, err:"bad_frame"`. It is not clamped and not defaulted: there is no safe guess between
"suspend this machine" and "switch it off", and a device that picked one would be choosing on
behalf of a caller who failed to say.

**`sleep` is the action a caller should reach for first**, and the reason is mechanical rather
than editorial. A sleeping machine wakes reliably; a machine that has been shut down wakes only
if its firmware and adapter were configured for it, which frequently they are not (see
`wake_from_off` in `status_result`). Shutting a machine down can therefore end a caller's ability
to reach it at all, which no other command in this protocol can do.

There is no `power` command for a machine other than the one the device runs on. A device
switches off its own host and nothing else — the address in a `wake` names a peer on the
segment, but powering down a peer would require an agreement with that peer that this protocol
does not have and should not invent.

### `rdp_enable`

```json
{ "t": "rdp_enable", "req_id": "…" }
```

Asks the device to switch Remote Desktop on for the machine it runs on, so that a caller who has
just woken a machine and been told its Remote Desktop is off has something to press. Only sent to
devices advertising the `rdp` capability.

The device answers `rdp_enable_result` (§4) **after** doing the work, unlike every other command
here — that section says why, and the difference is the reason this is a frame of its own rather
than a fourth `power` action. A `power` frame carries an acceptance semantics in its reply that
this command cannot honestly use, and a receiver cannot tell two meanings apart inside one frame
type.

**It takes no parameters, and that is a security property rather than an omission.** The two rules
below are the device's, and a relay has no field with which to soften them:

1. **Network-level authentication MUST be required**, and it MUST be set *before* connections are
   admitted. Consider the two partial failures: authentication first, then the write that admits
   connections fails, and the machine is left exactly as safe as it was with one setting tightened.
   The other order leaves a listener that establishes a session *before* authenticating, on a
   machine whose owner pressed a button in somebody's product. The ordering is the whole safety
   argument, not a preference.
2. **Nothing beyond the local network may be opened.** On Windows that means the firewall rule is
   enabled for the private and domain profiles and **never** for public. Nothing here touches a
   router, a UPnP mapping or a port forward, and no relay may ask it to.

A device that cannot do both MUST answer `unsupported` and change nothing. Doing the part it can
would be worse than refusing: it is exactly the pre-authentication listener rule 1 exists to
prevent, created by a command whose name says it is making things work.

**These rules bind any implementation of this verb, not only ours.** A device that answered
`rdp_enable` by opening a machine to the internet, or by admitting connections without
authentication, would be a materially more dangerous command wearing this one's name — and a
caller cannot tell which it is talking to, because a capability string is all it has to go on.
If your device would do something less safe than the above, do not advertise `rdp` and do not
implement this frame; add your own and let the difference be visible.

Our own agent implements this on Windows only — `fDenyTSConnections`, the RDP-Tcp WinStation's
`UserAuthentication`, and the built-in Remote Desktop firewall rule group — and a build for any
other platform simply does not advertise `rdp`. §4's rule keeps the command off those sockets
rather than leaving the device to refuse a frame it should never have been sent.

The built-in group is matched by display name, and real machines miss it: a Windows in another
display language localises the name, and machines exist whose group has been renamed or
stripped outright. Where the group cannot be matched — and only for that reason, never to route
around a privilege refusal — a device MAY fall back to adding **one explicit inbound rule of
its own** for the configured RDP port, under **exactly the same profile restriction** (private
and domain, never public), idempotently (any previous rule of the same name removed first). The
reply's `note` names which path succeeded (§4), because the two leave different artefacts for
whoever inspects the firewall later. A fallback that widened the scope would make the machine's
safety depend on which error path the command happened to take, which rule 2 exists to forbid.

Where Group Policy already answers the question, a device SHOULD answer `unsupported` rather than
`no_privilege`: a policy is not something elevation overcomes, and sending somebody to run their
agent as an administrator against a decision their organisation made wastes their evening.

There is no `rdp_enable` for a machine other than the one the device runs on, and there is no
frame that turns Remote Desktop off. Switching a listener on is a thing an absent owner asks for
because they cannot reach the machine; switching it off is a thing they can do from the session
this command gave them, and a remote verb for it would be a way to lock somebody out of their own
machine from the internet.

### `wake_prepare`

```json
{ "t": "wake_prepare", "req_id": "…" }
```

Asks the device to prepare its host machine to be WOKEN — to switch off the settings that
quietly defeat the magic packet this whole protocol exists to deliver. Only sent to devices
advertising the `ready` capability, and answered `wake_prepare_result` (§4) **after** the work.

The command exists because the usual culprits are locally fixable in milliseconds and remotely
undiagnosable forever. The two `steps` of the reply name them, and each platform fills the two
steps with its own settings:

| Platform | `fast_startup` | `adapter` |
|---|---|---|
| Windows | `HiberbootEnabled`, the setting that turns "shut down" into a hybrid hibernate most adapters will not wake from. The device sets it to 0. | The wake-target adapter's `*WakeOnMagicPacket` driver property, and the power manager's arming of the device (`powercfg /deviceenablewake`). The device switches the property on and arms the adapter. |
| Linux | Always `already`: there is no such setting. | The interface's wake-on-LAN magic-packet flag (the ethtool `wol g` setting, written through the kernel's own interface), the bus device's wakeup switch (`/sys/class/net/<if>/device/power/wakeup`), and — where NetworkManager manages the interface — the profile's `802-3-ethernet.wake-on-lan` set to `magic`, so NetworkManager's own re-activation agrees. The device re-applies the flag and the switch at every start and every resume once a `wake_prepare` has succeeded on it, because the flag is the driver's and comes up in the chip's default state after a reboot; a profile that will not take the write is reported in the `note`, never as a failed step. |
| macOS | Always `already`: there is no such setting. | Wake for network access (`pmset`'s `womp`), switched on for every power source, effective at once. Ethernet only: a Mac wakes on a magic packet over Ethernet alone, so a device whose wake target is a Wi-Fi radio answers a `failed` adapter step with its own sentence and writes nothing. |

The adapter the device prepares is the machine's wake target — the first WIRED interface among
those whose MACs it reports in `hello.macs`, the addresses a service registers as the machine's
wake target, else the first of them — so the fix lands on the interface a wake would actually
arrive on, not merely some interface.

**It takes no parameters, `rdp_enable`'s reasoning**: there is no field with which a relay
could aim the writes at a different adapter or a different setting, and the rules are the
device's own. A driver whose switch does not exist — a Windows driver with no
`*WakeOnMagicPacket`, a Linux driver with no wake-on-LAN at all — is a `failed` adapter step
with its own sentence, never a guess: writing a property the driver never exposed configures
nothing. The sentence is the one the device's `wakeDetail` carries, so the diagnosis and the
refusal agree.

Like `rdp_enable`, this verb changes the machine rather than merely reading it, so the same
posture applies: a device MUST NOT restart the adapter to make a driver setting bite (the
reply's `note` tells the truth about when it takes effect instead), MUST answer a concurrent
`wake_prepare` with `busy`, and SHOULD re-read the facts it just changed so its next
`status_result` describes the machine as it now is rather than as it was cached.

A device that advertises `ready` also reports the **wake-readiness facts** beside the connect
facts it already carries in `status_result` — additive members under §2/§10's unknown-field
rule: `fastStartup` (boolean, sent by Windows devices alone: Linux and macOS have no such
setting, and a service judges each half on its own), `wakeReady` (boolean: the wake-target
adapter is set to wake the machine on a magic packet, both halves of whatever the platform's
two halves are — armed AND the driver's switch on; the wake-on-LAN flag AND the device's
wakeup switch; Wake for network access AND a wired target), and `wakeDetail` (one bounded
sentence naming the failing half, present only beside a false `wakeReady`; reference bound
120 characters). Absent members mean "could not read", never a guess — the block's standing
rule; on Linux the kernel hands the read of the wake-on-LAN flags, like the write, to a process
with CAP_NET_ADMIN alone, so a device running without it (a copy started by hand as an ordinary
user) sends no `wakeReady` at all rather than a guess, and answers `wake_prepare` with
`no_privilege`. The facts are what give this command a button to sit behind; the command is
what makes the facts actionable.

Two more members ride the connect block since agent 0.16.1, additive under the same rule:
**`wakeFromOff`** and **`wakeNote`** — the `machine` block's `wake_from_off` and `wake_note`
(§4 `status_result`), repeated verbatim from the same read, so the two blocks of one frame can
never disagree. They are repeated here because the connect facts are what a service persists
against the machine, and the answer is needed at exactly the moment the machine is off and
cannot be asked: a dashboard deciding whether a wake press sends a magic packet or switches the
smart plug that feeds the machine. `wakeFromOff` is `yes`, `no` or `unknown`, and `unknown` is
SENT rather than omitted — a service must be able to tell "the device could not say" from "the
device never reported"; `wakeNote` is at most 200 characters and absent when there is nothing
to say. Any device that reports a `machine` block SHOULD carry the pair here as well.

**Four more members say what KIND of machine this is** (added 2026-09-06), additive under the
same rule and reported by any software device that can read them, `ready` capability or not:

- **`chassis`** — `laptop` or `desktop`, and nothing else. It is the firmware's own System
  Enclosure declaration (the SMBIOS type-3 chassis code) folded onto two words: 8, 9, 10, 14,
  30, 31 and 32 are `laptop`; 3–7, 13, 15, 16, 17–24 and 35 are `desktop`; every other code —
  `Other`, `Unknown`, a hand-held, a docking station, a code this vocabulary has never seen — is
  OMITTED. A device whose platform makes no such declaration reports the fact only where its own
  identifier settles it.
- **`battery`** (boolean) — the machine has a system battery. `false` is a positive finding (the
  platform was asked and said no battery); a platform that answered "unknown" omits it.
- **`standby`** — `modern`, `s3` or `none`: which sleep model the machine offers. `modern` is
  the S0 low-power idle state — Windows Modern Standby, Linux `s2idle` — in which the machine
  stays partly running and its network hardware can still answer; `s3` is the classic
  suspend-to-RAM; `none` is a machine that offers neither, which is what a virtual machine
  reports. Omitted where the platform has no such vocabulary, or the listing could not be read.
- **`wowlan`** (boolean) — the machine's FIRST WIRELESS adapter, in the `hello.macs` wake order,
  is set to wake it on a magic packet: the two halves `wakeReady` asks of the wake target, asked
  of the radio instead. Omitted where the machine has no wireless adapter (there is no adapter
  for the fact to be about), where the arming could not be read, and on a platform whose Wi-Fi
  wake is not a packet the adapter itself answers.

All four obey the block's standing rule, and it matters more here than anywhere else: **an
absent member means the device could not read the fact, and a service MUST NOT render it as
`desktop`, `false` or `none`.** Each is a positive finding or nothing — a chassis code outside
the two words, a battery flag the platform reported as "unknown status", a sleep listing the
device could not parse and a machine with no radio all send NOTHING rather than a value, because
every one of these renders as a sentence about somebody's hardware.

They exist because the alternative is a guess, and the guess is wrong in both directions. A
service with only `adapters` to go on infers "no wired adapter, therefore a laptop, therefore a
packet cannot wake it" — and a Modern Standby laptop whose radio is armed genuinely does wake on
a magic packet (Windows supports it natively in that state), while a desktop on Wi-Fi is not a
machine whose lid anybody can open. With these four a service can be deterministic where it was
inferring: offer the packet to a `standby: modern` machine with `wowlan: true`, and where it
cannot, name the wall in one true sentence — "this is a laptop on Wi-Fi; open the lid" — instead
of a sentence hedged with "most machines like this are".

Our agent reports `chassis` and `battery` on all three platforms, `standby` on Windows and Linux,
and `wowlan` on Windows and Linux. On macOS it sends neither `standby` nor `wowlan`, and that is
a decision rather than a gap: Apple's sleep is neither of this vocabulary's two words, and a
Mac's Wi-Fi wake is a sleep-proxy arrangement in which another host answers for the sleeping
machine rather than the adapter answering a packet, so neither value would be true of it.

**`adapters`** is the wake-adapter inventory, reported by any software device that can classify
its adapters, `ready` capability or not (ours on Windows, Linux and macOS): one row per adapter the
machine could be woken through. It is the population `hello.macs` reports, in the same wake order
and under the same bound of eight, so the first row is the machine's wake target.

```json
"adapters": [
  { "mac": "00:00:5E:00:53:10", "wired": true,  "up": true },
  { "mac": "00:00:5E:00:53:11", "wired": false, "up": true },
  { "mac": "00:00:5E:00:53:12", "wired": false, "up": true, "virtual": true }
],
"adaptersReadAt": 1764806400,
"wakeOnPattern": ["00:00:5E:00:53:10"]
```

`mac` is §2's output form, the spelling `hello.macs` carries, so a service joins the two lists byte
for byte. `wired` means PHYSICALLY wired: never a radio, never a virtual adapter's pretence. `up` is
whether the adapter's LINK is up at read time, the wake order's first key, so the row says why it
leads or trails the ones beside it. A row is kept whole or not at all: a service takes an entry
only with a §2-form `mac` and two genuine booleans.

**`virtual`** is sent ONLY as `true`, on a row the operating system says is not a physical adapter
a magic packet could reach — a hypervisor's virtual switch or host-only adapter, a tunnel, a
bridge whose address is no physical card's — and `wired` is `false` beside it. A device MUST NOT
send it as `false` or `null`; a relay keeps only a boolean `true`, and drops any other value ALONE
with the row kept. Virtual rows sort behind every physical row, the `hello.macs` order's rule for
an interface the device cannot vouch for. A physical adapter's own address is never virtual,
whatever bridge or switch also wears it. A service MUST NOT read the member's absence as proof of
a physical card: ours still treats a locally administered address, or a hypervisor maker's
address prefix, as virtual without it.

**`adaptersReadAt`** is unix seconds of the operating-system read the rows came from — not of the
frame — and it rides every block that carries `adapters` and no block that does not. A device
re-sends one read for a while (ours trusts a read for fifteen minutes), and a read taken in the
first second after a resume can miss a NIC still enumerating or a driver still binding. So a
service that concludes an adapter has GONE needs two distinct reads some time apart, and only this
clock says whether two reports are two reads. Ours re-reads a minute and three minutes after every
resume and sends a `report` when the list changed. A relay keeps it only beside a surviving
inventory, and ours only as an integer within 30 days before and ten minutes after its own clock;
a bad value drops the member alone, which is exactly a device that predates it.

**`wakeOnPattern`** lists, in wake order and §2's form, the physical adapters among `adapters`'
population whose driver has "Wake on pattern match" ON. With it on, an adapter wakes the machine
for ordinary traffic matching patterns the operating system programs into it, so on a busy network
a machine put to sleep wakes again a minute or two later. It is positive-or-absent and never
empty: omitted when no adapter has it on, when the setting could not be read, and on any platform
with no such setting, so absence never means "off everywhere" to a reader that needs the positive
fact. At most eight entries; a relay normalises each to §2's form and drops one that is then not a
MAC. Our agent reports it on Windows alone, from the driver's standard `*WakeOnPattern` keyword,
where only the value `1` counts as on. It is the fact behind `wake_pattern_off` (below), and the
member a device carrying that verb reports.

There is deliberately no `wake_unprepare`. Preparing a machine to be woken is what an absent
owner asks for because a wake failed; the reverse is a hand-on-the-machine preference, and a
remote verb for it would be a way to strand somebody's machine from the internet.
`wake_pattern_off` is not that verb: it switches off a setting that wakes a machine nobody asked to
wake, and never one a magic packet needs.

### `wake_pattern_off`

```json
{ "t": "wake_pattern_off", "req_id": "…" }
```

Asks the device to switch "Wake on pattern match" off on every physical network adapter of its host
machine, and to leave the magic-packet setting exactly as it is. Only sent to devices advertising
`ready` — the same fixer as `wake_prepare`, changing the same adapters' power-management settings —
and answered `wake_pattern_off_result` (§4) **after** the work.

A magic packet needs only the magic-packet setting, so turning pattern-match wake off costs the
wake path nothing and stops the machine waking on traffic nobody meant as a wake.

**It takes no parameters**, `wake_prepare`'s reasoning: which adapters and which driver settings
are the device's to decide, and a relay that could name them could be made to switch off the
setting a magic packet needs. The population is every adapter the device calls physical, with a
link or without one — a card with an empty socket wakes the machine on a pattern match the moment
it has a link again — which is wider than `wakeOnPattern`'s. An adapter whose driver exposes no
such setting is passed over, because writing a setting the driver never declared configures
nothing.

`wake_prepare`'s posture applies: a device MUST NOT restart an adapter to make the change bite
(its relay connection runs over one), answers a concurrent `wake_prepare` or `wake_pattern_off`
with `busy` because both write the same drivers' settings, and answers a frame with no `req_id`
with nothing at all. A device on a platform with no such setting answers `unsupported`; ours
implements the verb on Windows alone.

`ready` was advertised before this verb existed, so the capability alone does not say a device
can answer it, and §2's silent ignore would leave the caller waiting out its timeout. Our service
sends it only to a device that has reported a non-empty `wakeOnPattern`, which only a device
carrying the verb reports.

### `ssh_setup`

```json
{ "t": "ssh_setup", "req_id": "…", "public_key": "ssh-ed25519 AAAAC3Nz… you@example.com" }
```

Asks the device to SET SSH UP on its host machine, and answers `ssh_setup_result` (§4) **after**
the work. Only sent to devices advertising the `sshready` capability.

It exists for the same reason `rdp_enable` does, aimed at the protocol the other two platforms
actually use. A device already reports, before anybody opens a client, that no SSH daemon is
listening on the machine its owner just woke (`sshListening`, `sshPort`); until this command
that sentence had no button beside it, and the alternative was talking somebody through an
elevated package install, a service enable, a firewall rule and an authorized-keys file on a
machine they cannot see.

**`public_key` is exactly one OpenSSH PUBLIC key line** — an algorithm from the closed set
`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`,
`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`; a base64 body that decodes
and whose own first wire field names that same algorithm; and an optional comment. `ssh-dss` is
deliberately outside the set: OpenSSH has refused DSA by default since 7.0 and dropped it
entirely in 10.0, so authorising one would write a line the daemon on the other side of the same
fix will not read. Surrounding whitespace — the CRLF a Windows clipboard adds — is trimmed and
the line accepted; an INTERIOR newline is refused, because it means two keys or a private key's
block. **A device MUST validate before it touches the machine and answer `bad_key` otherwise**:
a machine that ended up with a package installed and a service running because somebody pasted
the wrong half of a key pair is exactly what that ordering prevents. A device MUST NOT generate
a key, and MUST NOT accept, store or transport a private one.

The five steps, in the order a device MUST run them, with what each fills per platform:

| Step | Windows | Linux | macOS |
|---|---|---|---|
| `install` | The `OpenSSH.Server~~~~0.0.1.0` optional feature. May need Windows Update; a refusal is `capability_refused`. | `openssh-server` (or `openssh`) through whichever package manager is on PATH — apt-get, dnf, yum, zypper, pacman, apk. None of them, and no daemon already installed, is `no_package_manager`. Where the manager cannot LOCATE the package, a device SHOULD refresh the index once and retry the install once — never a loop — because a stale index is the ordinary reason a package that exists cannot be found. Where the manager cannot reach its sources at all, the step fails with the fetch error and the wall is `no_package_source`. | Always `already`: every macOS ships sshd. |
| `service` | `sshd` set to start automatically and started, through the Service Control Manager. | `systemctl enable --now` on whichever of `ssh.service` and `sshd.service` systemd has loaded. | Remote Login, through `systemsetup`. A Mac that has not granted the device Full Disk Access refuses this, which is `needs_full_disk_access`. |
| `firewall` | The inbound rule `OpenSSH-Server-In-TCP`, present and enabled for EVERY network profile. | ABSENT — see below. | ABSENT — see below. |
| `key` | Appended to `%ProgramData%\ssh\administrators_authorized_keys`, whose ACL is reset to the built-in Administrators group and LocalSystem and nothing else. | Appended to `~/.ssh/authorized_keys` of the signed-in console user, directory `0700`, file `0600`, both owned by that account. | The same as Linux. |
| `auth` | `PasswordAuthentication no` and `PubkeyAuthentication yes` in `%ProgramData%\ssh\sshd_config`, then the daemon restarted. | The same, in `/etc/ssh/sshd_config`. | The same, in `/etc/ssh/sshd_config`, then the daemon restarted through launchd. |

**The order is a safety property, not a preference.** A key authorised for a daemon that is not
installed authorises nothing, and a firewall rule for a service that will not start is a hole
with nothing behind it — so the machine is made able to answer, then told to answer, then
allowed to be reached. And `auth` is LAST because it is the step that could lock a person out of
their own machine: **a device MUST NOT switch password sign-in off unless the key step reported
`done` or `already`**, so there is provably a key on the machine that will let them back in. A
sequence whose key step failed stops before `auth` and leaves password sign-in as it was found.

**A step's `detail` is the machine's own COMPLAINT, never its first line of progress.** A real
machine answered a failed install with `Reading package lists...` — apt's opening narration,
offered to somebody as the reason their machine could not be set up. A device SHOULD take the
line that carries the package manager's own error prefix (`E:`, `Error:`, `error:`, `ERROR:`),
else the last line the command wrote to standard error, else the last line it wrote at all, else
the exit status in words; and it MUST keep the two output streams apart to do so, because a tool
that narrates on one and complains on the other loses the complaint when they are merged. One
line, never a stack trace, and bounded well inside §1's ceiling.

`already` is a first-class outcome throughout, and a device SHOULD reach it by LOOKING rather
than by writing and calling the write idempotent: a service that was already running must not be
restarted, an authorized-keys line already present must not be appended a second time, and an
sshd_config that already holds both directives must not provoke a daemon restart. Pressing the
button twice on a machine that is already set up is a thing people do, and the second press must
cost nothing.

**Windows opens the firewall on every profile, and Linux and macOS open no firewall at all.**
Both are decisions. Every profile — rather than the private-and-domain pair `rdp_enable` admits —
because a real machine had the OpenSSH rule scoped to Private alone and answered nothing on a
network Windows had classified Public, which from a client is indistinguishable from a machine
that is switched off; SSH's own key-only authentication is what makes the wider scope
defensible where Remote Desktop's is not, and the `auth` step is what guarantees it on the same
pass. Nothing at all on Linux and macOS because those platforms' defaults already admit the port
(ufw is inactive on a stock Debian or Ubuntu, firewalld's default zone permits the ssh service,
macOS's application firewall admits a signed system service), and where an administrator has
closed it they closed it on purpose: a rule the device did not close is not a repair.

**Nothing here reaches the internet.** The device opens a port on the LOCAL network its machine
is sitting on and on nothing else; no router is touched, no UPnP mapping is made and no port is
forwarded. Reaching the machine from anywhere else stays its owner's own decision, made with
their own mesh or relay tool, exactly as `rdp_enable` has it.

**The `auth` step edits the root sshd_config and follows no `Include`.** Debian and Ubuntu ship
`Include /etc/ssh/sshd_config.d/*.conf` at the TOP of that file, and sshd takes the first value
of a directive — so a drop-in under that directory naming either directive still wins. A device
SHOULD say what it wrote and MUST NOT create files in a distribution's own drop-in directory,
which is a claim on somebody else's namespace.

After the sequence a device MUST re-read `sshListening` and `sshPort` and carry them on the
reply, and SHOULD send an unsolicited `report` (§4) with the fresh `connect` block, so a
dashboard's SSH button goes live on the same second rather than at the next status sample.

A device that advertises `sshready` also reports **three SSH set-up facts** beside the connect
facts it already carries in `status_result` — additive members under §2/§10's unknown-field
rule, and positive-or-absent like every other member of that block:

- **`sshSetup`** — `ready` (the device can set SSH up on this machine) or `unsupported` (it
  cannot). Sent only where there is something to set up: a device whose `sshListening` is `true`
  sends NEITHER this nor the wall, because the question does not arise on a machine that is
  already answering SSH. An UNREADABLE listener is not the same thing — a machine with no
  sshd_config is a machine with no sshd — so a device SHOULD still send the fact there.
- **`sshSetupWall`** — why not, from the closed set `needs_full_disk_access`,
  `no_package_manager`, `no_package_source`, `capability_refused`, `no_privilege`.
  `no_package_source` is the opposite finding to `no_package_manager`: an installer IS there and
  what it installs from is not — an end-of-life release whose mirrors answer 404, or a machine
  with no route to them — so the next move is somebody's package sources rather than their
  distribution. It rides beside `unsupported` and
  NOWHERE ELSE: a wall against a `ready` machine would name an obstacle the same frame says is
  not there. A device may legitimately send `unsupported` with no wall, where nothing in the
  vocabulary describes what it found.
- **`sshConfigured`** (boolean) — the daemon is INSTALLED on this machine and an authorised key
  already sits where this device's own fix writes one. It exists to tell "set up, and switched
  off" from "never set up": two machines that look identical through `sshListening: false` and
  need opposite buttons, one offering the toggle and one offering the whole set-up. Sent only
  when true.

The three walls a device can only learn by TRYING — Windows Update refusing the capability,
macOS refusing the Remote Login switch without Full Disk Access, and a package manager unable to
reach its sources — are recorded by the device after an attempt and reported until an attempt
clears them. Each costs a network fetch or a process spawn to ask, which a status poll may not
spend. The other two are read afresh every time, and a device MUST NOT remember them: a machine
that has since gained a package manager, or whose service has been reinstalled with the rights it
needs, would otherwise report `unsupported` for a wall its owner had already cleared.

### `ssh_toggle`

```json
{ "t": "ssh_toggle", "req_id": "…", "on": false }
```

Asks the device to switch its host machine's SSH daemon on or off, and answers
`ssh_toggle_result` (§4) after the work. Only sent to devices advertising `sshready`.

`on` is REQUIRED. A device MUST refuse a frame without it with `bad_frame` rather than assume a
direction: a machine switched off because a field was missing is not an outcome any default may
produce.

`on: true` sets the service to start automatically and starts it, and enables the firewall rule
where the platform has one. `on: false` stops it, sets it not to start at boot, and disables —
never DELETES — that rule, so switching back on can re-enable Windows' own rule rather than
re-invent it. On Linux a device MUST take the socket-activation unit down with the service where
one is loaded, or a machine told to stop answering SSH answers the next connection anyway. On
macOS both directions are the Remote Login switch.

**A toggle installs nothing, removes nothing, and neither reads nor writes the authorized-keys
file.** Switching SSH off is a person saying "not now", never "forget my key" — a toggle that
erased the key would make switching it back on a second set-up — and switching it on is not a
licence to install a package nobody asked for. A machine toggled off and on again is the machine
it was, which is what makes the switch safe to press twice.

Like `ssh_setup` it re-reads the posture onto its reply and SHOULD send a `report`, and it shares
that command's lock: one SSH command at a time, the second answered `busy`.

### `ssh_password_signin`

```json
{ "t": "ssh_password_signin", "req_id": "…", "on": true }
```

Asks the device to switch password sign-in to its machine's SSH daemon on or off, and answers
`ssh_password_signin_result` (§4) after the work. Only sent to devices advertising `sshpassword`.

`on` is REQUIRED and there is no default. A device MUST refuse a frame without it with `bad_frame`
and touch nothing: a machine whose passwords were taken away because a field was missing is the
accident that refusal exists to prevent. It is `ssh_toggle`'s rule, one verb over.

- **`on: true` puts back what the device recorded finding, and nothing else.** A directive the
  file named before is written again with its recorded value; a directive the file never named is
  REMOVED, so the daemon's own default applies once more rather than the file making a claim its
  owner never made. **Key sign-in is never touched in either direction**, whichever way this
  command goes.
- **`on: false`** switches password sign-in off again, exactly as `ssh_setup`'s own `auth` step
  does.

**A device restores a setting it changed and never one it merely found.** That rule needs a
memory of what was changed, and the memory has to outlive the process — the set-up runs today and
the restore is pressed next week, on a machine that has rebooted twice. So a device that switches
password sign-in off MUST record what it found first, keep the record with its own state, and
answer `not_ours` where there is none. It is not a consent record and nothing is ever re-applied
from it: it answers two questions and no others — may a restore proceed, and is this a machine
whose passwords we switched off.

The safety property of the other direction is `ssh_setup`'s: **a device MUST refuse to switch
password sign-in off where its machine authorises no key**, with `no_key`, or the press takes away
the only way in.

Like `ssh_setup` it shares that command's lock — one SSH command at a time, the second answered
`busy` — and it SHOULD be followed by an unsolicited `report` (§4), so a dashboard's card moves on
the same second rather than at the next status sample.

A device that advertises `sshpassword` also reports **two password facts** beside its connect
facts, additive members under §2/§10 and positive-or-absent like every other member of that block:

- **`sshPasswordAuth`** (boolean) — whether this machine's SSH daemon still accepts a password.
  **It MUST be read from the daemon's own effective configuration and never from the text of
  sshd_config**, and the difference is a machine that is wrong in the direction that matters: an
  `Include` line (Debian and Ubuntu ship one at the TOP of the file), a drop-in under
  `sshd_config.d/`, and a `Match` block each make a file reader answer a different question from
  the one the daemon answers. The read takes in BOTH directives that admit a password —
  `PasswordAuthentication`, and the keyboard-interactive one, which with `UsePAM yes` answers a
  client by running the machine's PAM stack and asking for the account's password. macOS ships
  exactly that combination, so a Mac whose sshd_config says `PasswordAuthentication no` still
  takes one. Passwords are reported ON when either is `yes`. It is ABSENT — never `false` — where
  the daemon could not be asked at all, and **a reader MUST NOT render an absent member as
  "passwords are off"**: that is the one reading somebody would act on by not looking further.
- **`sshPasswordsTurnedOffByUs`** (boolean, sent only when true) — the device holds the record
  described above, so the restore can do something. A machine whose owner, or whose distribution,
  switched password sign-in off answers `not_ours` to a restore, and this member is what lets a
  caller know that before it offers the button.

### `ssh_key_mint`

```json
{ "t": "ssh_key_mint", "req_id": "…" }
```

Asks the device to MAKE an SSH key in the profile of whoever is signed in at its host machine,
and answers `ssh_key_mint_result` (§4) **after** the work. Only sent to devices advertising the
`sshmint` capability. It takes no fields beyond the envelope: everything about the key is decided
by the machine it is made on, and a field naming a path, an account or an algorithm would be a way
to aim a private key somewhere nobody checked.

**It exists because `ssh_setup` installs a key somebody supplied, and a supplied key is a key
whoever supplied it holds.** A service session that has been taken over can supply an attacker's
own public key and buy a shell on somebody's computer. A minted key inverts that: the private half
comes into existence on the machine its owner is typing at, never travels, and is never held by
the service — so the account grants access BETWEEN machines it already controls rather than
granting shell access to whoever holds a cookie. The paste route stays for the client a device
cannot reach — a tablet, a work laptop, a jump host — and carries the same gates.

**A device MUST NOT transmit the private half, and MUST NOT accept one.** The only thing that
leaves the machine is the public line and its fingerprint.

What a device does, and what it must refuse:

- **The key is ed25519**, at `~/.ssh/id_ed25519_roosterwake` (`%USERPROFILE%\.ssh\` on Windows),
  written in `openssh-key-v1` with cipher `none` and kdf `none`. The filename is deliberately NOT
  one of OpenSSH's default identity names: a machine's own `id_ed25519` must not be displaced, and
  the caller names this file explicitly in whatever connection line it shows.
- **The comment is `roosterwake <machine name>`.** It is not decoration. A person reading
  `authorized_keys` on the far side has to be able to see which machine a line lets in and delete
  ONE line to revoke ONE machine, and the comment is the only field that can tell them.
- **A device that can open PuTTY or WinSCP MUST write the key a second time, as `<keyfile>.ppk`
  beside it, in PuTTY's own format.** Those two clients read neither `ssh_config` nor an
  `openssh-key-v1` container, so a machine holding only the OpenSSH file holds a key they cannot
  offer — and a target whose `ssh_setup` has switched password sign-in off then refuses the
  connection with nothing on screen to explain it. The twin is DERIVED and is never a key of its
  own: same algorithm, same 32 bytes, same comment, and the same access as the key beside it,
  because it holds the same secret. It is written on the pass that creates a key AND on a pass
  that finds one already there, so a machine whose key predates a device's twin writer gains one
  without anybody minting a second key; a twin that already says what the device would write is
  left exactly as it is. Its failure is NOT the mint's — the OpenSSH half is the whole of what a
  mint promises, and `ssh_launch` writes the twin again where it needs one — so a device MUST NOT
  refuse a good key over it.
- **The access is what OpenSSH demands, set BEFORE the key material is written.** Directory
  `0700`, private `0600`, public `0644`, owned by that account on Linux and macOS. On Windows the
  private key's ACL grants THREE principals — the user, LocalSystem and the built-in
  Administrators group, by SID rather than by name — and nothing else. Not "the user alone": a
  device running as a system service must be able to re-read the file for its own idempotency
  check, and an ACL that locks it out makes every later press report a foreign key at a path the
  device itself wrote. A file created and secured afterwards is readable by whatever its parent
  directory admits for as long as the two operations take, which is why the order is create,
  secure, then fill.
- **It is IDEMPOTENT, and the key's BYTES are never written twice.** A key the device recognises
  already at that path is answered `outcome: existing` with its own public half, and that key is
  never regenerated, never overwritten and never moved — the public half derived from the private
  file rather than read from the `.pub` beside it, so what the caller is asked to authorise is
  derived from the bytes the machine will actually sign in with. There is no overwrite branch.
- **The ACCESS is re-asserted on every pass, and what was put back is REPORTED.** "Never overwrite
  the key" and "never look at the file's permissions again" are two different promises, and only
  the first one is made here. A mode, an owner or an ACL drifts long after a key is written — a
  restored backup, a migrated profile, a policy re-applying inheritance, a script that chmods a
  home directory — and OpenSSH then refuses the key by name ("Permissions 0644 for … are too open.
  This private key will be ignored") while a caller that never re-checked still shows a connection
  line. Worse, a passphrase-less private key another local account can read is that account's
  route to every machine the key authorises, and the access is the only thing in front of it. So
  on an `existing` pass a device MUST re-assert the mode, the owner and, on Windows, the ACL, and
  MUST name what it actually changed in `repaired` (§4). It repairs ONLY what it set itself: not
  the location, not the contents, nothing the person chose. A repair restores the state the device
  created, so it can only tighten and it is idempotent — a pass over a key that is already right
  writes nothing and reports nothing, and the pass after a repair reports nothing further. An
  access that could NOT be put back is a refusal carrying the machine's own sentence, not a
  success carrying a key.
- **A file at that path the device does not recognise is `foreign_key_at_path`, and nothing is
  touched.** The reply MUST carry `path`, because the remedy is the person's and it is "move or
  rename this file": a refusal somebody cannot act on is a feature they can never use. An
  encrypted key, a key of another algorithm and a file that is not a key at all are all this one
  refusal — the taxonomy leads nowhere, the path does.
- **The user is resolved from LIVE sessions ONLY, and a machine with nobody signed in is
  `no_user_session`.** A device MUST NOT fall back to a record of who signed in LAST. Writing a
  passphrase-less private key into an absent person's profile and reporting success is the exact
  shape of a fact wearing a value it did not earn, and on Windows it is the likeliest way this
  command goes wrong: an unattended machine at its sign-in screen can always name somebody.
  Enumerating sessions is required rather than reading the console alone — a machine reached over
  Remote Desktop has a console session that is connected and EMPTY, and the session that is its
  owner is `rdp-tcp#0`. Where several sessions hold users, the console one wins if somebody is at
  it, then the first active session, then the most recently connected disconnected one; a person
  who closed a Remote Desktop client without signing out is still signed in.
- **The reply names the account.** `account` is the one thing a person cannot discover for
  themselves — that the key went to an account other than the one they meant — and a caller SHOULD
  show it.

**No passphrase, stated rather than glossed.** A device cannot collect one and must not store one,
so anything that can read files as that user can use the key to reach the machines it authorises.
What stands against that is the access above, the per-machine comment that makes one-line
revocation possible, and whatever notice the service sends when a key is authorised. Encrypting
the key under something the service holds would move that window rather than close it, and would
mean the service could decrypt a customer's private key.

**Two-way discovery rides the same reply.** Setting a target up teaches a service only about the
target; the machine somebody will TYPE at is a second machine, running the same device software,
and what it has decides whether a clickable link or a typed command is the right thing to show. So
the reply carries two facts about ITSELF, and both are POSITIVE FINDINGS OR ABSENT:

- **`ssh_url_handler`** — the application registered for the `ssh://` scheme, named the way a
  person would name it. On Windows a device MUST read the resolved user's OWN registrations before
  the machine-wide ones (`HKEY_USERS\<SID>_Classes\ssh\shell\open\command` and the
  `Software\Classes` link to it, then `HKLM\SOFTWARE\Classes\…`): these associations are almost
  always per-user, and an HKLM-only read reports "no handler" on exactly the machines the fact
  exists to serve. On Linux it is `x-scheme-handler/ssh` in the xdg mime tables, read from that
  user's own home; an association naming a desktop entry that is not installed is NOT a finding,
  because a link that opens nothing reads as the service's bug. On macOS the fact is DECLARED
  ABSENT: the association lives in a binary plist inside a sandboxed container, and a device with
  no way to read it must send nothing rather than guess.
- **`ssh_client`** (boolean) — an `ssh` binary is present. A device MUST NOT execute one to find
  out.

**A device MUST NOT run this command twice at once**, and MUST answer the second `busy` (§6)
rather than queueing it: two passes would both find no key, both make one, and one of them would
report a public half whose private half the other had already replaced — a key that can never
authenticate. It is a separate lock from `ssh_setup`'s: that command moves the machine's SSH
service, and this one touches neither the service nor any authorized-keys file.

**Nothing here consumes anything or wakes anything.** A mint writes two files in a profile, and a
service MUST NOT put it behind whatever gate it puts power commands behind: the machine somebody
is typing at is the one machine that is provably already awake.

### `ssh_keys_list`

```json
{ "t": "ssh_keys_list", "req_id": "…" }
```

Asks the device what its host machine currently authorises, and answers `ssh_keys_list_result`
(§4). Only sent to devices advertising the `sshmint` capability. It takes no fields beyond the
envelope: which file grants access to a machine is the machine's own question, and a field naming
one would be a way to read a file nobody chose.

**It is a READ and changes nothing.** A device MUST NOT hold it behind whatever lock guards the
commands that write that file: a list refused `busy` for the minutes a package install runs is a
key list withheld from somebody at exactly the moment they went looking for it, and a read that
raced a write reports the file as it was at one instant or as it is at another — both true.

The file is the one OpenSSH itself reads for sign-ins to that machine, which is the file
`ssh_setup` appends to: the signed-in account's own `~/.ssh/authorized_keys` on macOS and Linux,
and the machine-wide administrators file on Windows, where no per-user file is consulted for an
account in the Administrators group. The reply names it.

### `ssh_key_revoke`

```json
{ "t": "ssh_key_revoke", "req_id": "…", "fingerprint": "SHA256:4kA6…" }
```

Asks the device to remove one key from that same file, and answers `ssh_key_revoke_result` (§4)
**after** the work. Only sent to devices advertising `sshmint`.

**The fingerprint is the whole command, and a device MUST match it exactly.** Never a substring
of a key body, never a comment, and never "the last one added": a revoke is somebody taking access
away, and a match that could hit the wrong line takes away access nobody meant to. A frame with no
`fingerprint` member is `bad_frame` (§6) and nothing is touched — a revoke with a default would be
a guess at whose access to remove.

A value that is not a fingerprint is `bad_fingerprint`, which is deliberately NOT `not_found`:
`not_found` is a claim about the MACHINE — that it does not authorise that key — and making it on
the strength of something nobody could have compared would be a claim nobody checked.

What a device does:

- **Every line authorising that fingerprint goes**, not the first. A file holding one key twice
  grants it twice, and a revoke that left the second copy would report access removed while it
  still stood.
- **Every other line survives BYTE FOR BYTE.** An authorized-keys file is somebody's access to
  their own machine: it holds keys this product never wrote, options it does not understand and
  spacing it has no opinion about. The lines that stay are carried across as the bytes they were,
  never re-rendered from a parse, and a line the device cannot parse at all survives a revoke of
  the line beside it.
- **The rewrite is ATOMIC**, and the access is set on the new file BEFORE it replaces the old one.
  A truncated authorized-keys file locks everybody out of the machine, which is the accident this
  command exists to undo rather than to cause; and a file that arrives by rename carries the
  access it was staged with, which on Windows means the ACL sshd demands or a file the daemon
  ignores in silence.
- **It runs one at a time with `ssh_setup` and `ssh_toggle`**, and a second is `busy` (§6). All
  three move the same file or the service that reads it.

**Revoking the last key on a machine whose password sign-in is off locks its owner out**, and a
caller MUST say so in those words before it sends this, and name the way back. The device cannot
know which key the person is sitting behind; the service can.

### `ssh_alias`

```json
{ "t": "ssh_alias", "req_id": "…", "alias": "office-pc",
  "host_name": "192.0.2.10", "user": "phil", "port": 2222 }
```

Asks the device to write a `~/.ssh/config` block on ITS OWN machine — the one somebody will type
at — so that reaching the target is `ssh office-pc`. It answers `ssh_alias_result` (§4) after the
work, and is only sent to devices advertising `sshmint`.

**It exists because the bare connection line could not otherwise work.** OpenSSH's default
identity list is `id_rsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk` and `id_dsa`,
and the minted key's filename is deliberately none of them — so `ssh phil@192.0.2.10` offers no
key at all, and by the time anybody reads a connection line password sign-in has been switched off
on the far side. The block is what makes the short line true; without it the line has to carry
`-i`, which is what a caller shows when this command is refused.

The block is `Host` / `HostName` / `User` / `Port` / `IdentityFile` / `IdentitiesOnly yes`.
`IdentityFile` is what makes the short line work at all, and `IdentitiesOnly yes` stops a loaded
ssh-agent offering several keys and spending the server's `MaxAuthTries` before ours is reached —
a refusal that looks exactly like a key that was never installed.

**The `IdentityFile` is NOT a field of this frame.** The device resolves it on its own machine,
from the account it resolved for itself, for `ssh_key_mint`'s reason: a path arriving over the
wire would be a way to point a config file at a file nobody checked. Where no key is there,
the answer is `no_minted_key` — a block naming nothing fails with "no such identity", which reads
as the service's bug rather than as a step nobody took.

`port` is optional and is omitted from the block when it is absent: OpenSSH's own default is 22,
and a caller that does not know the port must not have one invented for it.

What a device refuses, and why each refusal is worth more than a write:

- **`bad_alias` — the values are a closed grammar.** Everything here becomes a directive in a file
  OpenSSH obeys, so a newline would write directives nobody asked for, a `#` would comment out the
  rest of a line and a quote would change where a value ends. The alias itself admits no glob
  character either: a `Host` line whose pattern matches more than its own name would take over
  connections to hosts this product never touched. The refusal is TOTAL rather than a repair.
- **APPEND ONLY, and `alias_taken` rather than an edit.** Every existing byte survives. A `Host`
  block of that name that names something else is never edited, moved or replaced, and never
  silently suffixed until a free name is found: a connection line naming a host the person did not
  choose is worse than no connection line. A block that says what the device would have written is
  `already`.
- **`alias_shadowed` rather than a block that will not behave.** `ssh_config` is
  first-obtained-value-wins per keyword, so an earlier block that matches this alias — `Host *`
  above all — supplies `User` before ours does, and the block is silently half-ignored. A device
  MUST refuse rather than write there. A `Match` block counts whatever its criteria say, because
  they are evaluated at connection time against things the device cannot know, and "we cannot tell
  whether it applies" must not be read as "it does not".
- **A file the device creates is `0600`; a file it finds keeps the mode its owner gave it.**

**A device MUST NOT run this while a mint is running on the same machine**, and answers the second
`busy` (§6): both write into the same `~/.ssh`, and the block names the very key a mint creates.

### `ssh_key_forget`

```json
{ "t": "ssh_key_forget", "req_id": "…", "fingerprint": "SHA256:…", "user": "PHIL\\phil" }
```

Asks the device to take a minted key off its OWN machine — the private half, the PuTTY twin
beside it, the public half and the `~/.ssh/config` block that names it — and answers
`ssh_key_forget_result` (§4) after the work.
Only sent to devices advertising `sshforget`, and sent to the machine a key was minted ON when a
service revokes that key from a target.

It is the other half of a revoke. `ssh_key_revoke` removes one line from the TARGET's
authorized_keys, which is what stops the key signing in there; it leaves the private half in the
profile the mint wrote it into and leaves the alias that names it, so `ssh office-pc` answers with
a failure nothing on screen explains. A key that is revoked should be revoked across every
machine, and a new one is a press away.

`fingerprint` is the one the mint reported, in OpenSSH's `SHA256:…` spelling. `user` is the
account the mint reported minting for — `PHIL\phil` on Windows, the bare name elsewhere. **There
is no path on the wire, deliberately**: the device derives it on the machine exactly as the mint
derived it, and a field naming a file would be a way to aim a privileged unlink inside somebody's
home directory at something nobody checked.

**The device MUST compare the fingerprint against what actually stands at the mint's path, read
back off the file, and MUST touch nothing where they differ** — answering `not_that_key` with the
`path`. Every key file at that path is held to it, the PuTTY twin included: the twin holds the same
private bytes, so a revoke that left it behind would leave the private half of a revoked key on the
machine in the format two clients read. This is the whole of the safety property: a privileged
service deleting inside a person's home directory deletes exactly the file the service named, or
nothing. A key of the person's own
that happens to sit there, and a Rooster Wake key minted later than the one being revoked, are
both a different fingerprint and both refused.

**The account is resolved from the machine's account database, not from a session.** The mint
needed the person at the keyboard; the forget acts on their behalf when they may be anywhere, and
the mint's own record of the account is what says whose home this is. An account the machine does
not know is `no_such_user`, and nothing is guessed.

**The `Host` block is taken out only where the block is the device's own** — its provenance
comment AND an `IdentityFile` naming this key, both. Every other line of the file keeps its bytes,
and the file itself is removed only where nothing of anybody's remains in it. A device MUST NOT
run this while a mint or an alias is running on the same machine, and answers the second `busy`
(§6): all three write into the same `~/.ssh`.

### `ssh_launch`

```json
{ "t": "ssh_launch", "id": "…", "client": "putty", "user": "phil",
  "host": "192.168.4.41", "port": 22 }
```

```json
{ "t": "ssh_launch", "id": "…", "client": "vscode", "user": "phil",
  "host": "192.168.4.41", "port": 22, "folder": "/home/phil" }
```

Asks the device to OPEN an SSH client on ITS OWN machine, in the session of whoever is signed in
there, against the machine the frame names. Answers `ssh_launch_result` (§4) after the launch.
Only sent to devices advertising `sshlaunch`, and in practice only to the device a service knows
its dashboard is being read on (§11.1) — a client opened on a machine nobody is looking at is a
window nobody sees.

Five fields are REQUIRED and one is optional. `client` is one of `putty`, `winscp`, `ssh`,
`sftp`, `vscode`; `user` is the account on the TARGET machine; `host` is the target's address or
name; `port` is its SSH port. `folder` is an absolute path on the TARGET, sent only beside
`client: "vscode"`.

**A device MUST validate every field before it resolves or builds anything, and MUST refuse the
whole frame — `reason: "refused"`, nothing launched — where any of them fails.** These fields
become the arguments of a program that runs on somebody's desktop, so the rules are narrower than
what an SSH client would itself accept:

- **`client`** is one of the five words. Anything else is refused; there is no default.
- **`user`** matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`. The shapes this excludes are the ones
  that change what the command MEANS rather than who it names: an `@` that would move the host, a
  leading `-` that a client reads as a flag, and every space, quote and shell metacharacter.
- **`host`** is an IP literal of either family, parsed as one by the platform's own parser and
  never by pattern, or a hostname matching
  `^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`
  of at most 253 characters. A name beginning with a hyphen is refused: it would reach the client
  as a flag rather than as a machine.
- **`port`** is 1–65535.
- **`folder`** is OPTIONAL, at most 512 bytes, carries no control character, and is an ABSOLUTE
  path in the target's own spelling: `/home/phil`, `/Users/phil`, `C:\Users\phil`. Absoluteness
  is the whole rule and it carries two things at once — a relative path would resolve against
  whatever directory the remote server happened to start in, which is a different folder on every
  machine, and a leading `-` is what a client reads as a flag, which an absolute path cannot begin
  with. Backslashes and spaces ARE admitted, unlike in `user` and `host`: `C:\Users\John Smith`
  is an ordinary Windows home and the argv is an array with no shell in it. A device MUST refuse a
  `folder` sent beside any client but `vscode` rather than ignoring it — the field names a window's
  contents, and a caller that sent one meant something by it.

A field outside its rule is refused whole and NEVER trimmed to fit: a trimmed account or a
truncated address is a different account or a different machine, and opening a session to one of
those is worse than opening none.

**The device builds an argv, as an ARRAY, and MUST NOT pass any of this through a shell.** The
validation above is what makes the arguments safe, and an array is what makes the validation the
only thing that has to be right: with no shell in the chain there is no second reader to disagree
about what a space, a quote or a semicolon means. Where a platform's process API takes a command
LINE rather than an array, the device quotes with that platform's own rule rather than a rule of
its own.

**The device launches in the CONSOLE USER's session and never as the service it runs as.** A
client started by a service would draw on a desktop nobody can see, would read none of the
person's own SSH configuration, and would put a privileged process where a user's belongs. A
machine with no session holding a user answers `no_session` and starts nothing.

**A device that holds a key for this target MUST open the client WITH it.** Without that the
launch is a bare `user@host`: OpenSSH then offers only its default identities, which a minted key
is deliberately not one of, and PuTTY offers nothing at all — so a target whose `ssh_setup` has
switched password sign-in off refuses the connection with the right key sitting on the machine the
button was pressed on. The device looks in the CONSOLE USER's own `~/.ssh/config` — read-only, the
same account the launch will run as — for a `Host` block whose `HostName` is this frame's `host`
and whose `User` is this frame's `user`, and which names an `IdentityFile`. How that key is then
handed over depends on what the client can read:

- **An OpenSSH client (`ssh`, `sftp`) is given the ALIAS and nothing else.** The block already
  carries the address, the account, the port, the identity and whatever `IdentitiesOnly` it sets,
  and `-i` would carry one of those five while silently disagreeing with the block about the rest.
  It is also the line the caller shows a person to type, so the button and the printed line do the
  same thing.
- **PuTTY and WinSCP are given the pieces and the `.ppk` twin**, because they read no config file.
  The port passed is the BLOCK's where it sets one, so the two halves of one press cannot reach
  different ports.
- **`vscode` is given the alias too**, as the remote of its own extension — the block carries the
  address, the account, the port and the identity, and there is nowhere else in this client's
  argument for any of them. Where the device holds no block it falls back to `user@host`, and the
  port then rides nowhere: an alias is the only way this client takes one. A `folder` the frame
  carries is opened in that remote window; without one the window opens on whatever the client
  opens unasked, and a device MUST NOT invent a path.

A device MUST NOT refuse a launch over any of this. No block, no key it can convert, a block an
earlier one would half-override — every one of them falls back to the argv it would have built
before, because the person may hold a key in an agent or sign in with a password, and a launch
that insisted on a key it could not find would refuse a connection that works.

**A command-line client's window MUST survive the client's own failure.** The window belongs to
the CLIENT on every platform: a console created for a process dies with that process, and a
terminal emulator opened to run one command closes when that command exits. A client that could
not connect exits at once, so the message it printed is gone before anybody can read it — which is
exactly the case a person needs it in. A device MUST keep that window on the screen when the
client ends badly, saying which client it was and what its status was, until the person closes
it.

The started client is DETACHED: the device does not wait for it, and a window somebody keeps open
for a week outlives the device process that started it.

**One launch at a time.** A device MUST refuse a second `ssh_launch` while one is in flight, with
`reason: "failed"` and a sentence saying so — a resent frame or a second press would otherwise
leave two terminals in front of one person for one press. A device SHOULD answer within five
seconds whatever happens, because the person is looking at a button they pressed.

### `hold_awake`

```json
{ "t": "hold_awake", "req_id": "…", "seconds": 3600, "meter_end": "sleep" }
```

Asks the device to keep its host machine out of **idle** sleep for a bounded time — the long
download, the overnight render, the remote session that must not die under its user — answered
`awake_result` (§4) after the hold is actually staked. Only sent to devices advertising the
`awake` capability.

`seconds` is **required**: one minute to one day, `60`–`86400` inclusive. Anything else — a
missing field, a value outside the range, a non-integer, a string — is answered
`ok:false, err:"bad_frame"`, **never clamped and never defaulted**, on `power.action`'s
reasoning: a device that silently shortened "keep it up for a week" to a day would leave
somebody's overnight job dead on a machine they were told would stay awake. The ceiling exists
because an unbounded hold is a machine that never sleeps again on the say-so of one frame; a
caller with a longer genuine need re-asks, which keeps the deadline a standing decision rather
than a forgotten one.

**A new hold REPLACES any hold already standing, and that is the extend mechanism.** One
deadline stands at a time — always the most recently asked for, in either direction, so a short
new hold shortens a long old one too. There is no `busy` here and no queue: there is nothing to
interleave when the second request's whole meaning is "forget the first".

The hold restrains the **idle** timers and nothing stronger. A person at the machine — closing
the lid, pressing the power button, picking Sleep from a menu — wins immediately, and a `power`
frame's commanded sleep wins too: the hold is a stay against the machine drifting off on its
own, not an argument with anybody's hand. A device MUST NOT keep the display awake to keep the
system awake.

The bound is enforced on the device, in two layers, and the second is the one to trust. While
the process lives, its own timer releases the hold at the deadline — across relay reconnects,
which the hold deliberately survives, and across a device restart, from which the device
re-arms **the remainder** of the stated bound. And the OS-level state a hold sets **dies with
the process by construction**, so there is no failure mode — crash, kill, update, power cut —
that leaves a machine pinned awake by a promise nobody is keeping. The fail-safe direction is
always toward sleep: the worst a lost timer can cost is a machine that dozed off on schedule
after all.

`meter_end` is optional and carries the §5 `meter_end` verdict — `sleep`, `shutdown` or
`leave` — for this hold's expiry and every expiry after it, replacing whatever the device was
told before, exactly as the `meter_end` frame does; it rides the command because the moment a
deadline is set is the moment the answer is freshest. A value outside the vocabulary is ignored
and the hold is staked regardless: the verdict is advice about what happens *after* the promise,
and a promise must not fail for the sake of a footnote to it. Absent, the device keeps the
verdict it holds.

### `release_awake`

```json
{ "t": "release_awake", "req_id": "…" }
```

Withdraws the hold, answered `awake_result` with `held: false`. **Idempotent**: releasing with
no hold standing clears a state that was already clear, and is answered as a success — the
caller asked for a machine that may sleep, and has one. It takes no parameters; there is exactly
one hold to release, or none.

A device that receives either frame with no `req_id` answers **nothing at all** — the `wake`
rule, the same silence.

### `session_start`

```json
{ "t": "session_start", "req_id": "…", "workspace_id": 7, "provider": "claude",
  "hold_seconds": 14400 }
```

Asks the device to launch a remote AI coding session on its host — `claude remote-control`, run
**as the machine's signed-in user**, in the workspace `workspace_id` names — and answered
`session_result` (§4) after the session is actually running and its environment URL captured.
Only sent to devices advertising the `session` capability, and **one session per machine**: a
start while one runs is answered `already_running`, whichever workspace it names, because the
caller's remedy is the session that exists.

`workspace_id` resolves against the last `workspaces` push and nothing else — the command
carries no path, deliberately (§5 `workspaces` carries the whole argument). An id the synced
list does not hold is `unknown_workspace`, its own code because its remedy (check the workspace
list) is not `bad_frame`'s (fix the frame). `provider` MUST be `claude`; a device answers any
other value `bad_frame` rather than launching the wrong tool under the right reply.

`hold_seconds` is **required**: `60`–`86400` inclusive, whole seconds, refused `bad_frame`
outside — never clamped and never defaulted, `hold_awake.seconds`' rule for `hold_awake`'s
reason. The service is the side that owns the default; a device that invented one would decide
how long somebody's machine stays up on a frame that failed to say. A successful start stakes
**the one keep-awake hold** (the `awake` machinery, same hold, same fail-safes), and the
session's deadline REPLACES any hold already standing — one deadline at a time, always the most
recently asked for, which is §5 `hold_awake`'s replacement rule applied across capabilities. A
remote session on a machine that dozes off mid-thought is the exact fault the hold exists for.

The launched session is **detached from the device's own process on purpose**: an agent update
or crash MUST NOT kill a conversation somebody is mid-thought in. The device records the
session persistently, verifies the process still runs when it restarts, re-adopts one that does
— `status_result.session` keeps reporting it — and buries one that died, releasing its hold: a
dead session's hold serves nobody. The device MUST NOT grant the CLI's own directory trust or
any consent beyond remote control's; a workspace the person never trusted in their own terminal
is answered `not_trusted`, and trust stays theirs to grant.

### `session_stop`

```json
{ "t": "session_stop", "req_id": "…", "keep_hold": true }
```

Kills the running session's process **tree** — not one PID; the spawn is a shell running a shim
running a server, and killing the root alone would orphan the part that matters — releases the
keep-awake hold (unless `keep_hold`, below), clears the recorded state, and answers
`session_result` with `running: false`.
**Idempotent**: stopping with nothing running kills nothing, releases nothing (a hold standing
at that point is `hold_awake`'s, staked by somebody who never mentioned a session), and is
answered as a success — the caller asked for a machine with no session, and has one. Nothing
names the session; there is exactly one to stop, or none.

`keep_hold` is optional. `true` tells the device to leave its keep-awake deadline STANDING through
the stop instead of releasing it. A service may keep holds for several requesters at once — a
person's own keep-awake, a schedule, the session — and the deadline the device holds may be
serving one of the others rather than the session. Released here, it would leave the machine
unheld until the service re-held it. With `keep_hold` the deadline is left to the service, which
re-holds the device to the holds that remain (`hold_awake`, replacing the session's deadline with
the latest remaining one) or releases it when none remains (`release_awake`). Absent, or anything
but `true`, is the stop as above: the hold is released. The stop with nothing running is
unchanged either way and releases nothing.

Our relay sends `keep_hold: true` on every stop, and after a successful stop of a session it knew
of it always follows with that re-hold or release, so a device that predates the field — and
cleared its whole deadline — ends where one that kept it does. A re-hold the device refuses is
followed by a release. The reply does not say which the device did, so the relay acts for both.

A device that receives either frame with no `req_id` answers **nothing at all** — the `wake`
rule, the same silence.

### `status`

```json
{ "t": "status", "req_id": "…" }
```

### `probe`

```json
{ "t": "probe", "req_id": "…", "mac": "AA:BB:CC:DD:EE:FF", "timeout_s": 90 }
```

Asks the device to watch for the target coming up, by ARP resolution and optionally ICMP.
`timeout_s` is 10–300. The device sends `probe_result` on each state change and a final one
at resolution or timeout. Only sent to devices advertising the `probe` capability.

**`mac` is required**, on the same terms as `wake`. A `probe` without one is answered
`ok:false, err:"bad_frame"`.

### `scan`

```json
{ "t": "scan", "req_id": "…" }
```

Asks the device which other hosts are on its own segment, so that a caller can offer a list to
choose from instead of asking somebody to read a MAC address off the machine they mean to wake.

It takes no parameters. The range swept is the device's own subnet and the bounds on the sweep
are the device's to choose, because they depend on what the radio and the address space can
stand — a relay that could set them could ask a device to spend an unbounded time off the air.

The device answers exactly once, and may take **up to 15 seconds** to do it: an ARP sweep of
the subnet with a name pass behind it. That is longer than a relay should hold a caller's
request open, so a relay SHOULD acknowledge the command as soon as it is sent and let the
answer be collected separately, as it does for `probe`. Only sent to devices advertising the
`scan` capability.

A device MUST answer a second `scan` that arrives while one is running with `busy` rather than
queueing it: the sweep already bounds itself in time, and queueing turns one slow command into
an unbounded backlog of them.

### `folders`

```json
{ "t": "folders", "req_id": "…" }
```

Asks the device which directories the Claude Code CLI already trusts on its host, so that a
caller can offer a list to choose from instead of asking somebody to type a path — and so the
workspace it registers is one a `session_start` will be admitted to rather than refused
`not_trusted`. Trust is granted by the person, in their own terminal, once per directory, and
the CLI records it in the signed-in user's own `~/.claude.json`; this command reads that record
and nothing else. Answered `folders_result` (§4) after the read.

It takes no parameters. There is nothing to parameterise: the user is the device's signed-in
console user, resolved exactly as `session_start` resolves the user it spawns as — never a
name the caller supplies, because a frame that could name a user could read a profile nobody
consented to — and the file is the one the CLI writes. A device MUST NOT accept a path, a
user or a file name on this frame, and MUST ignore any it finds.

The device answers exactly once and promptly — one file and a stat per folder it names — so a
relay MAY hold the caller's request open for it, unlike `scan`. Only sent to devices
advertising the `folders` capability. Two arriving together are answered independently; there
is nothing here for a second to conflict with, and no `busy`.

### `plug_scan`

```json
{ "t": "plug_scan", "req_id": "…" }
```

Asks the device which smart plugs are on its own segment, so a caller can offer a list to
claim from. Only sent to devices advertising the `plug` capability.

It takes no parameters, on `scan`'s grounds: the range and the bounds are the device's to
choose. Our firmware runs the same ARP sweep `scan` uses and then asks everything that
answered `GET /shelly`, two sockets at a time — an identification, not a port scan: one
request to one well-known path, and whatever answers with anything else is dropped without
another byte. The device answers exactly once and may take **up to 25 seconds**; a relay
SHOULD acknowledge and collect, as for `scan`. A second `plug_scan` — or any plug command —
while one is running is answered `busy` rather than queued, and so is a `plug_scan` while a
set or status is in flight: the sweep and a live command would contend for the same two
sockets, which are the whole budget.

### `plug_set`

```json
{ "t": "plug_set", "req_id": "…", "mac": "00:00:5E:00:53:02", "ip": "192.168.1.60",
  "channel": 0, "state": "cycle", "off_ms": 5000 }
```

Switches one relay channel of a plug on the device's own segment. Only sent to devices
advertising the `plug` capability. The device answers `plug_result` (§4) **after** the action
completes — for a `cycle`, after the restoring *on* — so a relay MUST size this command's
patience from the frame rather than using a flat figure: `off_ms + 10000` covers the dwell
plus the driver's own timeouts and retries.

**`mac` and `ip` are both required.** The MAC is the plug's identity — the thing a caller
stores — and MUST be a unicast address, refused `bad_mac` otherwise on `wake`'s reasoning: no
device holds a group address, so naming one is not a request to interpret. The IP is only
where that identity was last seen; DHCP moves it. Before ANY set the device MUST confirm the
identity at the address with `GET /shelly` — a reassigned lease is detected, never driven:
switching whatever lives at a remembered address is how the wrong appliance loses power. When
the address does not answer, or answers as something else, the device re-resolves the MAC
(a targeted ARP mini-sweep here; mDNS where an implementation has it) and tries once more
before failing `plug_unreachable`.

**`ip` MUST name a host on the device's own subnet**, and anything else — a public address,
another RFC 1918 range, the network or broadcast address, the device itself — is answered
`bad_frame` with no socket ever opened. This is a security rule, not a routing nicety: the
plug driver speaks plain unauthenticated HTTP wherever it is pointed, and without this rule a
compromised relay would have an HTTP client inside — and beyond — somebody's network
perimeter. The commands drive LAN peers; an address that is not one is a request this device
must never make.

`channel` is optional, default `0`, clamped into the device's plausible range — it exists for
the DIN-rail and PDU shapes, and nearly everything is a single-channel plug. A channel the
target hardware does not have is answered `plug_unsupported`: the plug itself refuses, and
its refusal is passed on rather than remapped to channel 0's answer.

`state` is **required**: `on`, `off` or `cycle`. Anything else — missing, unknown, a
non-string — is `bad_frame`, not clamped and not defaulted, on `power.action`'s reasoning:
there is no safe guess among "switch it on", "switch it off" and "cut this machine's power",
and a device that picked one would be choosing on behalf of a caller who failed to say.

`cycle` is off → wait `off_ms` → on → confirming read, reply after the on. `off_ms` is
optional, default 5000, **floor 3000, ceiling 60000**, clamped rather than rejected. The
floor is a safety property: below about three seconds a PC power supply's hold-up capacitors
can ride through the cut, and a cut that does not cut reports a power cycle that never
happened. The ceiling is a liveness one: an unbounded dwell holds the target dark and the
device's busy latch closed on the say-so of one frame.

A device whose relay connection drops mid-`cycle` MUST still complete the restore. The reply
is forfeit — its `req_id` belongs to a connection that no longer exists — but the restore is
the second half of an instruction already accepted, and abandoning it would leave a machine
off at the wall over a WAN blip. The caller's timeout is its signal to ask `plug_status`
what actually happened.

### `plug_status`

```json
{ "t": "plug_status", "req_id": "…", "mac": "00:00:5E:00:53:02", "ip": "192.168.1.60",
  "channel": 0 }
```

Reads one relay channel's state and, where the hardware meters, its power figures — answered
`plug_status_result` (§4). Only sent to devices advertising the `plug` capability. `mac`,
`ip` and `channel` are exactly `plug_set`'s fields under exactly its rules, including the
identity confirmation, the re-resolve, and the own-subnet requirement. One command of any
plug kind runs at a time; a second is answered `busy`.

### `plug_fw_check`

```json
{ "t": "plug_fw_check", "req_id": "…", "mac": "00:00:5E:00:53:02", "ip": "192.168.1.60" }
```

Reads the plug's firmware standing — answered `plug_fw_check_result` (§4). Only sent to
devices advertising `plugfw`, which is deliberately its own capability rather than a fourth
frame under `plug`: every `plug` implementation released before these frames existed would
otherwise be sent a question it silently ignores, and a capability refusal is the clean
answer an old actor gives instead. `mac` and `ip` are `plug_set`'s identity fields under its
rules; there is no `channel`, because firmware is a fact about the device — a multi-channel
switch runs one build however many feeds it carries.

### `plug_fw_update`

```json
{ "t": "plug_fw_update", "req_id": "…", "mac": "00:00:5E:00:53:02", "ip": "192.168.1.60" }
```

Tells the plug to install its vendor's current stable build — answered
`plug_fw_update_result` (§4) on ACCEPTANCE, never on completion: the plug downloads the
build from its own vendor over the local network's internet connection, flashes and reboots
on its own, typically inside a minute, and a reply held across a device reboot would arrive
as a transport failure about an update that is working. A caller watches the outcome by
polling `plug_fw_check` until `current` moves. Same identity rules and `plugfw` gate as the
check; one command of any plug kind runs at a time.

### `ota_offer`

```json
{
  "t": "ota_offer",
  "id": "6f1c…",
  "hdr": "5257465701000000…"
}
```

Offers a firmware image. Gated by the `ota` capability.

`hdr` is the image's 128-byte signed header, hex-encoded — 256 characters. **It is the only
description of the image in this frame, and that is deliberate**: the board it was built for,
its length, its version and the digest of its payload are all inside those bytes and all covered
by the signature. A relay that repeated any of them alongside would be offering the device a
second, unsigned copy of the same facts, and the unsigned copy is the one an attacker would lie
in. The header layout is `firmware/src/ota/image.h`.

`id` identifies the transfer. It is not a `req_id`: a transfer outlives the exchange that starts
it, and the frames that follow are not answers to a request.

The device replies `ota_accept` or `ota_reject`. It rejects an image built for another board, one
signed by a key it does not trust, one larger than the slot it must occupy, one whose version
equals the version already running, and any offer arriving while the running image is itself
still on trial.

### Update payload — the only binary frames in this protocol

After `ota_accept`, the relay sends the payload as **binary** WebSocket frames, in order, until
exactly `payload length` bytes have been sent. Constraints:

- Each frame carries payload bytes and nothing else. There is no per-frame header; WebSocket
  already guarantees order and delivery, and the device counts.
- **No fragmentation.** Every binary frame has `FIN` set. Reassembly costs a second buffer on a
  device that is going to write the bytes to flash the moment they arrive.
- The 2048-byte cap of §1 applies unchanged.
- A binary frame at any other time is a protocol violation. A device MUST close with `1008` — it
  is not an unknown frame type to be tolerated, it is a peer streaming into a device that has not
  agreed to receive anything.

The device writes each frame straight to the inactive slot and hashes it on the way past. The
digest committed to by the signed header is what proves the stream arrived whole; there is no
per-frame checksum because a per-frame check that passes on every frame still cannot tell you the
image is the one that was signed.

A relay MUST NOT interleave other frames into the stream. A device that receives one MAY handle
it, but a wake in the middle of a flash erase is answered late, so relays SHOULD hold commands
until `ota_result`.

### `ping`

```json
{ "t": "ping" }
```

Relay-initiated liveness check. Devices reply `{"t":"pong"}` promptly. See §9 for why this
is the less important direction.

---

## 6. Error codes

Returned in `err` on `wake_result`, `power_result`, `rdp_enable_result`, `awake_result`,
`session_result`, `probe_result`, `scan_result`, `folders_result`, `plug_scan_result`,
`plug_result`, `plug_status_result`, `wake_pattern_off_result`, `hello_ack`, `adopt_ack`,
`rekey_ack`, `ota_reject` and `ota_result`.

| Code | Meaning |
|---|---|
| `auth` | Authentication failed, or `device_id` unknown |
| `bad_frame` | Malformed JSON, missing required field, or frame too large. A `wake` or `probe` with no `mac` is this, as is a `power` with no valid `action` |
| `bad_mac` | MAC address failed to parse |
| `no_link` | Wi-Fi link down at the moment of the request |
| `send_failed` | The network stack refused the datagram |
| `no_privilege` | The device is running without the rights the command needs |
| `busy` | A conflicting operation is already running |
| `unsupported` | Command names a capability this device did not advertise, or an action its host cannot perform |
| `internal` | Anything else; the device or relay SHOULD log detail locally |

`no_privilege` is separated from `internal` because it is the one failure here with a remedy the
person reading it can act on: install the device as a system service, or run it with the rights
it needs. Folded into `internal` it would read as a defect in the software and be reported as
one.

**`ssh_launch_result` is the one result frame that carries no `err` at all**, and its own section
in §4 says why: it answers whether a window appeared in front of a person rather than whether a
device changed its machine, and its `reason` vocabulary is closed and separate from this table. A
service reading results generically MUST NOT expect `err` there.

Remote-session codes, on `session_result` only, from devices advertising `session`. Each is
separate for `no_privilege`'s reason — it is the code that names the remedy:

| Code | Meaning — and whose move it is |
|---|---|
| `unknown_workspace` | `workspace_id` is not in the synced list. Check the workspace list; the frame itself is well-formed |
| `already_running` | One session per machine, and this machine has one. The remedy is the session that exists — stop it, or use it |
| `no_user_session` | Nobody is signed in at the console, so there is no user to run the CLI as. Somebody signs in at the machine |
| `not_trusted` | The CLI refused the workspace directory. Trust is granted by the person, in their own terminal, once per directory — never by the device |
| `version_old` | The installed CLI predates remote control (needs ≥ 2.1.139). Update the CLI |
| `session_failed` | Everything else. The reply carries `detail` — one line of the CLI's own words — because a launch that failed for none of the named reasons is diagnosed from what the tool actually said |

A relay that predates these folds all six into `internal`, which the rule above this table
makes safe. A failed start leaves nothing behind — no process, no hold, no recorded state — so
none of them poisons a retry.

Folder-list codes, on `folders_result` only, from devices advertising `folders`. Each names a
remedy, and none names a path:

| Code | Meaning — and whose move it is |
|---|---|
| `no_user` | There is no signed-in console user whose profile could be resolved — nobody signed in, a sign-in screen, a headless host. Somebody signs in at the machine |
| `no_claude` | The profile resolved, and has no `~/.claude.json` in it: the CLI has never been opened as that user. Open Claude Code once at the keyboard, in a folder |
| `unreadable` | The file is there and the device could not read it as JSON — a write in progress, a permission, a shape the device does not understand. The person looks at the file; nothing about it travels |

A relay that predates these folds all three into `internal`, which the rule above makes safe.

Minted-key codes, from devices advertising `sshmint` or `sshforget`, each on one result frame
only.
`no_user_session` is the same code the remote-session table above defines and means the same thing
here — nobody is signed in, so there is no profile a private key or a person's own config file
could belong to:

| Code | On | Meaning — and whose move it is |
|---|---|---|
| `no_user_session` | mint, list, revoke, alias | No session on the machine has a user in it. Somebody signs in at the machine. A device MUST NOT substitute whoever signed in LAST — a passphrase-less private key in an absent person's profile, reported as a success, is the fault this code exists to prevent |
| `foreign_key_at_path` | `ssh_key_mint_result` | A file the device did not write already sits where the key goes, and nothing was touched. The reply carries `path`, and the move is the person's: rename it or move it aside |
| `bad_fingerprint` | `ssh_key_revoke_result` | The frame named something no key could be identified by. It is NOT `not_found`, which is a claim about the machine: saying "that key is not here" on the strength of a value nobody could have compared would be a claim nobody checked |
| `bad_alias` | `ssh_alias_result` | Values the device will not write into a config file. Everything in the block becomes a directive OpenSSH obeys, so the grammar is closed and the refusal is total rather than a repair |
| `alias_taken` | `ssh_alias_result` | A `Host` block of that name already names something else. Nothing was edited and nothing was suffixed; the reply carries `path`, and the move is the person's |
| `alias_shadowed` | `ssh_alias_result` | An earlier block in the file would supply one of the block's own keywords first, so a block written there would be silently half-ignored. The reply carries `path` |
| `no_minted_key` | `ssh_alias_result` | There is no key at the path the block would name. Mint one first: an alias naming nothing fails with "no such identity", which reads as the service's bug |
| `no_such_user` | `ssh_key_forget_result` | The account the mint recorded does not resolve on this machine, or resolves to nobody with a home directory here. Nothing on this machine is theirs, so there is nothing here to act on, and the device MUST NOT guess at another account |
| `not_that_key` | `ssh_key_forget_result` | What stands at the mint's path is not the key the frame named — a different Rooster Wake key, the person's own, or a file that is not a key — and NOTHING was touched. The reply carries `path`, and the move is the person's |

A relay that predates any of these folds it into `internal`, which the rule above makes safe — but
for `foreign_key_at_path`, `alias_taken` and `alias_shadowed` the `path` is then the only thing a
person has, so a relay SHOULD render it whatever it made of the code.
A refusal changes nothing on the device, so none of them poisons a retry. Every alias refusal costs
the alias and nothing else: the `-i` form of a connection line needs none.

Password sign-in codes, on `ssh_password_signin_result` only, from devices advertising
`sshpassword`. Each is a refusal rather than a silent success, because each names a different
thing for a person to do:

| Code | Meaning — and whose move it is |
|---|---|
| `not_ours` | There is no record of this device having switched password sign-in off on this machine, so there is nothing of ours to put back. Somebody else made that setting — the machine's owner, or the distribution's own defaults — and undoing it is theirs to do. A device MUST NOT invent a value here: that would be making somebody's security decision for them |
| `no_key` | The machine authorises no key, so taking password sign-in away would leave nobody able to sign in at all. It is the same property that puts `ssh_setup`'s `auth` step last, asked again because this command can be pressed on its own |

A relay that predates either folds it into `internal`, which the rule above makes safe. Neither
changes anything on the device, so neither poisons a retry.

Adoption-specific codes, on `adopt_ack` only, and only from a relay that implements the §4
token path:

| Code | Meaning |
|---|---|
| `bad_token` | The presented enrolment token binds nothing. One code for every reason — unknown, revoked, malformed — because the presenter is unauthenticated and a distinguishable refusal would let a token be probed for "valid but revoked" |
| `not_entitled` | The account behind the token no longer has a plan that includes enrolment tokens |
| `device_limit` | The account is at its device ceiling |

None of them invites a retry: the device's recovery is a person minting or fixing something at
the service, and a device MUST treat all three exactly as it treats any other `adopt_ack`
refusal.

One more adoption code rides both paths, address and token:

| Code | Meaning |
|---|---|
| `not_adoptable` | The device is an agent another account owns (or an owned device that never declared a board), and the frame would move it to a different account. An agent never changes account by its own frame (§5 `adopt_ack`). The device keeps serving the account that owns it |

Token-rotation codes, on `rekey_ack` only, from a relay that offers `rekey` (§5 `hello_ack`).
§5 `rekey_ack` gives the order a relay decides them in and what a device does with each:

| Code | Meaning |
|---|---|
| `unsupported` | The device is not an agent, by the board its record held before this connection or the one this connection is held to. Nothing was swapped |
| `stale` | The relay's record no longer holds the token this connection proved, or the device is revoked. The relay closes `1008` after the answer: the connection's credential is no longer the device's |
| `owner_mismatch` | `expect_owner` names an account the device is not on — another account holds it, or none does and no request to join that address is waiting. Names no owner. Nothing was swapped |
| `unowned` | The device is on no account, and its own request to join exactly the `expect_owner` address is waiting because that address has no account yet. Nothing was swapped |
| `rate_limited` | The device's token was replaced within the last 86 400 seconds: one rotation per device per day. Nothing was swapped, and the relay holds the current token |

`bad_frame` and `internal` keep their meanings above; `bad_frame` also answers a second `rekey` on
one connection. None of these codes changes the relay's record.

Plug-specific codes, on `plug_result` and `plug_status_result` only:

| Code | Meaning |
|---|---|
| `plug_unreachable` | The plug answered at neither the cached address nor any address a re-resolve could trace its MAC to. The plug may be unpowered, off the network, or the caller's record stale beyond recovery |
| `plug_unsupported` | Something answered, but not usefully: not a Shelly of a generation this device drives, a channel the hardware does not have, or a device-side refusal. Retrying will not help; a person looking at the hardware might |

The split carries the remedy, `no_privilege`-style: `plug_unreachable` invites checking the
plug's own power and Wi-Fi, `plug_unsupported` invites checking what was claimed. A `plug_set`
that fails after the cut — the restore could not be confirmed within the device's retry
budget — reports `plug_unreachable`, and the honest next move is a `plug_status` once the
plug is reachable again, not an assumption in either direction about a machine's power.

Update-specific codes, on `ota_reject` and `ota_result` only:

| Code | Meaning |
|---|---|
| `magic`, `format`, `flags` | The header is not one this device understands |
| `length` | Empty, or larger than the slot it must occupy |
| `board` | Built for the other chip |
| `version` | Version string absent or not printable ASCII |
| `signature` | Not signed by the key this build trusts |
| `digest` | The payload does not hash to what the signed header claimed |
| `same_version` | The offer names the version already running |
| `on_trial` | The running image has not yet confirmed itself |
| `too_long` | More payload arrived than the header declared |
| `stage_failed` | Written and verified, but the state record could not be updated |

Error codes are a closed set for v2. New codes require a minor version bump, and receivers
MUST treat an unrecognised code as `internal` rather than failing.

---

## 7. Close codes

| Code | Meaning |
|---|---|
| `1000` | Normal shutdown |
| `1008` | Authentication failed or policy violation |
| `1009` | Frame exceeded the size limit |
| `1011` | Unexpected internal error |
| `4000` | Protocol version not supported by the relay |
| `4001` | Superseded — another connection authenticated for this `device_id` |
| `4002` | Device deprovisioned or token revoked. **The device SHOULD NOT retry**, and reference firmware surfaces the error LED pattern rather than reconnecting forever. |
| `4003` | Idle timeout — no frame received within the liveness window (§9) |

**`4002` MUST NOT be sent until the device's proof has verified.** Closing early — as soon as
the relay recognises a revoked `device_id` — turns the close code itself into an oracle: it
distinguishes "this ID exists but was revoked" from "this ID was never known", which is exactly
the distinction §3.3 goes to some trouble to hide. Complete the handshake, then close `4002`.

`4003` exists so that "you went quiet" is distinguishable from "you failed authentication".
Reusing `1008` for both would collide with the rule in §8 that backoff resets only after a
connection *completes authentication*: a device that could not tell the two apart would either
reset its backoff after an auth rejection, or fail to reset it after a healthy connection that
merely idled out.

`4002` is the only close code that means "stop trying". Everything else is retried with
backoff.

---

## 8. Reconnection

Devices reconnect automatically on any close except `4002`.

- Exponential backoff starting at **1 s**, doubling, capped at **60 s**.
- **Full jitter**: the actual delay is `random(0, computed_backoff)`. Without jitter, a relay
  restart brings every device on the planet back in the same second, and the resulting
  thundering herd looks exactly like the outage it is trying to recover from.
- The backoff resets to 1 s only after a connection **completes authentication**, not merely
  after TCP connects. A relay that accepts sockets and immediately rejects them at `auth`
  would otherwise be hammered at 1 s intervals indefinitely.
- Devices MUST NOT reboot to recover a connection. Reconnection is a normal state, not a
  fault, and a device that reboots itself loses its uptime record and any in-flight state.

---

## 9. Keepalive — read this if you are implementing a relay

**The device sends an application-level `{"t":"ping"}` text frame every 25 seconds and
expects `{"t":"pong"}` back.** Not a WebSocket control-frame ping. This is deliberate and it
is load-bearing.

Cloudflare Durable Objects — and equivalent serverless WebSocket runtimes — can hibernate a
socket that is idle, evicting it from memory while keeping the TCP connection alive, and can
answer a *specific text message* with a *specific text response* without waking the object.
A WebSocket control-frame ping does not qualify: it wakes the object on every heartbeat. With
one heartbeat per device per 25 seconds, that is the difference between a relay whose idle
cost rounds to zero and one that bills continuously for doing nothing.

Because the exact byte sequence matters to that mechanism, the keepalive frames are specified
**literally**, with no whitespace and no additional fields:

```
device → relay:   {"t":"ping"}
relay  → device:  {"t":"pong"}
```

A relay MUST answer with exactly that byte sequence. A relay MAY additionally send its own
`{"t":"ping"}` and expect `{"t":"pong"}`, but SHOULD NOT rely on it — the device-initiated
direction is the one that matters, because the device is the side behind NAT whose idle
connection a router will silently drop.

**Liveness.** A device that receives no frame of any kind for **75 seconds** (three missed
heartbeats) MUST treat the connection as dead, close it, and reconnect. Relays SHOULD apply a
similar rule, biased longer so that the device notices first and reconnects cleanly rather than
racing the relay's teardown.

**Relays should not arm a dedicated timer to enforce that.** A 90-second liveness alarm on a
hibernating object wakes it 960 times a day for the sole purpose of observing that nothing has
happened — which costs more than the heartbeats this section exists to make free. Check
liveness on a wake-up the relay was already going to have: a presence rollup, the next inbound
frame, or a command dispatch. A stale connection lingering for a few minutes costs nothing; it
holds no resource a live one would not, and the device has already given up on it and
reconnected. Detecting it *promptly* is worth far less than detecting it *cheaply*.

Devices MUST still respond correctly to WebSocket control-frame pings, because intermediate
proxies and the reference relay use them.

---

## 10. Versioning and compatibility

`v` in the `hello` frame is the **major** protocol version. It is `2`.

**Additive changes do not bump the major version.** New frame types, new optional fields, new
capability strings and new error codes may all be added within v2. This is safe precisely
because §2 requires unknown frames and unknown fields to be ignored silently. If your
implementation logs an error or closes the connection on an unknown `t`, it is not v2
compliant, and it will break the first time we ship a feature.

**The subprotocol token does not carry the major version** and stayed `roosterwake.v1` across
this bump — §1 says why. Version negotiation happens at `hello`, where a relay can answer.

**Breaking changes bump the major version**, and are announced in the repository at least 90
days ahead. Our hosted relay supports the previous major version for at least 12 months after
a bump. A relay that does not support the offered version closes with `4000`.

Changes to this document are tracked in §13.

---

## 11. Security model

**What the token protects.** Possession of a device token allows an attacker to make that
dongle broadcast magic packets on its LAN. That means switching on a PC without permission —
irritating, potentially expensive in electricity, and a plausible first step in a physical
intrusion. It does **not** grant any access to the woken machine. Sizing the response to the
actual risk is why this protocol does not attempt device-side PKI.

**Wi-Fi credentials never leave the device.** They are entered locally — captive portal, USB
serial, or a config image — and stored only in the device's flash. No frame in this protocol
carries them, in either direction, and a device MUST reject any attempt by a relay to set
them. This is not merely a privacy nicety: it means compromising a relay, ours or anyone's,
does not yield anyone's Wi-Fi password.

**Tokens should be stored hashed by relays.** Except that they cannot be — the challenge-
response in §3 requires the relay to hold the raw token to compute the HMAC. Relay operators
MUST therefore treat the token store as secret material: encrypted at rest, never logged,
never included in diagnostics. This is a genuine trade-off accepted in exchange for the
token never crossing the wire, and implementers should know they are making it.

**How a relay comes to hold a token.** Four ways, and which apply depends on who is running the
relay:

- **The device enrols itself** on first contact (`enrol`, §4), under the two rules in §3.1.
  This is the ordinary path for a hosted service, and it is what lets a person set a device up
  with nothing but a phone.
- **A config image carries one** that its generator also recorded in the relay's device list
  (`tools/mkconfig`).
- **A USB provisioning session writes one** the host generated and registered first
  (`SET_TOKEN`, `firmware/docs/usbcfg.md`).
- **The device mints its own and shows it** on its setup page, for an operator to add to their
  own relay by hand. This is the self-hosting path and it needs nothing from us.

What is *not* available, and is the thing to keep refusing: issuing a token in exchange for some
weaker credential — a short human-typed code, an email address, a device id on a sticker. That
would make the weaker thing the real secret, and put it on the wire this protocol is careful to
keep tokens off. Note that `enrol` is not that: the device presents the token *itself*, once,
and thereafter proves possession without transmitting it.

**Possession of the hardware is the ownership claim.** A hosted service MAY treat a device that
proves it holds the token as entitled to be re-bound to a different account — the reference
service does, because the alternative is a second-hand buyer holding hardware that cannot be
made to work. The token only reaches flash through physical access: a USB cable, a config image,
or a setup page that only runs after the button has been held down at power-on. Refusing the
transfer would not protect anyone who has already lost that access; it would only make honest
resale, gifting and returns require support.

An `auth` close on a device the relay has never heard of remains correct where enrolment is not
offered.

**Rate limiting.** Relays SHOULD limit wake requests **per `device_id`**, not per account —
the resource being protected is one LAN's broadcast domain, and an account with ten dongles in
ten buildings should not have them share a budget. Reference behaviour is 30 per minute: far
above any legitimate use, low enough to prevent a compromised account being used to hammer a
LAN with broadcast traffic.

**Reporting.** Security issues in this protocol or its implementations:
[`SECURITY.md`](SECURITY.md). Please do not open a public issue.

### 11.1 The dashboard link: which computer is this browser on

A dashboard showing an account's machines has one fact it cannot get from its own session: which
of those machines the browser is being read on. Asking the network for it means the page fetching
the agent's loopback beacon on every load, and on the browsers most people run that fetch sits
behind a local-network permission prompt somebody has to answer before the roster knows anything.
The agent is the stable source of that identity, and it already prints — or opens — the way to the
dashboard, so it carries the answer with it: a link to the dashboard's own address bearing a
**claim** the agent signed under its device token. The page keeps the verdict in the browser's own
storage and never probes the local network again.

**Nothing on the wire changes for this.** There is no new capability string, no `hello` field and
no frame: the claim is minted from what both sides already hold — §3.2's proof construction over
§11's raw token store — and travels over HTTP. A relay that never implements it is still
conformant (§12), and a device that never mints one is unaffected.

**The claim** is three dot-separated parts:

```
<device_id>.<issued_at>.<proof>

a1b2c3d4e5f60718.1788998400.4b6f2ac10de95837bb0142e6c7d38a9f
```

- `device_id` — §2's form: 16 lower-case hex characters.
- `issued_at` — unix seconds in decimal, and nothing else: no sign, no leading zero, no fraction.
  The proof covers the spelling, so a second spelling of one instant would be a second claim; a
  verifier MUST reject the alternative spellings at the parse rather than normalise them.
- `proof` — the **first 16 bytes** of HMAC-SHA256, lower-case hex (32 characters), keyed with the
  **raw 32 token bytes** (not the hex string), over the ASCII concatenation of a domain-separation
  tag, the `device_id`, and the issue time exactly as the claim spells it:

```
proof = HMAC-SHA256(token_bytes, "rw1:here" + device_id + issued_at)
```

That is §3.2's own function with the issue time in the `nonce_c` position and the `nonce_s`
position empty, under a third tag. `rw1:here` is what stops a claim being replayed as a handshake
proof, and a handshake proof being presented as a claim — the job `rw1:c` and `rw1:s` already do
for each other. A whole claim is at most 62 characters, and a verifier MAY bound the string before
it parses.

**Lifetime.** A claim stands for **7 days** from its issue time, and may be up to **5 minutes**
ahead of the verifier's clock — the skew a machine can carry and still complete TLS (§1.1). A relay
reports its own wall clock on every handshake (§5 `now`), so a device drifting further than that
has the means to see it. A week is long enough that a link printed this morning still works on
Friday, short enough that a terminal scrollback is not a standing fact about where a browser is.

**The link** is the dashboard's address carrying the claim in one query parameter,
percent-encoded:

```
https://app.roosterwake.com/here?c=<claim>
```

**Verification, and the order it happens in.** The relay is the party that holds the token, so the
relay is the party that says whether the agent minted the claim:

1. **Shape first.** A string that is not three parts of the right form is `bad_frame`, decided
   before any lookup.
2. **The proof, before the device's existence is admitted.** The verifier loads the token,
   computes the expected proof and compares in constant time (§3.2). A `device_id` it has never
   seen is verified against a throwaway key and refused `auth` exactly as a bad proof is, with the
   comparison running unconditionally and the "is this device known" test folded in afterwards —
   §3.3's arrangement, for §3.3's reason: a short-circuit here reopens the oracle for which device
   ids exist.
3. **Only then the clock.** A claim outside the skew ahead, or past its lifetime, is `expired` — a
   verdict only a holder of the token can obtain. To everybody else an expired claim is a bad
   proof, and the two are indistinguishable.
4. **A revoked device is `auth`**, not a fourth code. A device that no longer exists on any account
   is one nothing may be "on", and a separate answer would name it.

**What the claim buys, and what it does not.** It sets a **UI default in the owner's own signed-in
browser** and nothing else: which roster row wears the same-machine framing, which computer the SSH
card names as the one that makes the key. It is not authorisation and MUST NOT be treated as any.
Every server-side act that names a connecting machine stays bound to the session and to the
machines that session's owner holds, whatever a browser remembers, so a claim that reached the
wrong browser can at most pre-fill a choice the person can see and change. Presenting one needs a
session that **owns** the device: a claim that verifies for a device on another account is refused
with no word about whose it is. A leaked link is correspondingly harmless — it carries the device
id, the public half of the identity that rides in every `hello`, and sixteen bytes of MAC that
reveal nothing about the token; forging one for somebody else's machine needs that machine's token,
which never leaves it (§3).

**Where the agent presents it.** One place on demand, one once, and a set of hosts that get
neither:

- **`roosterwake-agent status` prints it as its last line**, on any host, every time it is run —
  worded so the address can be selected on its own.
- **Once per identity**, opened in the signed-in person's own browser at the first accepted `hello`
  of a fresh identity, and never again.
- **Never on an emitter-only install** — a machine that wakes others has no row of its own for a
  browser to be on — **never in a container**, where no person's session exists, and not on a
  headless host: a Linux machine with no graphical session, or one nobody is signed in to. The
  status line is the way to the link on all three.
- The one chance is recorded as `dashboard_opened_at` in the agent's identity file — unix seconds,
  absent until spent — and it is **spent whether or not a browser opened**. An install nobody was
  signed in to at that moment is not owed a window at some later reconnect, when the person at the
  keyboard may be somebody else doing something else. The record is written before the open, and
  claimed inside that write, because two processes can carry one identity through its first hello —
  an `enrol` run at a terminal and the service it installed — and the file is the one thing both
  can see.

**The route.** A dashboard does not hold device tokens, so it asks the relay:

| Method | Path | Body | Answers |
|---|---|---|---|
| `POST` | `/internal/here` | `{ "claim": "…" }` | `200 {"ok":true,"device_id":"…"}` · `400 {"ok":false,"err":"bad_frame"}` · `403 {"ok":false,"err":"auth"}` · `410 {"ok":false,"err":"expired"}` |

`err` uses §6's vocabulary, with §6's meanings. The route is internal: it is protected by the
relay's own internal key, as every `/internal/…` path on it is, it is not part of the public REST
API ([`docs/HOSTED-API.md`](docs/HOSTED-API.md)), and §12 asks no relay for it. It decides exactly
one thing — whether the token that signed the claim is the token the relay holds for that device.
It says nothing about ownership, because a relay does not know who owns what; the dashboard
resolves the device against its own session's account afterwards, and that is where a device on
another account is refused.

**Why an HMAC and not a minted secret.** The alternative weighed was a random single-use token,
minted by the relay, kept in a store for a week and handed to the agent in the `hello_ack`: a
second credential to persist beside the first, a store to keep, a new field on the wire, and a link
that goes stale whenever that store does — `status` would print nothing while the relay was away.
Signing with the token both sides already hold needs none of it: no new secret anywhere, no frame
change, and a link can be minted offline.

---

## 12. Minimal conformance

A relay is v2-conformant if it:

1. Echoes the `roosterwake.v1` subprotocol.
2. Implements the §3.2 handshake, including constant-time proof comparison, fresh nonces, and
   sending `challenge` even for unknown device IDs.
3. Answers `{"t":"ping"}` with exactly `{"t":"pong"}`.
4. Sends `wake` **with a `mac`** and handles `wake_result`, preserving `req_id`.
5. Ignores unknown `t` values and unknown fields without erroring.
6. Never sends a frame larger than 2048 bytes.
7. Enforces one live connection per `device_id`, closing the displaced one with `4001`.

Everything else — `status`, `power`, `rdp_enable`, `probe`, `scan`, `folders`, `plug_scan`,
`plug_set`, `plug_status`, `log`, `enrol`, `adopt`, `ota_offer` — is optional. A relay that implements `rdp_enable` MUST read `rdp_enable_result` as a
completion rather than an acceptance (§4) and MUST NOT send the command to a device that did not
advertise `rdp`; implementing it as a fourth `power` action is not conformant, because the reply
semantics of the two are opposite.

**`enrol` and `adopt` are optional on purpose.** A self-hosted relay whose operator adds tokens
to a list by hand needs neither, and requiring them would mean every minimal implementation had
to carry an account model. A relay that ignores them is conforming; a device that offers them
and is ignored simply never becomes enrolled or adopted, which is the correct outcome on a relay
that does not know what an account is. Any relay that DOES implement `enrol` MUST implement all
four rows of §3.4 — the refusal without the replacement is a lockout, and the replacement
without the refusal is a takeover.

**`rekey` is optional too.** A relay that never carries `rekey` in `hello_ack` is never sent one.
Any relay that DOES offer it MUST swap only while its record still holds the token the connection
proved (§5 `rekey_ack`), and MUST NOT offer it to a dongle: the compare is what stops a copy of an
old token rotating a device away from the machine it belongs to, and the board rule is what stops
a `hello` naming an agent's board from reaching a dongle's token.

[`relay-reference/test/fake-device.js`](relay-reference/test/fake-device.js) speaks this
protocol and is the fastest way to test a relay implementation with no hardware.

---

## 13. Changelog

| Version | Date | Change |
|---|---|---|
| 2 | 2026-12-09 | **An agent holds its token replacement until its adoption is answered, and a relay may answer several wakes for one machine as one.** Agent 0.36.4 and the relay beside it. On a relay that offers `rekey`, a connection that sent its `adopt` sends `rekey` only after the `adopt_ack`, whichever way it answered; an `adopt` unanswered for 60 seconds ends the connection (close `1000`) and the next one asks again. An agent sends at most one `adopt` per connection: when its `rekey` naming the installer's account (`expect_owner`) is answered `unowned` after the connection's `adopt` has gone, it saves that address and offers it first on the next connection. `rekey_ack` is written down as carrying no `replay` member. A relay's answer to a wake's caller may carry `joined: true`: an `ok` answers every other wake for the same MAC waiting on that connection with its packets, and a `busy` while another wake for the same MAC is in flight takes that wake's outcome, refusal or timeout included. No frame or member is added on the device wire: `v` stays 2, and a relay or device that predates any of it reads exactly as it always did. |
| 2 | 2026-12-04 | **An agent replaces its own token, an agent cannot be moved off its account by its own frame, a session stop can leave the hold standing, and a machine says what keeps waking it.** Agent 0.36.3 and the relay beside it. One new frame pair, `rekey` -> `rekey_ack`, offered by one new `hello_ack` member, `rekey: 1`, to agents alone: a token that was a readable file on a computer is replaced over the connection the current token authenticated, saved before it is sent, swapped by the relay only while its record still holds the token that connection proved (`stale` and close `1008` otherwise), answered `ok` again for a replay whose answer was lost, once per connection (a second is `bad_frame`) and once per device per 86 400 seconds (`rate_limited`). The optional `expect_owner` makes the swap conditional on the account an installer named, decided before the daily limit and identically on the fresh and replay branches: the same account swaps, another account or none is `owner_mismatch`, and a device on no account whose own request to join exactly that address is waiting is `unowned`. While a replacement is unanswered a device proves with it first and with the current token second. One new verb on `ready`, `wake_pattern_off` -> `wake_pattern_off_result`, switching "Wake on pattern match" off on every physical adapter and leaving the magic-packet setting alone, with no parameters; three additive `connect` members, `adaptersReadAt` (the operating-system read the `adapters` rows came from), `wakeOnPattern` (the adapters with that setting on, positive-or-absent) and `lastWake` (Windows' resume record, `{at, source}`, whose window's floor is the observed suspend); and `virtual: true` on an `adapters` row that is no physical card, never sent as `false`. `adapters` itself is written down for the first time. `session_stop` gains `keep_hold`: `true` leaves the device's keep-awake deadline standing through the stop, for a service that keeps several requesters' holds and re-holds or releases the device itself. `adopt_ack` gains `not_adoptable`: an `adopt`, by address or token, that would move an agent another account owns is refused, and a relay answers one `adopt` per connection. `hello.board` is written down: its kind (agent or dongle) is kept once a record declares one, and an empty string is absent. A device leaves `lastWake`, then `wakeOnPattern`, out of a frame that would pass §1's 2048 bytes. Additive under §10: `v` stays 2, and a relay or device that predates any of it reads exactly as it always did. |
| 2 | 2026-09-17 | **The machine says which of its remote-desktop hosts is ready to take a connection, so a hand-off can wait for the one it is handing over to.** No new frame and no new capability: one additive `connect` member, `hosts`, a map from a closed set of host words to `{ service, ready?, since? }` — and one word, `sunshine`, joins `remoteTools` and `activeSessionKind`. It is `crdHost` asked of every host, because the gap `crdHost` closes is not Chrome Remote Desktop's alone: a machine that has just come up is connected, and its device has said so, SECONDS BEFORE Windows' own Remote Desktop server has bound its port or a streaming host has started listening, and a hand-off that fires on the connection alone opens a client that is refused on a machine working perfectly. The keys are `rdp` (Windows' own server, which is never an installed tool and so never appears in `remoteTools`) plus the `remoteTools` vocabulary; `service` is `crdHost`'s closed three with its meanings unchanged, `absent` still the positive finding that nothing is installed. `ready` is whether the host can take a connection NOW — a listener bound on the port it serves, or the sign-in for Chrome Remote Desktop — and it is OPTIONAL, which is the member's one subtle rule: four of the words (`anydesk`, `parsec`, `rustdesk`, `teamviewer`) reach their makers' rendezvous services, so whether one of them is reachable is the VENDOR's fact and nothing the device can read locally answers it, and those send `service` alone. A service MUST NOT render a missing `ready` as a negative and SHOULD NOT wait on a host whose readiness is unknown, because that wait has nothing that could end it. `since` dates the reading that first saw `ready` turn true, `crdHost.since`'s rule exactly, and is what lets a service refuse a reading that dates itself before the press it is answering. Each entry is kept whole or dropped alone, so a malformed entry costs only its own host. `crdHost` KEEPS RIDING and is deprecated by nothing: the map's `chrome-remote-desktop` entry mirrors it with `ready` = `signedIn` and the same `since`, the two MUST NOT disagree, and every service written before this member goes on reading the older one. The freshness and cadence rules are `crdHost`'s, extended: socket evidence is judged against the last resume with its bounded grace (a listener needs no such rule — a port is bound at the moment it is read or it is not), the map is re-read and re-reported after a resume on the first frame that can carry it, a service MUST NOT treat a value held across a sleep as current, the fast five-second poll runs while ANY word is `running` with `ready` false inside the ten-minute window, and a `report` goes on every change of any word's `service` or `ready`. Additive under §10: `v` stays 2, and a service that never expected the member reads its absence exactly as it always did. |
| 2 | 2026-09-17 | **The editor is a client a launch can open, and the machine says when one is holding it awake.** No new frame and no new capability: one word joins `sshClients` and `ssh_launch`'s client list, one word joins `activeSessionProgram`, and `ssh_launch` gains one optional field. `vscode` is Visual Studio Code opened on the target through its own remote-SSH extension, and a device lists it only where BOTH the editor and that extension are present — the editor alone opens a local window and connects to nothing, which is a button that could only disappoint. It is the one client in the list a service cannot fall back from: the other four each have a command line a person can be handed instead, and this one's whole mechanism is an argument inside the program, so a service that does not see the word leaves the choice out rather than offering it disabled. The optional `folder` is an absolute path on the TARGET, at most 512 bytes, free of control characters, sent beside this client and refused beside every other — absoluteness is the whole rule and carries two things at once: a relative path resolves against whatever directory the remote server started in, and a leading `-` is what a client reads as a flag. Backslashes and spaces are admitted where `user` and `host` refuse them, because `C:\Users\John Smith` is an ordinary Windows home and the argv is an array with no shell in it. On the other side of the link the same session arrives as `activeSessionKind: "ssh-transfer"` with `activeSessionProgram: "vscode"` — the remote server runs on an exec channel with no terminal, which is what that kind means here — and a service MUST spell it as the product and MUST NOT call it a file transfer, which is not what the person is looking at. The hold is that kind's own and is unchanged: held while active, asleep ten minutes after the last activity, an idle editor window included. Additive under §10: `v` stays 2, and a service that predates either word drops it and keeps what it already rendered. |
| 2 | 2026-09-12 | **A socket that predates the wake is not evidence that the host has signed in, and a resume must say the fact again.** No new frame, no new member and no new capability: two rules join `connect.crdHost` in §4, both of them about what a machine may claim in the minute after it wakes. An operating system does not tear its sockets down when it suspends, so a device that reads its socket tables at a resume still sees the signalling channel the host held BEFORE the sleep — and a device that counts it answers `signedIn: true` the instant the machine wakes, which unblocks a hand-off to a web client that lists the machine offline until somebody reloads: the very failure this member was added to prevent. So the evidence is now a socket opened SINCE THE LAST RESUME, with a bounded grace (ours sixty seconds) after which a surviving socket counts again, so a nap shorter than the channel's idle timeout does not report a signed-in host as signed out; a device that has only just started has no such instant and MUST NOT invent one, because a restart is not a wake and a device that treated it as one would report a host signed in hours ago as signed out for the length of its grace. How a device tells one socket from another is its own business; ours reads the creation timestamp where the platform records one and the socket's kernel identity where it does not. The second rule is the one a service depends on: since an absent member means "keep what you hold", a machine that wakes changed is described by its pre-sleep reading until something replaces it, so a device MUST re-read and re-report `crdHost` after a resume on its first readable reading — whatever it says, agreement included — on the first frame that can carry it, and a service MUST NOT treat a value it held across a sleep as current. The same rule reaches `wakeSource`, which is read once per wake and has no cadence to heal it: a device SHOULD let the first frame after a resume wait for that reading rather than send the block without the member, since an omitted `wakeSource` leaves a service holding the previous wake's answer until its next sample. Additive under §10: `v` stays 2, nothing on the wire changes shape, and a service that never expected the member reads its absence exactly as it always did. |
| 2 | 2026-09-11 | **Two capabilities a device already advertises are written down: what its SSH daemon accepts, and taking a minted key back off the machine that made it.** No new behaviour on the wire — `sshpassword` (agent 0.29.0) and `sshforget` (agent 0.30.0) join the capability table with the frames they gate, and both are additive under §10. `sshpassword` gates `ssh_password_signin` -> `ssh_password_signin_result`, the way back from a set-up whose `auth` step switched password sign-in off: `on` is required with no default, `on: true` puts back the value the device RECORDED finding and REMOVES a directive the file never named so the daemon's own default applies again, and key sign-in is never touched in either direction. A device restores a setting it changed and never one it merely found, which is why the record outlives the process and why a machine whose owner switched passwords off answers `not_ours`; switching them off is refused with `no_key` on a machine that authorises none, the property that puts `auth` last. The reply carries `password_auth` RE-READ from the daemon's own effective configuration, and two additive `connect` members carry the same story between presses: `sshPasswordAuth`, read through the daemon rather than from sshd_config's text because an `Include`, a drop-in or a `Match` block makes a file reader answer a different question — and taking in the keyboard-interactive directive as well, which with `UsePAM yes` takes a password on a Mac whose file says it does not — and `sshPasswordsTurnedOffByUs`, which says the record exists. Both are positive-or-absent and an absent `sshPasswordAuth` MUST NOT be rendered as "passwords are off". `sshforget` gates `ssh_key_forget` -> `ssh_key_forget_result`, the mint's inverse: a revoke removes one line from the TARGET's authorized_keys and leaves the private half in the profile it was minted into under an alias that now fails for a reason nothing on screen explains, so the machine that MADE the key takes it back out. The frame carries `fingerprint` and `user` and NO path — the device derives the path as the mint derived it, and a field naming a file would aim a privileged unlink inside somebody's home directory at something nobody checked — and the device compares the fingerprint against what is actually at that path, answering `not_that_key` with the `path` and touching nothing where they differ. The account is resolved from the account database rather than from a session, because the person may be anywhere by then, and an account the machine does not know is `no_such_user`. `outcome` is `forgotten` or `already`, `already` is a success, and `removed` (`key`, `public`, `alias`) is `[]` rather than null and rides a refusal too, because a forget that removed the key and then could not rewrite the config file has still changed the machine. |
| 2 | 2026-09-13 | **A launched client uses the key the machine it opens on already holds, and its window survives a failure.** No new frames, no new members, no capability: three rules written into `ssh_key_mint` and `ssh_launch`, all of them about a press that opened a client and could not sign in. `ssh_launch` used to hand every client a bare `user@host`. OpenSSH then offers only its default identities — `id_rsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk`, `id_dsa` — and a minted key is deliberately named none of them, so it was never offered; PuTTY reads neither `ssh_config` nor an `openssh-key-v1` container, so it had nothing to offer at all. On a target whose `ssh_setup` had switched password sign-in off, that is a refusal with the right key sitting in the profile of the person pressing the button. So a device now looks in the CONSOLE USER's own `~/.ssh/config` — read-only, the account the launch will run as — for a `Host` block naming this target and this account with an `IdentityFile`, and opens the client WITH it: an OpenSSH client gets the ALIAS alone, because the block carries the address, the account, the port, the identity and `IdentitiesOnly` where `-i` would carry one of five and disagree about the rest, and because the alias is also the line a caller prints for people to type. PuTTY and WinSCP read no config file, so they get the pieces and the key, on the BLOCK's port where it sets one so the two halves of one press cannot reach different ports. Nothing is refused over any of it — no block, no convertible key, a block an earlier one would half-override — because the person may hold a key in an agent or a password, and a launch that insisted would refuse a connection that works. The key PuTTY and WinSCP are given is the second thing written down: a device that can open either MUST write every minted key a second time as `<keyfile>.ppk` beside it, DERIVED from the same 32 bytes with the same comment and the same access, on the pass that creates a key and on a pass that finds one already there — so a machine whose key predates the writer gains one without minting a second key — and its failure is not the mint's, so a good key is never refused over it. `ssh_key_forget` takes it with the key, under the same fingerprint comparison as the other files, and `removed` gains `ppk` beside `key`, `public` and `alias`, with the two copies of the credential named first. The third rule is the window, and it is every platform's rather than one: a console created for a process dies with it and a terminal emulator opened to run one command closes when that command exits, so a client that fails takes its own message off the screen before anybody can read it, and a device MUST keep that window there with the client's name and status until the person closes it. Additive under §10: `v` stays 2, `removed` was already a closed vocabulary a caller reads rather than switches on, and a service that renders an unknown word as itself is unaffected. |
| 2 | 2026-09-11 | **The browser asks the computer it is being read on to open an SSH client.** One new capability, `sshlaunch`, the one frame pair it gates — `ssh_launch` -> `ssh_launch_result` — and one additive `connect` member, `sshClients`. A browser cannot start a program, so a dashboard's "connect with PuTTY" could only ever end by copying a command for somebody to paste into a terminal they had to find themselves. Since §11.1 a service knows WHICH machine a browser is being read on, and a device runs there: the press reaches that device and the window opens where the person is looking. `sshClients` says which of `putty`, `winscp`, `ssh` and `sftp` that machine has and can open, with an empty array as a finding and an absent member as "could not look" — the two lead to different sentences and a service must not collapse them. A client counts as openable only if a window can be put round it, so a Linux with `ssh` and no terminal emulator lists neither command-line client rather than offering a button that could only be refused. `ssh_launch` carries `client`, `user`, `host` and `port`, and every one of them is validated by pattern BEFORE anything is resolved or built, because these fields become the arguments of a program that runs on somebody's desktop: an account of letters, digits and three punctuation marks; an address parsed as an IP literal by the platform's own parser or matching the DNS label rule; a port in range. A field outside its rule refuses the whole frame and launches NOTHING, never trimmed to fit, because a trimmed account is a different account. The argv is an ARRAY and no shell is in the chain, so the validation is the only thing that has to be right. The launch runs in the CONSOLE USER's session and never as the service, and a machine with nobody signed in answers `no_session` rather than drawing on a desktop nobody can see. The reply does not use §6's `err` shape: it answers the question a person actually asked — did a window appear — with four closed reasons, `no_session`, `not_installed`, `refused` and `failed`, and `error` carries the field that failed or the operating system's own sentence. One launch at a time, because a resent frame would leave two terminals in front of one person for one press. The capability is gated on the INSTALL as well as on the build: the same binary is a desktop agent on a PC and a headless emitter in a container, and the container advertises nothing here. Additive under §10: `v` stays 2, and a service that never expected `sshlaunch` keeps copying the command. |
| 2 | 2026-09-11 | **A machine says whether its Chrome Remote Desktop host has signed in, so a hand-off can wait for the moment it will work.** No new frame and no new capability: one additive `connect` member, `crdHost`, an object of `service`, `signedIn` and `since`. The two facts a service already had — the device is connected, and `remoteTools` names `chrome-remote-desktop` — are both true SECONDS BEFORE a hand-off to that tool's web client will work: the host signs in to Google on its own schedule after the machine comes up, some seconds behind the agent, and a press inside that window opens the page, lists the machine as offline, and stays wrong until somebody reloads. `service` is a closed three — `running`, `stopped`, `absent` — where `absent` is the positive finding that no host is installed and never the silence; `signedIn` rides beside it always, `false` included, because a running host that has not signed in yet is exactly the state the wait is for; `since` dates the reading that first saw the sign-in and stands for as long as it lasts, omitted beside `false` where there is no moment to name. The evidence is the signalling channel the host holds open to Google — a connection from the host's own process to a remote peer on port 443, over TCP or over a connected UDP socket where the network allows HTTP/3, which is what a real machine turned out to hold and nothing else in that process does — because no file, registry value or log line anywhere says "signed in". Positive-or-absent throughout: a platform with no reader and a socket table that would not read send nothing, and a service MUST NOT read that absence as "no host". The cadence is part of the contract: once before the first frame, every five seconds while a running host has yet to sign in for at most ten minutes from the start and from every resume, then once a minute for as long as the device runs — and a `report` on every change of `service` or `signedIn`, which is what lets a service wait on the fact rather than poll for it. A resume clears the held reading and opens the window again, because the channel does not survive a sleep. Windows, macOS and Linux all answer, from the agent build after 0.31.0. Additive under §10: `v` stays 2, and a service that never expected the member reads its absence exactly as it always did. |
| 2 | 2026-09-10 | **What woke the machine, written down.** No new frame, no new capability and nothing new on the wire: `wakeSource` has ridden the `connect` block since agent 0.12.0 and is documented in §4 for the first time — an object of `kind`, `name` and `at` carrying the operating system's own answer to the question a half-worked wake leaves behind. It is the only fact in this document that can show a magic packet landed: `kind: "adapter"` says the source the ledger named is one of the machine's own network adapters, so the packet arrived and the driver acted, while `button` is the opposite finding on a machine somebody had just sent packets to — the broadcasts were ignored and a hand did the waking, which is exactly the fault an armed adapter was supposed to have ruled out. `device` (something real that is not a network adapter), `timer` (a wake the machine scheduled for itself: a Windows wake timer, an RTC alarm) and `unknown` are the rest, and `unknown` is the ledger's own "it said something this vocabulary cannot name", never the absence. `name` is the OS's words verbatim, at most 128 UTF-16 code units, omitted where it would only repeat the kind, and dropped alone when a service will not take it. `at` is unix seconds of the wake — the OS's own stamp where its ledger dates entries (macOS' power log), else the moment the resume callback fired, else the boot the uptime counter puts the machine at — and a wake nothing could date carries no `at`, so it is not sent at all: the fact is worth having only where it can be joined. It is read once per wake rather than per frame: on every resume, and once at start for the boot that raises no resume — a hibernating machine, a full power-off, a switch feeding the machine — inside a boot window, and that start read never overwrites a resume's own finding. Positive-or-absent throughout: no ledger, a ledger that would not read, and a machine that has not slept since it booted all send nothing, and absence is not `unknown`. What a service does with it is a join and nothing else: our relay pairs an `adapter` source whose clock is newer than the last one stored against the newest successful wake it sent to that machine within the previous 900 seconds, and stamps that press proven; every other kind is stored and shown and stamps nothing. It is an instrument a service shows — ours on the machine's row, on hover — never a control. Windows has answered since 0.12.0; Linux, macOS, the boot reading and the `timer` word arrived in the agent build after 0.31.0. Additive under §10: `v` stays 2, and a service that never expected the member reads its absence exactly as it always did. |
| 2 | 2026-09-10 | **The agent tells the browser which computer it is on, and nothing on the wire changed.** No capability, no `hello` field, no frame, no error code: the new §11.1 documents a claim minted from what both sides already hold and carried over HTTP, so a relay that never implements it stays conformant and a device that never mints one is untouched. A dashboard cannot learn from its own session which of an account's machines the browser is being read on, and the way it used to ask — fetching the agent's loopback beacon on every load — puts a local-network permission prompt in front of the first visit on the browsers most people run. The agent already prints, or opens, the way to the dashboard, so it carries the answer with it: `https://app.roosterwake.com/here?c=<claim>`, where the claim is `<device_id>.<issued_at>.<proof>` and the proof is §3.2's own construction under a third domain-separation tag — the first 16 bytes of `HMAC-SHA256(token_bytes, "rw1:here" + device_id + issued_at)`, as 32 lower-case hex characters, with the issue time in the `nonce_c` position and `nonce_s` empty. The tag is what stops a claim being replayed as a handshake proof and a handshake proof being presented as a claim. The alternative was a random single-use token the relay minted, kept in a store for a week and handed back in the `hello_ack`: a second credential on the agent's disk, a store to keep, a new field on the wire, and a link that goes stale whenever the store does — `status` would print nothing while the relay was away. Signing with the token both sides already hold needs none of it, and the link can be minted offline. A claim stands seven days from issue and may be up to five minutes ahead of the verifier's clock — the error a machine can carry and still complete TLS (§1.1). Verification keeps §3.3's order: shape is `bad_frame`; the proof is checked in constant time against a throwaway key for a `device_id` the relay has never seen, so an unknown device answers `auth` exactly as a bad proof does and the oracle stays shut; only a claim whose proof verified is told `expired`; a revoked device is `auth`, because a device that no longer exists on any account is one nothing may be "on". What it buys is a UI default in the owner's own signed-in browser and nothing else — which roster row wears the same-machine framing, which computer the SSH card names as the one that makes the key. It is not authorisation: every server-side act that names a connecting machine stays bound to the session and to the machines that session's owner holds, so a claim that reached the wrong browser can at most pre-fill a choice the person can see. A leaked link carries the device id, which rides in every `hello` anyway, and sixteen bytes of MAC that reveal nothing about the token. Our relay verifies it at `POST /internal/here`, an internal-key route §12 asks of nobody, which decides only whether the signing token is the one it holds; the dashboard resolves ownership against its own session afterwards. Our agent (0.31.0) prints the link as the last line of `roosterwake-agent status`, and opens it once in the signed-in person's browser at the first accepted hello of a fresh identity — never on an emitter-only install, never in a container, not on a headless host — recording that one chance as `dashboard_opened_at` in its identity file, spent whether or not a browser opened. Additive under §10: `v` stays 2. |
| 2 | 2026-09-09 | **A key already there has its access put back, and the reply says what was put back.** No new capability and no new frame: one additive member, `repaired`, joins `ssh_key_mint_result`, and the `existing` outcome gains a rule. The row two below made a device's key untouchable once written, and collapsed two promises into one while doing it: "never overwrite the key" is a promise about the CONTENTS, and it was read as "never look at the file's permissions again". A mode, an owner or an ACL drifts long after a key is written — a restored backup, a migrated profile, a policy re-applying inheritance, a script that chmods a home directory — and OpenSSH then refuses the key by name ("Permissions 0644 for … are too open. This private key will be ignored") while the caller, whose last answer was `outcome: existing`, still shows a working connection line; worse, a passphrase-less private key another local account can read is that account's route to every machine the key authorises, and the access is the only thing standing in front of it. `ssh_setup`'s own key step has always re-asserted the access of an authorized-keys file on every pass, and the two behaviours may not disagree. So an `existing` pass now re-asserts the mode, the owner and, on Windows, the three-principal ACL with inheritance broken, and NAMES what it actually changed: `repaired` carries `dir_mode`, `key_mode`, `public_mode`, `owner` or `acl`, each at most once however many paths it was put right on, and is a positive finding — omitted entirely where nothing had drifted, so its presence always means somebody's file was changed. It rides a refusal too, saying how far the repair got before the machine stopped it. What may be repaired is closed to what the device itself set: never the location, never the contents, nothing the person chose — and a `.pub` somebody deleted is NOT written back, because the public half in the reply comes from the private key's own bytes and putting the file back would be repairing a content. A repair restores what the device created, so it can only tighten, and it is idempotent: a pass over a key that is already right writes nothing and reports nothing. An access that could not be put back is a refusal carrying the machine's own sentence rather than a success carrying a key, because a caller answered `ok: true` would show a connection line for a sign-in that cannot work. Additive under §10: `v` stays 2, and a service that never expected the member reads a mint exactly as it did before. |
| 2 | 2026-09-08 | **A machine says what it authorises, takes one key back out, and learns to be reached by name.** No new capability: three frame pairs join `sshmint`, which now gates four commands — `ssh_keys_list` -> `ssh_keys_list_result`, `ssh_key_revoke` -> `ssh_key_revoke_result` and `ssh_alias` -> `ssh_alias_result`. The row above gives a person a key commented with the machine it belongs to so they can delete ONE line to revoke ONE machine; these are what let them do it from anywhere but a shell on the machine itself, which is exactly what somebody locked out does not have. `ssh_keys_list` reads the file OpenSSH authorises from — the signed-in account's own on macOS and Linux, the machine-wide administrators file on Windows, and the reply NAMES it — and reports a fingerprint, an algorithm and a comment per line and never a key body, which identifies nothing more and costs several hundred bytes inside a 2048-byte frame. It lists lines the device did not write, because it is a view of the machine's real state and not of a service's bookkeeping. Its trim is mandatory and CONFESSED: at about ninety bytes an entry a shared machine's file overruns the ceiling, so comments go first, then the path, then whole entries counted into `dropped` — a key list that silently hides a key would hide the one key nobody can revoke. `ssh_key_revoke` names ONE fingerprint, matched exactly and never as a substring or as "the last one added", removes every line carrying it (a file holding a key twice grants it twice), rewrites ATOMICALLY with the access set before the new file replaces the old, and leaves every other line BYTE FOR BYTE — options, spacing and lines the device cannot parse included. A fingerprint that is not one is `bad_fingerprint` rather than `not_found`, which would be a claim about the machine. `ssh_alias` writes the `~/.ssh/config` block on the machine somebody TYPES at, and it is in this row rather than a later one because without it the short connection line could not work at all: OpenSSH's default identity list holds none of the minted filename, and password sign-in is off by the time anybody reads the line. It is APPEND ONLY, refuses rather than writing beneath a block that `ssh_config`'s first-value-wins rule would let win, never suffixes a name a person did not choose, and resolves the `IdentityFile` on the machine rather than accepting one on the wire. Additive under §10: `v` stays 2, and a service that never expected these simply gains a way to show and undo what it granted. |
| 2 | 2026-09-08 | **The device makes the key, so the private half never travels.** One new capability, `sshmint`, and the one frame pair it gates: `ssh_key_mint` -> `ssh_key_mint_result`. `ssh_setup` (the row below) installs a public key somebody supplied, and a supplied key is a key whoever supplied it holds — so a service session that has been taken over buys a shell by supplying the attacker's own key. This row inverts that: the device makes an ed25519 key in the profile of whoever is signed in at ITS OWN machine, at `~/.ssh/id_ed25519_roosterwake`, commented `roosterwake <machine name>` so a person reading `authorized_keys` on the far side can delete ONE line to revoke ONE machine, and returns the public half, the fingerprint, the path and the ACCOUNT it was minted for. The private half never leaves the machine and no relay ever holds one; the paste route stays for the client a device cannot reach, and carries the same gates. The command takes NO fields beyond the envelope, deliberately: a field naming a path, an account or an algorithm would be a way to aim a private key somewhere nobody checked. It is idempotent and has no overwrite branch — a key the device recognises is `outcome: existing` with nothing written, and a file it does not recognise is `foreign_key_at_path` carrying the `path` a person has to move, because a refusal nobody can act on is a feature they can never use. The user is resolved from LIVE sessions ONLY and a machine with nobody at it answers `no_user_session`: substituting whoever signed in LAST would write a passphrase-less private key into an absent person's profile and report success. Enumerating sessions rather than reading the console is required, because a machine reached over Remote Desktop has a console session that is connected and EMPTY. The access is set BEFORE the key material is written, and on Windows grants the user, LocalSystem and Administrators — not "the user alone", which locks a system service out of the file it just wrote and makes every later press report a foreign key at its own path. The reply also carries TWO-WAY DISCOVERY, `ssh_url_handler` and `ssh_client`: what the machine somebody will TYPE at has, so a caller can choose between a clickable `ssh://` link and a typed command instead of guessing. Both are positive-or-absent; the handler is read from the USER's registrations before the machine's on Windows, from the xdg tables on Linux, and is DECLARED ABSENT on macOS, where it lives in a binary plist inside a sandboxed container. Additive under §10: `v` stays 2, and a service that never expected `sshmint` simply gains a second way to arrange a connection. |
| 2 | 2026-09-06 | **The device sets SSH up on its own machine, and switches it.** One new capability, `sshready`, and the two frame pairs it gates: `ssh_setup` -> `ssh_setup_result` and `ssh_toggle` -> `ssh_toggle_result`, plus three additive `connect` members — `sshSetup` (`ready`/`unsupported`), `sshSetupWall` (`needs_full_disk_access`, `no_package_manager`, `no_package_source`, `capability_refused`, `no_privilege`) and `sshConfigured`. Since agent 0.19.0 a device has been able to say that nothing is listening on its machine's SSH port; this row is the button beside that sentence, because the alternative was talking somebody through an elevated package install, a service enable, a firewall rule and an authorized-keys file on a machine they cannot see. `ssh_setup` takes one OpenSSH PUBLIC key line — validated, and a bad one refused as `bad_key` BEFORE the machine is touched, so a mis-paste can never leave a daemon installed behind it — and runs five steps in a fixed order, `install`, `service`, `firewall`, `key`, `auth`, each `done`/`already`/`failed` with the command's own words. The ledger STOPS at the first failure and omits the steps that never ran, and omits `firewall` entirely on Linux and macOS, so a reader keys on `step` rather than on position. `auth` (key-only sign-in: `PasswordAuthentication no`, `PubkeyAuthentication yes`, then a restart) is last and runs only after the key step reported `done` or `already` — it is the step that could lock somebody out, and it may not run before the key that lets them back in is provably on the machine. Windows opens the firewall rule on EVERY profile, a real machine having answered nothing on a network Windows classified Public while its OpenSSH rule sat on Private alone; Linux and macOS open no firewall at all, their defaults already admitting the port. `ssh_toggle` is the switch afterwards and touches neither the package nor the key file, so a machine toggled off and on again is the machine it was. Both replies carry `listening` and `port` RE-READ after the work, and a device SHOULD follow either with an unsolicited `report`, so a dashboard's button goes live on the same second. Additive under §10: `v` stays 2, and a service that never expected `sshready` simply gains a button. |
| 2 | 2026-09-06 | **A file transfer over SSH says which program is moving the bytes.** No new frame and no new capability: one additive member joins the `connect` block, `activeSessionProgram`, sent beside `activeSessionKind: "ssh-transfer"` and nothing else, from a closed vocabulary of four — `sftp` (the sftp subsystem, and so an sshfs mount too), `scp`, `rsync` and `git` (any of the three git servers a fetch or a push runs). Positive-or-absent, as every name here is: a port forward, an `exec` request running something else and a transfer whose program the device cannot see send no member, and a service reads that absence as "a file transfer, program unnamed"; where several transfers are active the member names the one whose activity is most recent. Additive under §10: `v` stays 2, and a service that predates the word drops it and keeps the kind it already renders. Rationale: `ssh-transfer` is the only kind whose one word leaves a person guessing — "file transfer over SSH" could be a nightly backup or a colleague pulling a repository, and the device already knew which, because the program it found under the session is what decided the bytes were moving at all. |
| 2 | 2026-09-06 | **The machine says what kind of machine it is.** No new frame and no new capability: four additive members join the `connect` block, reported by any software device that can read them — `chassis` (`laptop` or `desktop`, from the firmware's own SMBIOS System Enclosure declaration), `battery` (boolean), `standby` (`modern` for the S0 low-power idle model — Windows Modern Standby, Linux `s2idle` — `s3` for the classic suspend-to-RAM, or `none`) and `wowlan` (boolean: the machine's first WIRELESS adapter, in the `hello.macs` wake order, is set to wake it on a magic packet). Every one is a POSITIVE finding or absent, and the absence is the half that matters: a chassis code outside the two words, a battery flag the platform called "unknown status", a sleep listing the device could not parse and a machine with no radio all send nothing, and a service MUST NOT render any of them as `desktop`, `false` or `none`. Born from every stranger who has installed our agent so far: each put it on a Wi-Fi laptop or a Mac, the dashboard told them a packet could not wake it — because the only signal it had was "no wired adapter in `adapters`" — and then offered three routes that would not work on their hardware. That inference is wrong in both directions: a Modern Standby laptop whose radio is armed genuinely does wake on a magic packet, and a desktop on Wi-Fi is not a machine whose lid anybody can open. With these four a service can be deterministic where it was guessing — offer the packet to a `standby: modern` machine with `wowlan: true`, and otherwise name the wall in one true sentence from `chassis` — which is the difference between an offer and an apology. Two are absent on macOS by decision, stated in §5 rather than left as a gap: Apple's sleep is neither `modern` nor `s3`, and a Mac's Wi-Fi wake is a sleep-proxy arrangement rather than a packet the adapter answers. Additive under §10: `v` stays 2, and a service that predates the members reads their absence exactly as it always did. |
| 2 | 2026-09-06 | **A machine going down says so, and a process stopping says only that.** No new frame, no new field and no new capability: `bye`'s existing reasons `shutdown` and `stop` gain the rule that keeps them apart, stated as a MUST. `shutdown` is the machine leaving the network — a shutdown or a restart, one event from a relay's side — and `stop` is the emitter process ending on a machine that is still up and answering; a device whose operating system will say which is happening MUST send the one that is true, and a device that cannot tell MUST send `stop`, the reason that claims nothing. Born from a real customer laptop: it was shut for the night, its agent said `stop` because that was the only word the implementation had for "the process was told to end", and the service — which correctly reads `stop` as a claim about the process and not the machine — collapsed the machine to no-agent-detected and put "Install the agent" on the roster of a machine whose agent was installed and fine. The rule is not new behaviour a relay must implement, it is the meaning a relay was already entitled to assume, now binding on the sender; §4's ban on attaching consequences beyond expectation-setting is untouched, and the previous row's `uninstall` rationale is restated accordingly — a service restart says `stop` and a reboot says `shutdown`, so neither may retire a device. Our Windows agent implements it by asking the OS twice at the moment it writes the goodbye, the session's own shutting-down metric and the console control event that stopped the process, either answer being enough; Linux and macOS keep `stop` until each has an oracle of its own. Additive under §10: `v` stays 2, the frame is byte-for-byte what it was, and a relay that files both reasons the same way is unaffected. |
| 2 | 2026-09-06 | **`hello.macs` and `connect.addresses` name the most wakeable address first.** No new frame, no new field and no new capability: `macs` gains an ORDER a device must produce — an interface whose LINK is up before one carrying none, then universally-administered addresses before locally-administered ones, then wired physical adapters before wireless ones and either before an interface the device cannot vouch for as a physical adapter, then the operating system's own enumeration order — with the eight-entry cap falling after the ordering rather than before it. Born from a live miss: a real MacBook was auto-added at `92:29:79:06:00:2E`, a locally-administered address of the kind macOS synthesises for bridge0, awdl0 and llw0 and rotates for a private Wi-Fi address, because that interface enumerated first; no waker on the LAN can reach a machine at such an address, and a Mac mini sitting on Ethernet was registered at one instead of at its Ethernet port. The link is the FIRST key because administration alone moves that MacBook's problem rather than solving it: its en1-en3 and anpi0-anpi2 are up, burned in and connected to nothing, so six dead ports take the lead and the address the machine's record is keyed at can fall off the eight-entry list altogether — which a service reads as the machine having no agent while the agent is connected to it. Position 0 was already load-bearing — a service creates a machine record from it (2026-09-02 below) and the wake-readiness facts diagnose against it (2026-08-30 below) — so the fix is to make position 0 mean what those two rows already assumed. Nothing is dropped: a made-up address is reordered and still sent, because a machine record may already be keyed by one, and a service MUST go on resolving a machine by ANY entry rather than by position. **The same order settles `connect.addresses`**, whose classes (mesh before RFC 1918) were already specified and whose members inside a class were in enumeration order, so a laptop offered its wireless address where its wired one was the address to type; within each class the addresses now come in the interfaces' wake order, an interface with no hardware address last. And an address list that came back EMPTY while the machine's interfaces were up — the seconds after a resume, before a lease arrives — is omitted and re-read sooner, rather than being served as the machine's answer until the device's usual cadence comes round. Additive under §10: `v` stays 2, a service that reads either list as a set is unaffected, and one that predates the rule sees a device it already understood put its best address first. |
| 2 | 2026-09-05 | **SSH sessions are "in use", and file transfers hold the machine while bytes move.** No new frame and no new capability: `activeSessionKind` gains two words, `ssh` (an interactive shell over SSH — a pty was allocated) and `ssh-transfer` (any SSH channel with no terminal: sftp, scp, rsync, git, sshfs, a tunnel, an exec request), sent beside `activeSession: true` on every platform. Both are sessions the operating system holds nothing for, so for the first time the boolean is governed by an ACTIVITY rule stated in the contract rather than an existence rule: an SSH session is active only when it showed activity inside the last ten minutes — keystrokes, CPU time in its process tree, or bytes moving — and a present-but-idle one is `activeSession: false`, with a new additive member, `remoteIdle` (boolean, sent only when true), saying that somebody is still connected but idle, so a dashboard can explain the sleep about to happen without calling the machine in use. While a session is active the device holds the machine awake itself (`claude-code`'s arrangement: the ten-minute floor, renewed) and the session-end grace covers the ten minutes after the last thing happened. Two more additive members carry the SSH daemon's posture beside Remote Desktop's, `sshListening` and `sshPort`, read on Windows, macOS and Linux and omitted together where there is no `sshd_config`. The `report` frame gains a second trigger, remote presence changing (`remoteIdle` moving with no transition of `activeSession`). Additive under §10: `v` stays 2, a service that predates the words drops them and keeps the boolean, and one that never expected `remoteIdle` reads its absence exactly as it always did. Rationale: the one thing every SSH user builds by hand — a machine that does not sleep under a shell or a backup, and does sleep after — is something the device already knew how to promise for a Claude Code session, and an overnight sshfs mount must not be the reason a machine never sleeps. |
| 2 | 2026-09-05 | **The wake fix on every platform.** No new frame and no new capability: `ready` and `wake_prepare` keep their shape, and what changes is who advertises them and what the two steps fill with. Until now the settings behind `wake_prepare` existed on Windows alone in our agent, and a Linux or macOS machine whose adapter was not set to wake was a fault the dashboard could neither see nor fix — a real Ubuntu box ignored every packet until `ethtool -s enp2s0 wol g` and a NetworkManager property were set by hand. §5 `wake_prepare` gains the per-platform table: Linux fills `adapter` with the interface's wake-on-LAN magic flag, the bus device's wakeup switch and the NetworkManager profile where one manages the interface, and re-applies the flag and the switch at every start and resume once a `wake_prepare` has succeeded on it (the flag is the driver's and comes up in the chip's default state after a reboot); macOS fills it with Wake for network access, Ethernet only, a Wi-Fi wake target being a `failed` step with its sentence; both answer `fast_startup` with `already`, having no such setting. The wake-readiness facts paragraph now says `fastStartup` is sent by Windows devices alone, and `wakeReady` is both halves of whichever two halves the platform has. `note` is per platform too: the adapter-restart truth on Windows, the NetworkManager sentence on Linux when the profile would not take the write, nothing on macOS. Additive under §10: `v` stays 2, a service that never expected `ready` from a Linux or macOS device simply gains a button, and a service that reads `fastStartup` as required will find it absent from two platforms and must not read absence as a fault. Rationale: the agent is sold as the thing that finds what stops a wake landing and puts it right, and a fix that existed on one platform of three was a claim the other two could not honour. |
| 2 | 2026-09-04 | **A Claude Code session counts as "in use".** No new frame and no new capability: `activeSessionKind` gains one word, `claude-code` — a `claude remote-control` process running on the machine — sent beside `activeSession: true` on every platform. Unlike the other kinds it holds no power request itself, so the device that reports it holds the machine awake (ours renews a ten-minute `hold_awake` floor while it runs) and the session-end grace applies when it stops. Additive under §10: `v` stays 2, and a service that predates the word drops it and keeps the boolean. Rationale: the remote-control feature's one field complaint is a machine that sleeps under the session, and "in use" is where the roster already says why a machine is up. |
| 2 | 2026-09-04 | **Putting the machine back when the meter runs out.** One new optional relay→device advisory frame, `meter_end` (`action`: `sleep`, `shutdown` or `leave`), the same value as an optional field on `hello_ack` and on `hold_awake`, for devices advertising `awake` — the `features` arrangement: no reply, no `req_id`, replace semantics, sent at connect, with every hold, and on change. Everything the `awake` row above promises ends at the deadline: the hold lapses and the operating system's own idle policy resumes, which on a great many machines is "never", so a machine woken for ten minutes' work is still up the next morning. The verdict is the SERVICE's because the answer depends on what it alone knows — where the machine can be found again: a wired machine goes back to `sleep`; a Wi-Fi-only machine fed by a smart plug the service knows about gets a clean `shutdown` with the plug left on; a Wi-Fi-only machine with nothing feeding it is `leave`, as is any machine whose owner would rather Windows decided. Idle is the DEVICE's finding and every leg is required — no remote session, no remote AI session, no input since the hold began or in the last ten minutes, nothing else holding a power request — and a leg it cannot read is a leg that failed. The action is the device's own power path with the `bye` first and is never reported as a command's outcome; the plug is never touched, and a standing hold is never overridden. Additive: `v` stays 2, and a device that ignores the field does at expiry exactly what it always did. |
| 2 | 2026-09-04 | **A status the device sends because something changed.** One new optional device→relay frame, `report`: the `machine` and `connect` blocks a `status_result` would carry at that moment, and `awake_until` on the same terms, sent unprompted and at most on a change — never periodically, never with a `req_id`, never awaited, and under no capability, `bye`'s arrangement exactly. It exists because the previous row's "in use" chip is read from a sample the relay takes at connect and every few minutes, and the fact behind it changes in a second: the machine this was built on showed "in use — Chrome Remote Desktop" for minutes after its owner had closed the window, and a refresh could not help because the relay had nothing newer to show. The frame is specified as a status sample that arrived early, and a device MUST build its blocks by the same means it builds `status_result`'s, so the next sample can only agree with it. Our agent sends it for one kind of change today — a remote session starting, ending or changing kind, watched on a twenty-second poll of the cheap legs with the power manager's ledger held to once a minute — with the transition rules stated under the frame: the first reading seeds without a report, an unreadable one is never a transition, and a change seen with no connection up is dropped for the next sample to carry. The same change puts ten minutes of keep-awake grace on the meter when a session ENDS — the resume grace's number, for the same person by a different door — never shortening a longer hold, and the report carries the resulting deadline so the relay's self-healing `awake_until` is right at once. Additive: `v` stays 2, and a relay that ignores the frame keeps the sample cadence it always had. |
| 2 | 2026-09-04 | **"In use" for every remote tool, not only Remote Desktop.** No new frame and no new capability: the `connect` block's `activeSession` widens from "a live Remote Desktop session" to "a live remote session of any kind the device can see", and gains one additive member, `activeSessionKind` — a closed vocabulary of `rdp` plus the five `remoteTools` names — sent when, and only when, `activeSession` is `true`. Born from a live miss on the machine the chip was built for: its owner connected by Chrome Remote Desktop, which streams the console over WebRTC and creates no Windows remote session, and the chip that exists to say "somebody is on this machine, do not let the meter run down" said nothing. The boolean's honesty rule is unchanged — a signed-in console that somebody locked and walked away from is never a session — and its absence still means "could not read", which for our agent now includes a request ledger it was refused. The kind is a separate member rather than a widening of the boolean's type so that a service which predates it keeps reading the boolean it always had. Our Windows agent's three-question order is recorded under `status_result` for the next implementer, with the one rule worth restating: a power request held by anything that is not a remote-desktop tool — a browser playing a video, a game — is not a session. Additive: `v` stays 2. |
| 2 | 2026-09-03 | **Wake from off, answered by the adapters.** No new frame and no new capability: `status_result.machine.wake_from_off` keeps its three values and its meaning, and the `connect` block gains two additive members, `wakeFromOff` and `wakeNote`, that repeat the machine block's answer verbatim from the same read. They exist because of WHEN the answer is needed: a machine that no packet can wake once it is off has to be brought back by the smart plug that feeds it, and the moment a dashboard must choose between the packet and the plug is exactly the moment the machine cannot be asked — so the answer has to have been persisted while the machine was up, and the connect block is the block a service persists. `unknown` is sent, never omitted, so "could not say" stays distinguishable from "never reported". The same change replaces how our Windows agent derives the answer (0.16.1): Fast Startup on stays `no`, on Microsoft's own statement that a hybrid shutdown is the transition on which Windows explicitly disables wake-on-LAN; with it off, the adapters are read rather than guessed at — wired, driver set to wake on a magic packet, a firmware-declared deepest wake state that reaches S4, and the driver's own shutdown-wake switch on is `yes`; a Wi-Fi-only machine is `no`, born from a real all-in-one that nothing woke after a shutdown; a wired vendor whose switch the agent cannot name is `unknown`, because not knowing a spelling is not evidence about hardware. Additive: `v` stays 2. |
| 2 | 2026-09-03 | **The folders the CLI already trusts.** One new capability, `folders`, and the frame pair it gates — `folders` and `folders_result` — plus three error codes, `no_user`, `no_claude` and `unreadable`. A remote AI session can only start in a directory the person opened in Claude Code once at the keyboard and trusted there, and registering a workspace meant typing that path from memory and learning at `session_start` whether it was one of them; the device can read the CLI's own record and say. The capability is its own rather than a widening of `session`, and deliberately not gated with it, because the list is worth having on a platform whose launcher does not exist yet. The command carries no parameters and a device MUST refuse to take any — the user is the signed-in console user resolved exactly as `session_start` resolves its spawn identity, and the file is the one the CLI writes — because a frame that could name a user or a path would be a frame that reads a profile nobody consented to. The privacy contract is stated whole in §4: one file read, one stat per folder it names, nothing else on disk listed, nothing about any folder's contents sent. `folders_result` joins `scan_result` as a frame whose natural size reaches §1's ceiling; it drops untrusted entries first, then oldest, and carries no `truncated` flag because the path field the picker sits over still accepts anything the device could not carry. `used_at` is `null` where the CLI stamped nothing — present, never omitted — so a caller can tell "never stamped" from a field it does not know. Additive: `v` stays 2. |
| 2 | 2026-09-02 | **The email path reports `machine` too.** No frame shape changes and no new field: `machine` (§13, 2026-08-10) was specified as an `enrol_token` adopt's own answer, and a relay MAY now also send it on a `bound` reached by the plain email path — the service-side auto-create leg runs there now as well, for the same reason the token path always had one: a device that can name its own host and hardware address has already told the service everything a machine row needs. A device that does not understand the field on this path ignores it exactly as it already does on the token path, per §10. Nothing here is a breaking change; it corrects an asymmetry where the email path's `bound` device silently got less than the token path's. |
| 2 | 2026-08-30 | **Making the wake actually land.** One new capability, `ready`, the one command it gates — `wake_prepare`, answered by `wake_prepare_result` — and three wake-readiness facts beside the connect facts in `status_result`: `fastStartup`, `wakeReady`, and `wakeDetail` (one bounded sentence naming the failing half). Everything above this row assumes the magic packet works; this row is for the machine where it silently does not, and the two usual culprits are locally fixable in milliseconds and remotely undiagnosable forever — Fast Startup turning "shut down" into a hybrid hibernate most adapters will not wake from, and the adapter's own Wake-on-Magic-Packet being off in the driver or un-armed in the power manager. Born from a live failure: a real desktop ignoring every wake sent to it. The facts diagnose (against the adapter carrying the FIRST `hello.macs` entry — the machine's registered wake target, so the sentence is about the interface a wake would actually arrive on); the command repairs, and its reply is a per-step ledger (`fast_startup`, `adapter`: `done`/`already`/`failed`) because a half-repaired machine must arrive as exactly that, never flattened into "it failed". `already` counts as success; `ok` is false exactly when a step failed. One deliberate physical truth rides the reply's `note`: a changed driver property bites only after the adapter restarts or the next boot, and the device MUST NOT restart the adapter — its own relay connection runs over it. No parameters, no `wake_unprepare` (a remote verb for making a machine unwakeable would be a way to strand it). **The same change hardens `rdp_enable`'s firewall step** for another live failure: where the built-in Remote Desktop rule group cannot be MATCHED (localised or stripped display name — seen on a real machine), the device may fall back to adding one explicit inbound rule of its own on the configured RDP port, same profiles (private and domain, never public), idempotent by delete-then-add — and `rdp_enable_result` gains a success `note` naming which path succeeded (`firewall group enabled` / `firewall rule added`), because the two leave different artefacts in wf.msc. Additive throughout: `v` stays 2. |
| 2 | 2026-09-01 | **The machine says its name.** One optional `hello` field, `host`: the hostname of the machine a software emitter runs on, at most 64 characters, omitted by dongles for `macs`'s own reason — they do not run on anything. Presentation, never identity: a service may label the machine with it (a picker's "STUDY-PC — aa:bb:…" instead of a device id) and suggest it as a machine's default name, and MUST NOT match, authenticate or relate devices by it — hostnames collide, and anyone can set one. Stored-not-acted like `macs`; an empty string is the field being absent. Additive under §10: `v` stays 2, and a relay that predates the field ignores it. |
| 2 | 2026-09-01 | **A goodbye that ends a device.** One new `bye` reason, `uninstall`, and the first consequence this specification permits a relay to attach to that frame. Every other reason describes SILENCE and makes a claim about the world — a machine suspending, a process stopping — which a device cannot prove, which is why §4 forbids acting on them beyond expectation-setting. This one makes a claim about ITSELF: the emitter is being removed from the machine and will not speak again. That asymmetry is what makes it safe to act on, because the most a lying device can achieve is its own retirement, and a relay MUST NOT let it reach any other device, account or record. It exists because no existing reason could carry the meaning: `stop` is sent on every reboot and every service restart, so a relay retiring on it would revoke live emitters nightly. The sender is the INSTALLER rather than the running agent, on a true uninstall only, and it must send while the identity file it authenticates with still exists — which also bounds the cases it can cover: a machine that is offline when the software is removed leaves its record behind, and that record is the account holder's to delete. A sender MUST complete the removal whether or not the frame is delivered; an uninstall a network fault could block is a worse failure than a stale row. Additive under §10: `v` stays 2, and a relay that ignores the reason simply files it as it always did. |
| 2 | 2026-08-29 | **A coding session on the machine, started from anywhere.** One new capability, `session`, the two commands it gates — `session_start` and `session_stop`, answered by one new frame, `session_result` — and one advisory push, `workspaces`. Everything above this row moves a machine between power states or holds it in one; this is the first frame that starts WORK on it: the device launches `claude remote-control` as the machine's signed-in user, captures the environment URL from the CLI's own output, and hands it back, so the owner continues coding from the mobile app against a machine they may just have woken. **The split between the push and the command is the security arrangement**: `session_start` names only a workspace id, and the directory it resolves to arrived in `workspaces` — the account holder's own configuration, replaced whole on every push, persisted device-side, bounded (32 entries, label 64, path 512, oversize entries dropped never truncated) — so no command can aim the CLI at a path by naming one. The reply follows `rdp_enable_result`'s rule: nothing here destroys the replier, so `ok:true` means the session is RUNNING and `env_url` was read, not assembled. `hold_seconds` is required and bounded (60–86400), refused `bad_frame` outside, never defaulted — the service owns the default — and a successful start stakes the ONE keep-awake hold, replacing any standing deadline, because a remote session on a machine that dozes off mid-thought is the exact fault the hold exists for. The session is deliberately DETACHED from the device process: an agent update must not kill a conversation, so the device persists the session, re-adopts a survivor at startup by checking the actual process, and buries a dead one hold-and-all. One session per machine; stop kills the process TREE, is idempotent, and releases the hold. Six new codes on `session_result` only — `unknown_workspace`, `already_running`, `no_user_session`, `not_trusted`, `version_old`, `session_failed` (with `detail`: the CLI's own line) — each separate because each names a different mover, and directory trust stays the person's to grant: the device never answers the CLI's trust prompt, only remote control's own consent. `status_result` gains a `session` block, present exactly while one runs — the `awake_until` oracle one member over. Additive throughout: `v` stays 2. |
| 2 | 2026-08-29 | **Holding a machine awake, for as long as somebody said.** One new capability, `awake`, and the two commands it gates — `hold_awake` and `release_awake` — answered by one new frame, `awake_result`. Everything above this row changes which power state a machine is IN; this holds it in the one it has, for the download, the render or the remote session that must not die under its user because the idle timer ran out. The reply follows `rdp_enable_result`'s rule, not `power_result`'s: nothing here destroys the replier, so `ok:true` means the hold is SET and `until` is the deadline the device actually armed — read back, never recomputed on the caller's clock. `seconds` is required and bounded (60–86400 inclusive), refused `bad_frame` outside, never clamped: a device that silently shortened a week to a day would leave an overnight job dead on a machine somebody was told would stay up. A new hold REPLACES the standing one — that is the extend mechanism, one deadline at a time and always the most recent — and release is idempotent, because "may sleep now" is not a request that can fail by already being true. The hold restrains the IDLE timers only: a lid, a power button or a commanded `power` sleep wins immediately, and the display is never kept lit. The bound is enforced device-side in two layers — a timer that survives reconnects and re-arms the REMAINDER across a restart, and an OS state that dies with the process by construction — so every failure mode falls toward sleep, never toward a machine pinned awake by a promise nobody is keeping. `status_result` gains `awake_until`, present exactly while a hold stands: the honest oracle, since a reply's `until` can be stale the moment a later hold replaces it. Additive throughout: `v` stays 2. |
| 2 | 2026-08-21 | **Hard power, from beside the machine.** One new capability, `plug`, and the three frame pairs it gates — `plug_scan`/`plug_scan_result`, `plug_set`/`plug_result`, `plug_status`/`plug_status_result` — plus two error codes, `plug_unreachable` and `plug_unsupported`. Everything above this row moves a machine's own switches; this is the rung below all of it, for the machine whose kernel is hung and whose adapter never armed: a smart plug on the same segment cuts and restores the AC, driven by the device over plain local HTTP (Shelly Gen1 REST and Gen2+ JSON-RPC), with no vendor cloud and no internet route to the plug at all. **The reply is the protocol's one deliberate inversion of `power`'s rule**: `power_result` is sent before the action because the action destroys the replier, but a plug's actor stands beside the machine, not behind it, so `plug_result` arrives AFTER the work and its `state` is read back, never assumed — Gen2's `Switch.Set` answers the PREVIOUS state, which is exactly the trap the confirming read exists to step over. `cycle`'s `off_ms` has a floor because a PSU's hold-up capacitors can ride out a short cut, and a ceiling because an unbounded dwell holds a machine dark on one frame's say-so; a device that has cut power retries the restore on a short budget before admitting failure, and completes it even when the relay connection has died under the command — past the cut, giving up is not an error report but a machine left off at the wall. Identity is the plug's MAC with the IP a hint: every set re-confirms who answers at the address before driving it, because DHCP reassigns leases to appliances that must not lose power for it. The target address MUST be on the device's own subnet, refused `bad_frame` before any socket opens — the driver is an unauthenticated HTTP client, and this rule is what keeps a compromised relay from aiming it. Additive throughout: `v` stays 2. |
| 2 | 2026-08-15 | **Deliberate silence, announced.** One new optional device→relay frame, `bye` (`reason`: `suspend`, `shutdown` or `stop`), fire-and-forget with no reply and no capability — capabilities gate relay→device commands, and nothing here invites one. A software emitter runs on a machine whose whole reason for carrying it is to be asleep most of the time, and a relay watching for silence cannot otherwise tell that ordinary night from a crash: the frame is the difference, sent in the milliseconds the OS grants between "the system is suspending" and the freeze. The specification deliberately bounds what a relay may do with it — set expectations, nothing more — because the claim is cheap to make and impossible to verify; and it deliberately notes that a dongle never sends it, because firmware cannot see a power cut coming, which is exactly why absence-of-`bye` stays meaningful. A relay treats the announcement as spent on the device's next completed authentication. Additive under §10: `v` stays 2, old relays ignore it. |
| 2 | 2026-08-11 | **Switching Remote Desktop on.** One new capability, `rdp`, and the frame pair it gates — `rdp_enable` and `rdp_enable_result`. A device that runs *on* a machine can already tell a service that the machine's Remote Desktop is switched off; this is the button beside that sentence, and the alternative it replaces is talking somebody through an elevated registry edit on a machine they cannot see, from a phone. **It is a frame of its own rather than a fourth `power` action, and the reason is the reply.** `power_result` is an acceptance sent BEFORE the action, because the action destroys the process that would otherwise send it — that is the strongest claim available there. Nothing about enabling a listener destroys anything, so `rdp_enable_result` is sent AFTER the work and `ok:true` means the change is made. It has to: "Remote Desktop is on" is a sentence somebody acts on by opening a client against a machine they cannot see, and one frame type cannot carry two opposite meanings for a receiver to tell apart. The reply also carries **`step`** — `policy`, `nla` or `firewall`, which of the three settings stopped it — and **`note`**, the tool's or policy's own sentence. `step` exists for one row of its own table: a `firewall` stop leaves Remote Desktop switched ON behind a firewall that still drops it, which from a client is indistinguishable from a machine that is switched off, and a caller that flattened the three into "it failed" would send somebody to diagnose a dead machine that is in fact listening. **The command takes no parameters, and that is a security property**: network-level authentication MUST be required and MUST be set before connections are admitted (the reverse order leaves a listener that establishes a session before authenticating, created by a button in somebody's product), and nothing beyond the local network may be opened — private and domain firewall profiles only, never public, no router, no UPnP, no port forward. Those rules bind any implementation of this verb, because a capability string is all a caller has to go on: a device that would do something less safe under this name should implement a different frame and let the difference be visible. `rdp` is separate from `power` because the two differ in availability rather than in privilege — our agent implements this on Windows alone — and §4's rule then keeps the command off every other socket, instead of leaving a Linux agent to silently ignore a frame whose caller waits out a timeout. Additive throughout: `v` stays 2. |
| 2 | 2026-08-10 | **Token adoption.** Two optional fields on `adopt` — `enrol_token` and `host` — one optional field on `adopt_ack` — `machine` — and three `adopt_ack`-only error codes: `bad_token`, `not_entitled`, `device_limit`. The email path binds one machine per typed address, which is the right shape for a person and the wrong one for a fleet: twenty installs mean twenty addresses typed and twenty invitations answered. An enrolment token is the account holder's own consent made portable — minted at the service, carried by an installer flag, presented in the frame the device already sends — so a fleet binds with nobody at a desk. A frame carrying both a token and an email is a token frame, because the token names an account precisely and the email would be a guess beside it. `host` is advisory display naming, untrusted like every name in §4; `machine` reports what the service did about saving the host as a wakeable machine (`created`/`exists`/`quota`/`none`), advisory too — the device's part ended at `bound`. The refusal codes are deliberately unhelpful to a probe: `bad_token` is one answer for unknown, revoked and malformed alike, because the presenter is unauthenticated and "valid but revoked" is a fact about somebody's account that a stranger should not be able to enumerate. Everything rides §10's unknown-field rule: a relay without accounts ignores the new fields and answers `adopt` exactly as it always did, and a device offered none of this behaves exactly as before. Additive throughout; `v` stays 2. |
| 2 | 2026-08-08 | **The other half of the power button.** One new capability, `power`, and the frames it gates — `power` and `power_result` — plus three additive fields and one push frame. Every wake in this protocol's history could turn a machine on and nothing could turn one off, which is not a gap in the feature list so much as a gap in the idea: a switch with one position. A device that runs *on* a machine can close it, and the whole of the change is about making that safe rather than making it possible. **`power_result` is specified to be sent before the action runs**, because the action destroys the process that would otherwise send it — so `ok:true` means accepted, the connection dropping is the confirmation, and no implementation can honestly do better. **`hello.macs`** lets a service tell which of an account's machines a software emitter is running on, fenced by a rule that a relay MUST NOT act on it before the handshake completes: the field turns a pre-authentication claim into a power command's destination, which is a different order of consequence from the `fw` string beside it. **`status_result.machine`** carries `wake_from_off`, and it exists because shutting a machine down can make it unwakeable — wake-from-S5 is often disabled in firmware, and Windows Fast Startup turns a shutdown into a hybrid hibernate most adapters will not wake from — so a caller that offers the action without reading the field is offering to strand somebody. Its `unknown` is a first-class answer for the systems whose tools will not say. **`hello_ack.features`** and the **`features`** push tell a device which of its capabilities the service will currently act on, explicitly advisory: a device that enforced a list it cannot verify would be applying somebody else's policy to a machine its own operator controls. One new error code, **`no_privilege`**, separated from `internal` because it is the only failure here whose remedy is something the reader can do. `power` is deliberately one capability rather than one per action — the same privilege exercised three ways — and there is deliberately no way to power down a machine other than the device's own host. Additive throughout: `v` stays 2, and §10's rule that unknown `t` values and unknown fields are ignored is what makes that true. |
| **2** | 2026-08-05 | **The device stops holding a list of the machines it can wake.** The first breaking change, and the whole of it: `config_push` and `config_ack` are **removed from the protocol**, `hello` and `status_result` no longer carry `targets`, the `config` capability is gone, and **`mac` is now required on `wake` and `probe`** — a frame without one is answered `bad_frame`, which §6 already defined as a missing required field. The device stored up to eight addresses and consulted them in exactly one case: a `wake` that named none, where it fell back to the first entry. Every caller — dashboard, API, setup page — already knew the MAC it meant, so the fallback was reachable only by a caller that had thrown that knowledge away, and the fix is for the caller to resolve it before the frame leaves. What the list cost was not the eight entries: it was `config_push` on every dashboard edit, the reconciliation that repaired a push a dongle missed while unplugged, the "which eight get sent" subset logic, a config-format field and a flash write per change — and a dongle carrying the names and addresses of the machines in somebody's house, which matters the day one is stolen, resold or returned. **Removing it also removes the one frame in which a relay writes to a device's persistent configuration**, so the rule in §11 that a relay cannot reconfigure a device is now a property of the frame set rather than a promise the firmware keeps. Two error codes retire with it: `no_target` described a state that can no longer exist, and `too_many` had exactly one producer. The subprotocol token stays `roosterwake.v1` — §1 and §10 say why a major bump does not move it. **§2's wakeable-address rule moved with the MAC**: a device used to apply it where a target was stored, and that path is gone, so it is now applied where the address arrives — a `wake` or `probe` naming a group, broadcast or all-zero address is answered `bad_mac` instead of being sent and reported as a success nothing came of. `firmware/docs/config-format.md` goes to **format version 2** in the same change; the target block is deleted rather than reserved and images of the previous version are not migrated. |
| 1 | 2026-08-03 | **Asking a device who else is on its segment.** One new capability, `scan`, and the frame pair it gates — `scan` and `scan_result`. Adding a target to a device meant reading a MAC address off the machine to be woken and typing it in, which is the least popular thing this product asks of anyone; the device is already on that segment and can go and ask. The capability is separate from `probe` even though both resolve addresses by ARP, because `probe` watches one address the caller already knows and `scan` enumerates ones it does not — a device may reasonably implement either without the other. `scan_result` is the first frame in the protocol whose natural size can reach §1's 2048-byte ceiling, so it is specified to drop hosts and set `truncated` rather than to grow, and to drop unnamed hosts first: the list exists to find one machine, and a host that answered a name query is likelier to be it. Names are carried but explicitly untrusted — they come from an unauthenticated peer on the local network — and §4 forbids matching anything against them. |
| 1 | 2026-07-31 | **Firmware updates over the relay connection.** Four new frames — `ota_offer`, `ota_accept`, `ota_reject`, `ota_result` — and the one exception to §1's "frames are text": the payload of an update the device has agreed to receive arrives as unfragmented binary frames. There is no second connection because there is no room for one; a TLS session costs 44 KB of a 64 KB heap on the reference device, so an image either shares this socket or does not arrive. The offer carries the image's signed header and **nothing else**, which is the whole of the security argument: board, length, version and payload digest are all inside the signature, so there is no unsigned restatement of them for a relay to lie in. A device with two slots writes the inactive one and restarts; the update proves itself by reconnecting, and a failure announces itself by the previous version reappearing rather than by silence. Binary frames outside a transfer close the connection with `1008`. |
| 1 | 2026-07-29 | Initial specification. |
| 1 | 2026-07-30 | **Enrolment and adoption.** Three new frames — `enrol`, `adopt`, `adopt_ack` — and the §3.4 rules a relay applies to the first. Until now a relay could only learn a token out of band, which meant a device nobody had registered in advance could never reach a hosted service at all: no path existed from a board somebody flashed themselves to a relay that would speak to it. `enrol` transmits the token exactly once, on first contact, and §3.1 now sets out why that exception is defensible and the two rules — a validated certificate, and the compiled-in relay URL — that fence it. §3.4's four-row table is the whole of the security argument: refuse only where the id is already owned, replace freely where it is not, so that the protection cannot itself become a way to lock people out of boards they hold. `adopt` carries an account address off a captive portal that has no route to the internet, which is the only moment in setup where the person's identity can be captured. §11 restates how a relay comes to hold a token, and records that possession of the hardware is treated as the ownership claim. |
| 1 | 2026-07-30 | Two rules the specification relied on but never stated, both found by building a surface on top of it rather than by reading it. **§2 now defines a wakeable address** — the relay had been accepting multicast and broadcast MACs that the firmware refuses, so a target saved in the dashboard was one the device silently declined to wake; the §5 example was itself a multicast address and is corrected. **§11 now says how a relay comes to hold a token**: out of band at provisioning time, in all cases, and explains why there is deliberately no enrolment frame — a device presenting a weaker credential to be issued a token would make that credential the real secret and would put it on the wire this protocol keeps tokens off. Neither change alters a frame. |
| 1 | 2026-07-29 | Clarifications from the second implementation (the hosted relay, on Cloudflare Durable Objects). Three more gaps, all found by deploying rather than by reading. **§1 and §3.3 contradicted each other on oversized frames** — §1 said close `1009`, §3.3 listed "oversized" among malformed-`hello` cases answered `bad_frame` + `1008`. §1 wins: the size check precedes any parse, and a receiver cannot report a parse result for bytes it declined to read. **`4002` must not be sent until the proof verifies** — closing as soon as a revoked `device_id` is recognised makes the close code an oracle distinguishing "known but revoked" from "never known", undoing §3.3. **§9 now says relays should not arm a dedicated liveness timer**: a 90-second alarm on a hibernating object wakes it 960 times a day to observe that nothing happened, costing more than the heartbeats §9 exists to make free. Detecting a stale connection cheaply beats detecting it promptly. |
| 1 | 2026-07-29 | Clarifications from the first implementation (`relay-reference`). Building against the spec surfaced nine gaps, all closed here. No frame shape changed; two limits narrowed, and one example was wrong. **`sent` is now defined as `ifaces.length × repeat`** and the §4 example corrected from 24 to 12 — the original figure was not derivable from any other field. **Frame size is now a symmetric 2048 bytes**; the device→relay bound was 8192, which no conforming frame approaches. Added close code **`4003`** (idle timeout), which `1008` could not represent without colliding with auth failure and corrupting the §8 backoff-reset rule. Added the **`config`** capability, without which §4's "MUST NOT send a command whose capability the device did not advertise" was unenforceable for `config_push`. **Removed the `log` capability** — no frame could enable it, so declaring it told a relay nothing actionable. Specified the relay's behaviour when a client omits the subprotocol, the response to a malformed `hello`, and `ok`/`err` on `probe_result` (a `probe` with a bad MAC previously had nowhere to report it). Clarified that rate limiting is per `device_id`, and that the unknown-device comparison must run before any provisioned check. |
