# Direct delivery across four AWS regions

Across 22 runs, the browsers verified **963,072 recipient deliveries** of 26,208 original messages. Of those deliveries, 717,984 crossed regional boundaries and 278,640 occurred after the participants in one region closed their connections. These totals combine the scheduled and autonomous experiments described separately below.

On 28 December 2026 we ran one headless Chromium browser per EC2 instance in Northern Virginia, Oregon, Frankfurt and Singapore. A full mesh requires a separate connection for every pair of participants. With 24 browsers, each sender had 23 neighbors. With 48, each had 47.

The earlier [three-peer experiment](../../specs/transport.md#three-peers) tested a different property. It needed a sender, a recipient and a third peer that could forward a message and help repair a broken link. The regional experiment asks how much traffic every participant can send directly when all participants write at once.

## Setup

We used six and then twelve Linux machines per region, divided evenly between two availability zones in each region. The second series reused the first 24 machines and added 24 more. Each machine ran an m6i.large instance with two virtual CPUs, Ubuntu 24.04 and Chromium 159.0.8154.6. Each browser had a distinct public IPv4 address. The browser processes shared a cloud provider. We did not test residential routers, cellular carriers, the installed PWA or a Desktop build in these runs.

The test controller used private management connections to load the same browser code on each machine, exchange commitments and WebRTC session descriptions, schedule work and collect results. The lab used disposable identities. The controller received no application message bodies or decryption keys. Public STUN helped the browsers discover their addresses. No TURN server, mailbox, hosted messaging API or forwarding peer carried an application message.

The [browser code](../../lab/regional.mjs) checks both endpoints of every link. Each endpoint requires connected DTLS over a nominated UDP pair, distinct advertised addresses and a selected remote address and port matching the other browser’s advertised candidate. It checks the route and both byte counters before and after every batch. It also verifies the author and contents of each message, compares each peer’s receipt with the digest of the sent batch and requires every remaining participant to agree on the resulting history.

## Workload

Each size ran five public rounds and five private rounds. Each round created new keys, connections and group state. The public groups used signed messages. Private groups used one MLS group per round with the [experimental cryptographic profile](../../specs/private.md). Each message carried a fresh random test value of 64 hex characters. The sender signed or encrypted a message once and copied it to every other active participant.

1. The [controller](../../lab/regional.cjs) scheduled up to six new neighbors per browser at a time. The browsers kept established connections open as more peers joined. They checked every route before enrollment.
2. All participants sent concurrently in four batches of one, four, eight and eight messages per author. The receivers checked messages in sender and sequence order. Each batch had to finish before the next began.
3. The controller closed the channels of all participants in one region. It selected Virginia, Oregon, Frankfurt, Singapore and Virginia in successive rounds. All remaining browsers checked that the expected connections had closed.
4. Every survivor sent two further batches of four and eight messages per author over the connections that remained open. The group retained its keys. No departed device was revoked or replaced.

An original message counts once regardless of the number of recipients. A delivery counts when one other participant verifies it. For a group of size `n` with `s` survivors, a completed round contains `21n + 12s` original messages and `21n(n−1) + 12s(s−1)` recipient deliveries. The author’s own copy is excluded.

## Results with a controller scheduling each batch

All 20 full rounds completed. The browsers established 14,040 pairwise connections across those rounds with zero link replacements. They sent 21,600 original messages and verified 777,600 recipient deliveries, of which 583,200 crossed a regional boundary. After the designated peers left, the survivors verified 187,920 of the 777,600 deliveries.

| Browsers | Mode | Links per round | Original messages | Recipient deliveries | After departure | Median connection setup | Median enrollment |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [24](24.json) | Public | 276 | 3,600 | 76,320 | 18,360 | 6.595 s | 0.519 s |
| [24](24.json) | Private | 276 | 3,600 | 76,320 | 18,360 | 6.579 s | 2.632 s |
| [48](48.json) | Public | 1,128 | 7,200 | 312,480 | 75,600 | 13.496 s | 0.680 s |
| [48](48.json) | Private | 1,128 | 7,200 | 312,480 | 75,600 | 13.600 s | 3.876 s |

Each row covers five rounds. Connection setup includes the controller’s scheduling and transmission of invitations. Enrollment begins once the links qualify. It includes identity checks and agreement on the roster. In private mode it also includes MLS group creation and distribution of the signed Welcome.

A separate four-browser rehearsal on one Windows host stopped before enrollment. Four links failed the local host-candidate check even after two replacement attempts. We kept the route checks intact. The AWS runs used the existing cross-network check, which matches a different candidate type. The same-host failure remains a separate limitation.

### Time to finish a concurrent batch

Each browser started its timer after comparing the batch identifier with every active neighbor. The timer included creating its own messages, transmitting them, verifying every other author’s messages, receiving all matching receipts and computing the next history digest. It stopped before the final comparison of digests. The clocks ran locally. One sample describes one browser, and samples from the same batch share network conditions.

| Browsers | Mode | One message per author, p95 | Eight per author, median | Eight per author, p95 | Eight per author, maximum | Median bytes sent per browser for eight |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 24 | Public | 231 ms | 185 ms | 238 ms | 246 ms | 56,770 |
| 24 | Private | 1,165 ms | 2,396 ms | 3,503 ms | 3,635 ms | 4,314,328 |
| 48 | Public | 235 ms | 231 ms | 257 ms | 263 ms | 115,946 |
| 48 | Private | 1,170 ms | 3,058 ms | 3,556 ms | 3,970 ms | 8,818,374 |

The table uses the full groups before departure. At 48 peers an eight-message burst involved 384 original messages and 18,048 recipient deliveries. The byte counts sum the change in the selected candidate pairs’ send counters across the batch, including coordination and receipt frames. They exclude connection setup and enrollment. They are neither a measure of plaintext size nor a cloud billing estimate.

Doubling the group from 24 to 48 roughly doubled the median bytes each participant sent. At 48 participants the private batch used about 76 times the bytes of the public batch. The experiment measured the complete implementations, including their encoding and framing. It did not isolate how much of the difference came from each component.

After the group shrank from 48 to 36, p95 for an eight-message batch was 249 ms public and 3,523 ms private. A public observation in round three took 1,509 ms. The record does not establish why it took longer.

## Delivery without controller scheduling

In a [separate run](autonomous.json), we started a fresh group of 48 in each mode. After enrollment, the controller made one call to each browser. That call supplied only a flag indicating whether that particular browser should disconnect. The browsers then ran the entire sequence locally. Management connections stayed open for observation. No subsequent controller instruction advanced a batch or told the survivors who had left.

After the fourth batch the twelve Virginia participants closed their connections, including the browser that created the private group. Five seconds after finishing that batch, each remaining browser checked which of its own channels had closed. All 36 independently identified the same twelve departures. They compared the resulting active set as part of the next batch identifier and continued for six batches of alternating widths four and eight.

| Mode | Original messages | Recipient deliveries | Deliveries after departure |
| --- | ---: | ---: | ---: |
| Public | 2,304 | 92,736 | 45,360 |
| Private | 2,304 | 92,736 | 45,360 |

In both cases the survivors agreed on the final history. This demonstrates continued delivery after orderly channel closure between batches. Every browser knew when to check for departures. A silent network partition, conflicting views of membership, removal of a compromised device and recovery of a returning member require separate experiments.

## What limits the group size

A group of 48 maintained 1,128 links. A group of 300 would require 44,850 links if every pair connected directly. Each author would need to upload 299 copies. The next useful comparison is a group in which each participant maintains a small number of direct neighbors and forwards authenticated packets for others. That comparison should measure delay, duplicate traffic and the ability to continue after the busiest peers leave, alongside the upload cost for each author.

## Reproducing the measurements

The [summary](summary.json) contains the hashes of the compact records and statistics for each workload. The [audit](../../scripts/regional-audit.mjs) checks the source hashes, phase order, participant sets, connection counts, receipts, positive byte deltas and common history digests. It recomputes nearest-rank percentiles. The [negative controls](../../tests/regional.test.mjs) alter the records to check that incomplete or inconsistent observations fail.

The controller wrote a JSON record after every phase. The compact versions contain the same observations and the digest of the original formatted JSON. Each row gives the sender index, final batch digest, elapsed milliseconds, acknowledgement times in ascending recipient order excluding the sender, transmitted and received byte deltas and the number of inbound messages verified. The index modulo four selects Virginia, Oregon, Frankfurt or Singapore in that order. Machine identifiers, network addresses, session descriptions, authentication material and application messages are excluded.

The first two controllers are preserved in [the 24-browser revision](https://github.com/6529-Collections/6529-p2p/tree/7541df3b5e9a99798a7e45488ff2f842bde124cc/lab) and [the 48-browser revision](https://github.com/6529-Collections/6529-p2p/tree/771f86ef91ef143929762f2547cd9a32ef2d28a5/lab). Only the participant limit changed between these revisions. The current controller also supports autonomous execution.

All recorded regional and sparse runs used the same dependencies. Their [lockfile](../measured-package-lock.json) is kept unchanged for the audit, so the current one can be updated.

Run `npm run test:evidence` from the repository root to check the records offline. This verifies internal consistency. An independent observer would need access to the original machines to attest to their physical placement and the live routes.

To repeat the network experiment, provision one isolated Playwright browser server per machine at the version pinned in the lockfile. Bind each driver to loopback and expose it to the controller only through an authenticated private tunnel. Arrange the endpoints in repeating region order. Pass a JSON array of distinct loopback WebSocket endpoints to standard input through a private pipe. The controller expects each endpoint to have a random 56-character lowercase hexadecimal path. Keep the endpoints out of command lines and logs. Start each run with a new output path.

```sh
REGIONAL_RUN=1 node lab/regional.cjs regional-24.json 5 both 24
REGIONAL_RUN=1 node lab/regional.cjs regional-48.json 5 both 48
REGIONAL_RUN=1 node lab/regional.cjs autonomous.json 1 both 48 1 --autonomous
```

Cloud provisioning and teardown are the operator’s responsibility. Use automatic termination deadlines, encrypted temporary storage, no public driver listener and an unprivileged browser account without access to instance metadata. The remote test needs outbound UDP connectivity to the STUN service and the participating browsers. The [protocol description](../../specs/transport.md#concurrent-senders-in-a-full-mesh) specifies the checks performed inside each browser.
