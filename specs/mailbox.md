# Rediscovery and offline delivery

The experiment starts with two already-paired devices and two previously selected custody peers. It tests rediscovery of a known device. It does not discover arbitrary users, choose a globally trusted directory or perform unattended mobile wakeup.

## Local state

[recover.mjs](../src/recover.mjs) stores a versioned record in IndexedDB under a name that includes mode and endpoint. The record uses AES-GCM, a fresh IV and mode-specific associated data. A transaction compares the stored version before persisting the next state. Test keys and encrypted state share a browser profile. This protects against concurrent writes but cannot prevent an administrator restoring the whole profile.

The group handle comes from the digest of `["mail-v1", mode, orderedPins]`. Each item is `["item", mode, group, sender, sequence, previousDigest, randomValue]`. The lab alternates senders. A receipt covers `["delivered", group, recipient, sequence, itemDigest]`. Private item bodies are MLS-encrypted. Receipt and timing metadata remain observable. There is no guarantee of anonymous communication.

## State transitions

1. Persist the pending packet before sending. If a save fails, stop the client and restore it from the saved record. A missing mailbox leaves the packet queued. Send the same packet again after restart. A storage acknowledgment does not mean the recipient has read it.
2. The recipient checks the issuer and history, then saves the new state, packet digest, signed receipt and cleanup intent together. On retransmission, require the same digest and reuse the saved receipt. Never apply the same MLS item twice.
3. Deposit the receipt before removing the body. A failed write or removal leaves cleanup pending. Retry cleanup after restoring the same state. The sender verifies the receipt against its pending item before clearing the outbox. The receipt can expire after the recipient has queued a reply. When the previous body arrives again, the recipient deposits the saved receipt and keeps its own pending item.
4. A slot is the hex SHA-256 digest of `["wave-mail-v1", group, kind, sequence]`. Kinds are `body` or `receipt`. Each custody peer accepts at most 32 files and rejects payloads over 65,536 serialized bytes. The lab removes files aged at least 1,200 seconds when processing a mailbox request. This is neither guaranteed retention nor guaranteed secure deletion.
5. No surviving copy means no delivery. A permanently unreachable pair needs a reachable participant willing to store or forward the item. An unaffiliated peer has no obligation to do so.

## Reconnection

With no pending delivery or cleanup, both peers derive per-role slots from `["discovery-1", mode, group, tip, sequence, role]`. Offers and answers bind that tuple, a fresh 32-byte challenge, issuance time in milliseconds and the **serialized description as a string**. Signing a nested object previously failed when a store reordered JSON keys. The response must echo the challenge. Check both a local 45-second elapsed bound and the absolute difference from the sender's clock. Private discovery wraps the description in an MLS packet. An attempt can end with its packet still in the slot. The next reader verifies such a packet, removes it without using it and keeps waiting. A sender that finds its slot taken tries again within the same 45 seconds.

The peers consume the descriptions, probe the direct link, check its channel code and exchange signed or encrypted confirmations. The installed tests stopped both custody processes before background traffic. Only the initial lab invitation and test control used the out-of-band channel.

## AI peers

The [Rust example](../ai/wave_mail.rs) uses the 6529 AI networking library and ephemeral pinned peer identities. It negotiates `/6529/lab/wave-mail/1`. In split mode, only deposits cross the peer link. Reads and exact-match removal stay local. A mailbox does not run an AI model. Its operator can observe sizes, metadata and public content. Its failure can delay delivery. Its ability to relay an encrypted packet does not make it a group member.
