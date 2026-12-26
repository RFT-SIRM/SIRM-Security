# Real-Time Media Integration Profile

## Purpose

This document defines the integration boundary for future real-time video/audio support. It does not claim that SIRM-Security currently implements WebRTC, RTP, SFrame, SRTP, DTLS, MLS, a signaling server, or a media gateway.

## Protocol selection

| Requirement | Protocol layer | Standard |
|---|---|---|
| End-to-end encryption of encoded media frames/packets | SFrame | RFC 9605 |
| RTP packet confidentiality, integrity, and replay protection | SRTP with AES-256-GCM | RFC 7714 |
| RTP media transport | RTP | RFC 3550 |
| Secure media transport setup | DTLS-SRTP where appropriate | RFC 5764 plus selected profile |
| PQ/T hybrid key establishment for TLS 1.3 transport | SecP384r1MLKEM1024 where supported | RFC 10024 |
| Group membership and evolving group secrets | MLS | RFC 9420 |

These layers are not interchangeable. TLS protects a transport connection; it does not automatically provide end-to-end media encryption through a media server. SFrame protects media at the frame/packet layer and requires an external key-management system. SRTP protects RTP packets but does not define the entire application identity or group-membership model.

## Key-management requirements for SFrame

- Each independent media sender must have a distinct SFrame key for its media encryption context, consistent with RFC 9605's nonce-uniqueness requirement.
- Sender key identifiers, counters, and key lifetime must be managed by the selected key-management system.
- Media keys must never be reused with overlapping nonce/counter spaces.
- Key rotation must account for packets in flight, delayed packets, retransmissions, and late joiners.
- The application must authenticate the sender and bind sender identity, track identity, session identity, and authorization to the trusted key-distribution process.
- The key-management integration must be reviewed as a protocol in its own right; a periodic KEM call alone is not a ratchet or forward-secrecy construction.

## Group sessions

MLS (RFC 9420) provides group epochs, authenticated membership changes, forward secrecy and post-compromise security under its protocol requirements. It is a key-establishment and group-state protocol, not a media transport. Use a conforming implementation and derive media keys through its specified exporter interface or a separately reviewed integration.

The IETF draft draft-ietf-mls-pq-ciphersuites-09, published 23 December 2026, proposes PQ and hybrid MLS cipher suites. The profile MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87 is especially aligned with the category-five SIRM-Security algorithms. It remains a draft; deployments must check the current draft, IANA assignments, implementation support, and interoperability before selecting it.

## Failure and operational requirements

A production implementation must explicitly cover:

- replay, duplicate and reordered media packets;
- packet loss, retransmission, FEC, jitter and congestion control;
- frame fragmentation and reassembly, including missing first/last fragments;
- MTU and IP fragmentation behavior;
- nonce/counter rollover and key-epoch exhaustion;
- sender restart and crash recovery without nonce reuse;
- participant add/remove, device replacement, revocation and late joins;
- keyframe recovery and media decoder resynchronization;
- metadata leakage and optional padding;
- bounded queues, backpressure, rate limiting and denial-of-service controls;
- clocks, timestamp discontinuities and stream-source authenticity.

## Explicit non-claims

This profile is a design boundary only. SIRM-Security does not currently deliver real-time media, a production WebRTC integration, an MLS-based group key service, a media relay, hardware-backed device identity, or an independently audited live video protocol.
