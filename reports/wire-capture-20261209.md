# Decrypted handshake capture (2026-12-09) — target/release/wire-capture, tcpdump on lo, tshark 4.2.2 with SSLKEYLOGFILE

> Historical capture (2026-12-09): the extension then used 0xAE57; it is now 0xFF4B (private-use range).
```
Handshake Type: Client Hello (1)
Extension: psk_key_exchange_modes (len=2)
Extension: extended_master_secret (len=0)
Extension: Unknown type 44631 (len=0)
Extension: signature_algorithms (len=6)
Extension: key_share (len=1258) Unknown (4588), x25519
Extension: ec_point_formats (len=2)
Extension: supported_groups (len=10)
Extension: server_name (len=20) name=shop.keywitness.test
Extension: status_request (len=5)
Extension: server_certificate_type (len=2)
Certificate Type: Raw Public Key (0x02)
Extension: supported_versions (len=3) TLS 1.3
Handshake Type: Server Hello (2)
Extension: key_share (len=1124) Unknown (4588)
Extension: supported_versions (len=2) TLS 1.3
Handshake Type: Encrypted Extensions (8)
Extension: server_name (len=0)
Extension: server_certificate_type (len=1)
Certificate Type: Raw Public Key (0x02)
Handshake Type: Certificate (11)
Extension: Unknown type 44631 (len=943)
Handshake Type: Certificate Verify (15)
Handshake Type: Finished (20)
Handshake Type: Finished (20)
```
44631 = 0xAE57 = keywitness_evidence. ClientHello offers it empty; the Certificate entry carries the 943-byte bundle. 0x11EC = X25519MLKEM768.
