-- bn-gg3q (plan 9.12, notes/oob-layout.md section 16): every field the
-- out-of-band server gives about an interaction and every callback name it
-- gives for a label. Before this a poll kept the HTTP request fields only:
-- an HTTPS row lost its SNI, a DNS row its question, every row the server's
-- matching note, a handshake row its flag, and a DNS row over UDP that its
-- source is a claim.

-- The callback names a mint answer gave besides the HTTP URL (NULL when the
-- server gave none: a server with no --domain, no --https or no --dns).
ALTER TABLE oob_labels ADD COLUMN callback_host TEXT
    CHECK (callback_host IS NULL OR length(callback_host) BETWEEN 1 AND 2048);
ALTER TABLE oob_labels ADD COLUMN callback_https TEXT
    CHECK (callback_https IS NULL OR length(callback_https) BETWEEN 1 AND 2048);
ALTER TABLE oob_labels ADD COLUMN callback_dns TEXT
    CHECK (callback_dns IS NULL OR length(callback_dns) BETWEEN 1 AND 2048);

-- HTTPS: the TLS server name the client sent.
ALTER TABLE oob_interactions ADD COLUMN sni TEXT
    CHECK (sni IS NULL OR length(sni) BETWEEN 1 AND 253);
-- DNS: the question, as the server lists it (`dns_name` in master-file
-- form, `\DDD` escapes; the exact bytes are in raw).
ALTER TABLE oob_interactions ADD COLUMN dns_name TEXT
    CHECK (dns_name IS NULL OR length(dns_name) BETWEEN 1 AND 1024);
ALTER TABLE oob_interactions ADD COLUMN dns_type INTEGER
    CHECK (dns_type IS NULL OR dns_type BETWEEN 0 AND 65535);
ALTER TABLE oob_interactions ADD COLUMN dns_type_name TEXT
    CHECK (dns_type_name IS NULL OR length(dns_type_name) BETWEEN 1 AND 16);
ALTER TABLE oob_interactions ADD COLUMN dns_class INTEGER
    CHECK (dns_class IS NULL OR dns_class BETWEEN 0 AND 65535);
ALTER TABLE oob_interactions ADD COLUMN dns_transport TEXT
    CHECK (dns_transport IS NULL OR dns_transport IN ('udp', 'tcp'));
-- What the server noticed while matching.
ALTER TABLE oob_interactions ADD COLUMN note TEXT
    CHECK (note IS NULL OR length(note) BETWEEN 1 AND 1024);
-- HTTPS: a handshake whose SNI carried the label and no request followed.
ALTER TABLE oob_interactions ADD COLUMN no_request INTEGER NOT NULL DEFAULT 0
    CHECK (no_request IN (0, 1));
-- HTTPS: a handshake whose SNI carried the label, followed by a request
-- whose Host carried no label the server minted.
ALTER TABLE oob_interactions ADD COLUMN request_unmatched INTEGER NOT NULL DEFAULT 0
    CHECK (request_unmatched IN (0, 1));
-- The source came over TCP; 0 for DNS over UDP, whose source address is a
-- claim anyone can forge; NULL when the server did not say (an older
-- server): unknown, not a claim (review th-1nz0xr).
ALTER TABLE oob_interactions ADD COLUMN source_verified INTEGER
    CHECK (source_verified IS NULL OR source_verified IN (0, 1));
-- The text fields the server cut to their bound (`wire::escaped`), as a
-- comma-separated list of method, target, host, sni and note; NULL when
-- none was cut (review th-3hyrce).
ALTER TABLE oob_interactions ADD COLUMN cut TEXT
    CHECK (cut IS NULL OR length(cut) BETWEEN 1 AND 64);

-- The rows copied before: HTTP and HTTPS came over TCP, so their source is
-- verified. A DNS row's transport was not kept, so its source stays a claim.
UPDATE oob_interactions SET source_verified = 1 WHERE protocol IN ('http', 'https');
UPDATE oob_interactions SET source_verified = 0 WHERE protocol = 'dns';
-- An HTTPS row with no method and no bytes was a handshake with no request
-- (bn-qmt1): no request on the wire has an empty method.
UPDATE oob_interactions SET no_request = 1
    WHERE protocol = 'https' AND method = '' AND length(raw) = 0;
