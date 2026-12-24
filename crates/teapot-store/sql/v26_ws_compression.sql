-- bn-3s5la: how a WebSocket message was compressed on the wire
-- (`permessage-deflate`) and how many payload bytes it had there. The payload
-- columns hold the inflated message, except for `compressed`, a message that
-- could not be read. NULL in a row stored before this version: not known.
ALTER TABLE ws_messages ADD COLUMN compression TEXT
    CHECK (compression IS NULL OR compression IN ('none', 'inflated', 'compressed'));
ALTER TABLE ws_messages ADD COLUMN wire_len INTEGER
    CHECK (wire_len IS NULL OR wire_len >= 0);
