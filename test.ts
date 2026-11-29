const net = require("node:net");
const crypto = require("node:crypto");

const PORT = 3000;
const MAX_MESSAGE_SIZE = 1024 * 1024; // 1 MB

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// TCP server (no HTTP module)
const server = net.createServer((socket) => {
    console.log("TCP client connected:", socket.remoteAddress);

    let mode = "handshake";
    let buffer = Buffer.alloc(0);

    // Fragmentation state
    let fragmentedOpcode = null;
    let fragments = [];
    let fragmentSize = 0;

    let closing = false;

    // ─────────────────────────────────────────
    // Send a WebSocket frame (server -> client)
    // Server frames are NOT masked.
    // ─────────────────────────────────────────

    function encodeFrame(payload, opcode = 0x1) {
        if (!Buffer.isBuffer(payload)) {
            payload = Buffer.from(payload);
        }

        const length = payload.length;
        let header;

        if (length < 126) {
            header = Buffer.alloc(2);
            header[1] = length;
        } else if (length <= 65535) {
            header = Buffer.alloc(4);
            header[1] = 126;
            header.writeUInt16BE(length, 2);
        } else {
            header = Buffer.alloc(10);
            header[1] = 127;
            header.writeBigUInt64BE(BigInt(length), 2);
        }

        header[0] = 0x80 | opcode; // FIN + opcode

        return Buffer.concat([header, payload]);
    }

    function sendMessage(message, opcode = 0x1) {
        if (!socket.destroyed) {
            socket.write(encodeFrame(message, opcode));
        }
    }

    // ─────────────────────────────────────────
    // Perform HTTP -> WebSocket handshake
    // ─────────────────────────────────────────

    function performHandshake() {
        const headerEnd = buffer.indexOf("\r\n\r\n");

        // HTTP headers are not fully received yet.
        if (headerEnd === -1) {
            if (buffer.length > 16 * 1024) {
                socket.end("HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            }
            return;
        }

        const headerBuffer = buffer.subarray(0, headerEnd);
        const remainingBytes = buffer.subarray(headerEnd + 4);

        const headersText = headerBuffer.toString("utf8");
        const lines = headersText.split("\r\n");

        const requestLine = lines.shift();
        const [method, path, httpVersion] = requestLine.split(" ");

        const headers = {};

        for (const line of lines) {
            const colonIndex = line.indexOf(":");

            if (colonIndex === -1) continue;

            const name = line.slice(0, colonIndex).trim().toLowerCase();
            const value = line.slice(colonIndex + 1).trim();

            headers[name] = value;
        }

        const key = headers["sec-websocket-key"];

        const upgrade = headers["upgrade"]?.toLowerCase();

        const connectionTokens = (headers["connection"] || "")
            .split(",")
            .map((token) => token.trim().toLowerCase());

        const validRequest =
            method === "GET" &&
            httpVersion === "HTTP/1.1" &&
            upgrade === "websocket" &&
            connectionTokens.includes("upgrade") &&
            headers["sec-websocket-version"] === "13" &&
            key;

        if (!validRequest) {
            socket.end(
                "HTTP/1.1 400 Bad Request\r\n" +
                "Connection: close\r\n" +
                "\r\n"
            );
            return;
        }

        // Validate key is base64 encoding of 16 bytes.
        const decodedKey = Buffer.from(key, "base64");

        if (decodedKey.length !== 16) {
            socket.end(
                "HTTP/1.1 400 Bad Request\r\n" +
                "Connection: close\r\n\r\n"
            );
            return;
        }

        const acceptKey = crypto
            .createHash("sha1")
            .update(key + GUID)
            .digest("base64");

        const response =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            `Sec-WebSocket-Accept: ${acceptKey}\r\n` +
            "\r\n";

        socket.write(response);

        console.log(`WebSocket handshake successful: ${path}`);

        mode = "websocket";

        // Bytes may already contain WS frames after HTTP headers.
        buffer = remainingBytes;

        processFrames();
    }

    // ─────────────────────────────────────────
    // Parse WebSocket frames
    // ─────────────────────────────────────────

    function processFrames() {
        while (mode === "websocket" && !closing && buffer.length >= 2) {
            const first = buffer[0];
            const second = buffer[1];

            const fin = (first & 0x80) !== 0;
            const rsv = first & 0x70;
            const opcode = first & 0x0f;
            const masked = (second & 0x80) !== 0;

            let payloadLength = second & 0x7f;
            let offset = 2;

            // No extensions implemented.
            if (rsv !== 0) {
                protocolError();
                return;
            }

            // Client frames MUST be masked.
            if (!masked) {
                protocolError();
                return;
            }

            // Extended payload lengths.
            if (payloadLength === 126) {
                if (buffer.length < 4) return;

                payloadLength = buffer.readUInt16BE(2);
                offset = 4;
            } else if (payloadLength === 127) {
                if (buffer.length < 10) return;

                const extendedLength = buffer.readBigUInt64BE(2);

                if (extendedLength > BigInt(MAX_MESSAGE_SIZE)) {
                    closeWithCode(1009);
                    return;
                }

                payloadLength = Number(extendedLength);
                offset = 10;
            }

            if (payloadLength > MAX_MESSAGE_SIZE) {
                closeWithCode(1009);
                return;
            }

            // Control frames must be FIN and <= 125 bytes.
            const isControl = opcode >= 0x8;

            if (isControl && (!fin || payloadLength > 125)) {
                protocolError();
                return;
            }

            // Valid opcodes.
            if (![0x0, 0x1, 0x2, 0x8, 0x9, 0xA].includes(opcode)) {
                protocolError();
                return;
            }

            // Wait for masking key.
            if (buffer.length < offset + 4) return;

            const mask = buffer.subarray(offset, offset + 4);
            offset += 4;

            // Wait for entire payload.
            if (buffer.length < offset + payloadLength) return;

            // Extract and unmask payload.
            const payload = Buffer.from(
                buffer.subarray(offset, offset + payloadLength)
            );

            for (let i = 0; i < payload.length; i++) {
                payload[i] ^= mask[i % 4];
            }

            // Remove this frame from the TCP buffer.
            buffer = buffer.subarray(offset + payloadLength);

            // ─────────────────────────────────
            // Process opcode
            // ─────────────────────────────────

            switch (opcode) {
                // TEXT
                case 0x1: {
                    if (fragmentedOpcode !== null) {
                        protocolError();
                        return;
                    }

                    if (fin) {
                        const message = payload.toString("utf8");

                        console.log("Received:", message);

                        // Echo the same message to this client.
                        sendMessage(payload, 0x1);
                    } else {
                        fragmentedOpcode = 0x1;
                        fragments = [payload];
                        fragmentSize = payload.length;
                    }

                    break;
                }

                // BINARY
                case 0x2: {
                    if (fragmentedOpcode !== null) {
                        protocolError();
                        return;
                    }

                    if (fin) {
                        console.log("Received binary message:", payload.length, "bytes");
                        sendMessage(payload, 0x2);
                    } else {
                        fragmentedOpcode = 0x2;
                        fragments = [payload];
                        fragmentSize = payload.length;
                    }

                    break;
                }

                // CONTINUATION
                case 0x0: {
                    if (fragmentedOpcode === null) {
                        protocolError();
                        return;
                    }

                    fragmentSize += payload.length;

                    if (fragmentSize > MAX_MESSAGE_SIZE) {
                        closeWithCode(1009);
                        return;
                    }

                    fragments.push(payload);

                    if (fin) {
                        const completeMessage = Buffer.concat(
                            fragments,
                            fragmentSize
                        );

                        console.log("Received fragmented message");

                        // Echo the reconstructed message.
                        sendMessage(completeMessage, fragmentedOpcode);

                        fragmentedOpcode = null;
                        fragments = [];
                        fragmentSize = 0;
                    }

                    break;
                }

                // CLOSE
                case 0x8: {
                    console.log("Client sent close frame");

                    closing = true;

                    // Echo the close frame payload.
                    socket.end(encodeFrame(payload, 0x8));
                    return;
                }

                // PING -> PONG
                case 0x9: {
                    console.log("Ping received");

                    socket.write(encodeFrame(payload, 0xA));
                    break;
                }

                // PONG
                case 0xA: {
                    console.log("Pong received");
                    break;
                }
            }
        }
    }

    function protocolError() {
        closeWithCode(1002);
    }

    function closeWithCode(code) {
        if (closing || socket.destroyed) return;

        closing = true;

        const payload = Buffer.alloc(2);
        payload.writeUInt16BE(code);

        socket.end(encodeFrame(payload, 0x8));
    }

    // ─────────────────────────────────────────
    // TCP data listener
    // ─────────────────────────────────────────

    socket.on("data", (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);

        if (mode === "handshake") {
            performHandshake();
        } else {
            processFrames();
        }
    });

    socket.on("end", () => {
        console.log("TCP client ended connection");
    });

    socket.on("close", () => {
        console.log("TCP connection closed");
    });

    socket.on("error", (err) => {
        console.error("Socket error:", err.message);
    });
});

// ─────────────────────────────────────────────
// Start TCP server
// ─────────────────────────────────────────────

server.listen(PORT, "127.0.0.1", () => {
    console.log(`Raw TCP WebSocket server running at ws://127.0.0.1:${PORT}`);
});