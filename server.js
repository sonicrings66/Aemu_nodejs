/**
 * Prometheus AdHoc Server (PSP Networking Engine)
 * Handles TCP connections for PSP AdHoc matching, room management,
 * cross-region mapping, chat, and status XML logging.
 */

const net = require('net');
const fs = require('fs').promises;
const path = require('path');
const db = require('./mysql');
//require('./aemu_postoffice.js');

// --- Configuration Constants ---
const SERVER_PORT = 27312;              // TCP listening port
const SERVER_USER_MAXIMUM = 1024;        // Max concurrent connection limit
const SERVER_USER_TIMEOUT = 15;          // Timeout duration in seconds for inactive users
const SERVER_STATUS_XMLOUT = path.join(__dirname, 'www', 'status.xml');     // Output path for live status
const SERVER_STATUS_TMP = path.join(__dirname, 'www', 'status.xml.tmp');   // Temp path for atomic file writes
const SERVER_SHUTDOWN_MESSAGE = "PROMETHEUS HUB IS SHUTTING DOWN!";

// --- Opcodes ---
// Numeric identifiers defining packet command types sent between client and server
const OPCODES = {
    PING: 0,
    LOGIN: 1,
    CONNECT: 2,
    DISCONNECT: 3,
    SCAN: 4,
    SCAN_COMPLETE: 5,
    CONNECT_BSSID: 6,
    CHAT: 7
};

// --- Packet Structures & Sizes ---
// Constants defining data block lengths used in standard PSP AdhocCTL protocols
const PRODUCT_CODE_LENGTH = 9;
const ADHOCCTL_GROUPNAME_LEN = 8;
const ADHOCCTL_NICKNAME_LEN = 128;
const ETHER_ADDR_LEN = 6; // MAC Address length in bytes

// Expected exact byte sizes for incoming and outgoing binary packets
const SIZES = {
    LOGIN_PACKET: 1 + ETHER_ADDR_LEN + ADHOCCTL_NICKNAME_LEN + PRODUCT_CODE_LENGTH, // 144 bytes
    CONNECT_C2S_PACKET: 1 + ADHOCCTL_GROUPNAME_LEN,                                 // 9 bytes
    CHAT_C2S_PACKET: 1 + 64,                                                        // 65 bytes
    CONNECT_S2C_PACKET: 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN + 4,             // 139 bytes
    DISCONNECT_S2C_PACKET: 1 + 4,                                                   // 5 bytes
    SCAN_S2C_PACKET: 1 + ADHOCCTL_GROUPNAME_LEN + ETHER_ADDR_LEN,                   // 15 bytes
    CONNECT_BSSID_S2C_PACKET: 1 + ETHER_ADDR_LEN,                                   // 7 bytes
    CHAT_S2C_PACKET: (1 + 64) + ADHOCCTL_NICKNAME_LEN                               // 193 bytes
};

// --- InMemory Database ---
let activeUsers = new Set(); // Stores all connected user objects
let games = new Map();       // Maps productCode -> Game Object containing player count & active groups

// Local caches loaded from MySQL to reduce DB query load during runtime
const databaseCache = {
    crosslinks: new Map(), // Maps game regions/code aliases (id_from -> id_to)
    productids: new Map()  // Maps product IDs to display names (id -> display_name)
};

// Maps raw game codes to cross-region group identifiers
const groupnamemap = new Map([
    ['ULES0064', 'CODRTV'],
    ['ULUS1021', 'CODRTV']
]);

// Maximum capacity limits per lobby group type
const groupsize = new Map([
    ['CODRTV', 24]
]);

let isUpdatingXml = false; // Mutex flag to prevent simultaneous XML write operations

// --- Helper Functions ---

/**
 * Escapes special characters in string inputs to generate safe XML output.
 * @param {string} str - Raw input text
 * @returns {string} XML-safe string
 */
function escapeXml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;');
}

/**
 * Safely transmits a binary Buffer to a user socket, handling errors by logging out the user.
 * @param {Object} user - Target user state object
 * @param {Buffer} buffer - Packet payload to send
 */
function safeWrite(user, buffer) {
    if (user.socket && !user.socket.destroyed && user.socket.writable) {
        user.socket.write(buffer, (err) => {
            if (err) logoutUser(user);
        });
    }
}

/**
 * Asynchronously generates an updated XML file tracking all active games, room groups, and online players.
 * Uses atomic writing (writes to a temporary file first, then renames it) to prevent XML read corruption.
 */
async function updateStatusLog() {
    if (isUpdatingXml) return;
    isUpdatingXml = true;

    try {
        const dir = path.dirname(SERVER_STATUS_XMLOUT);
        await fs.mkdir(dir, { recursive: true });

        let xml = `<?xml version="1.0" encoding="UTF-8"?>\n`;
        xml += `<?xml-stylesheet type="text/xsl" href="status.xsl"?>\n`;
        xml += `<prometheus usercount="${activeUsers.size}">\n`;

        for (const [productCode, game] of games.entries()) {
            const displayName = escapeXml(databaseCache.productids.get(productCode) || productCode);
            xml += `\t<game name="${displayName}" usercount="${game.playercount}">\n`;

            let activeCount = 0;
            for (const [groupName, group] of game.groups.entries()) {
                const escapedGroupName = escapeXml(groupName);
                xml += `\t\t<group name="${escapedGroupName}" usercount="${group.playercount}">\n`;

                for (const u of group.players) {
                    xml += `\t\t\t<user>${escapeXml(u.name)}</user>\n`;
                }
                xml += `\t\t</group>\n`;
                activeCount += group.playercount;
            }

            if (game.playercount > activeCount) {
                xml += `\t\t<group name="Groupless" usercount="${game.playercount - activeCount}" />\n`;
            }

            xml += `\t</game>\n`;
        }

        xml += `</prometheus>`;
        
        // Write to temp file first, then atomically rename to final path
        await fs.writeFile(SERVER_STATUS_TMP, xml, 'utf8');
        await fs.rename(SERVER_STATUS_TMP, SERVER_STATUS_XMLOUT);
    } catch (err) {
        console.error('[XML Error] Failed to update status log:', err.message);
    } finally {
        isUpdatingXml = false;
    }
}

/**
 * Resolves crosslinks and adds unknown product IDs to both local cache and MySQL database.
 * @param {string} productCode - Raw product code sent by client
 * @returns {string} Final mapped product code
 */
function gameProductOverride(productCode) {
    // Check if this product code should map to another (e.g., cross-region support)
    if (databaseCache.crosslinks.has(productCode)) {
        const crosslink = databaseCache.crosslinks.get(productCode);
        console.log(`[Crosslink] Mapped ${productCode} to ${crosslink}.`);
        return crosslink;
    }
    
    // If unknown, cache it and insert into MySQL asynchronously
    if (!databaseCache.productids.has(productCode)) {
        console.log(`[New Product] Unknown ID ${productCode} added to database.`);
        databaseCache.productids.set(productCode, productCode);

        // Non-blocking database insertion
        db.execute('INSERT IGNORE INTO psp_games (game_id) VALUES (?)', [productCode])
            .catch(err => console.error('[DB Error] Auto-insert failed:', err.message));
    }
    return productCode;
}

/**
 * Handles cross-region group indexing to distribute players across multiple room sub-buckets when lobbies fill up.
 * @param {string} groupName - Target base group/room name
 * @param {Object} game - Active game instance
 * @param {Object} user - User requesting group allocation
 * @returns {string} Indexed target group name (e.g., "CODRTV00")
 */
function crossregion(groupName, game, user) {
    // Return existing room name if user is already inside one of the matching buckets
    for (const [existingGroupName, group] of game.groups.entries()) {
        if (existingGroupName.startsWith(groupName) && group.players.has(user)) {
            return existingGroupName;
        }
    }

    let bucketIndex = 0;
    const maxCapacity = groupsize.get(groupName) || 24;

    // Find first available room index under capacity limits
    while (true) {
        const paddedIndex = `${groupName}${String(bucketIndex).padStart(2, '0')}`;
        const group = game.groups.get(paddedIndex);

        if (!group) {
            return paddedIndex;
        } else if (group.playercount < maxCapacity) {
            return paddedIndex;
        }

        bucketIndex++;
    }
}

// --- Server & Connection Matrix ---

/**
 * Main TCP Server Instance.
 * Accepts incoming socket connections, constructs the User session object, and registers data listeners.
 */
const server = net.createServer((socket) => {
    socket.setNoDelay(true);
    // Refuse connections when maximum server capacity is reached
    if (activeUsers.size >= SERVER_USER_MAXIMUM) {
        console.log(`[Rejected] Connection dropped (Server full).`);
        socket.destroy();
        return;
    }

    // Extract raw remote IP address into IPv4 format and Big-Endian integer representation
    const ipString = socket.remoteAddress ? socket.remoteAddress.replace(/^.*:/, '') : '0.0.0.0';
    const ipParts = ipString.split('.').map(Number);
    const ipBuf = Buffer.alloc(4);
    
    if (ipParts.length === 4) {
        ipParts.forEach((part, idx) => ipBuf.writeUInt8(part, idx));
    }
    const rawIp = ipBuf.readUInt32BE(0);

    // Initial state object for connected client
    const user = {
        socket,
        ip: rawIp,
        ipString: ipParts.length === 4 ? ipString : '0.0.0.0',
        mac: null,
        macString: '',
        name: '',
        gameCode: null,
        groupName: null,
        lastRecv: Date.now(),
        rxBuffer: Buffer.alloc(0), // Accumulation buffer for partial socket data streams
        state: 'WAITING'           // States: 'WAITING' -> 'LOGGED_IN'
    };

    activeUsers.add(user);
    console.log(`[Connect] New client connected from ${user.ipString}.`);
    updateStatusLog();

    // Data ingestion listener
    socket.on('data', (data) => {
        user.lastRecv = Date.now();
        user.rxBuffer = Buffer.concat([user.rxBuffer, data]);
        processUserBuffer(user);
    });

    socket.on('close', () => logoutUser(user));
    socket.on('error', () => logoutUser(user));
});

/**
 * Inactivity Timeout Garbage Collector.
 * Runs every 2 seconds to disconnect users who haven't sent packets within SERVER_USER_TIMEOUT.
 */
setInterval(() => {
    const now = Date.now();
    for (let user of activeUsers) {
        if (now - user.lastRecv >= SERVER_USER_TIMEOUT * 1000) {
            console.log(`[Timeout] User ${user.name || user.ipString} timed out.`);
            user.socket.destroy();
        }
    }
}, 2000);

// --- Protocol Engine ---

/**
 * Processes incoming packet data stored in the user's receive buffer based on their authentication state.
 * @param {Object} user - Connected user session state
 */
function processUserBuffer(user) {
    let processing = true;

    while (processing && user.rxBuffer.length > 0) {
        const opcode = user.rxBuffer[0]; // First byte indicates packet command

        if (user.state === 'WAITING') {
            // Unauthenticated users must transmit a LOGIN packet first
            if (opcode === OPCODES.LOGIN) {
                if (user.rxBuffer.length >= SIZES.LOGIN_PACKET) {
                    const packet = user.rxBuffer.subarray(0, SIZES.LOGIN_PACKET);
                    user.rxBuffer = user.rxBuffer.subarray(SIZES.LOGIN_PACKET);
                    handleLoginPacket(user, packet);
                } else {
                    processing = false; // Wait for full packet to arrive
                }
            } else {
                console.log(`[Invalid Packet] Invalid opcode 0x${opcode.toString(16).toUpperCase()} in WAITING state from ${user.ipString}.`);
                user.socket.destroy();
                processing = false;
            }
        } else if (user.state === 'LOGGED_IN') {
            // Authenticated users process command opcodes
            switch (opcode) {
                case OPCODES.PING:
                    user.rxBuffer = user.rxBuffer.subarray(1); // Consume 1-byte ping heartbeat
                    break;

                case OPCODES.CONNECT:
                    if (user.rxBuffer.length >= SIZES.CONNECT_C2S_PACKET) {
                        const packet = user.rxBuffer.subarray(0, SIZES.CONNECT_C2S_PACKET);
                        user.rxBuffer = user.rxBuffer.subarray(SIZES.CONNECT_C2S_PACKET);
                        handleConnectPacket(user, packet);
                    } else { processing = false; }
                    break;

                case OPCODES.DISCONNECT:
                    user.rxBuffer = user.rxBuffer.subarray(1);
                    disconnectUser(user);
                    break;

                case OPCODES.SCAN:
                    user.rxBuffer = user.rxBuffer.subarray(1);
                    handleScanRequest(user);
                    break;

                case OPCODES.CHAT:
                    if (user.rxBuffer.length >= SIZES.CHAT_C2S_PACKET) {
                        const packet = user.rxBuffer.subarray(0, SIZES.CHAT_C2S_PACKET);
                        user.rxBuffer = user.rxBuffer.subarray(SIZES.CHAT_C2S_PACKET);
                        handleChatPacket(user, packet);
                    } else { processing = false; }
                    break;

                default:
                    console.log(`[Invalid Packet] Opcode 0x${opcode.toString(16).toUpperCase()} unknown in LOGGED_IN state from ${user.name}.`);
                    user.socket.destroy();
                    processing = false;
                    break;
            }
        }
    }
}

// --- Protocol Request Handlers ---

/**
 * Handles incoming LOGIN packets. Parses and validates MAC address, nickname, and game product code.
 * @param {Object} user - User object
 * @param {Buffer} buffer - Raw login binary packet
 */
function handleLoginPacket(user, buffer) {
    const mac = buffer.subarray(1, 7);
    let name = buffer.subarray(7, 7 + ADHOCCTL_NICKNAME_LEN).toString('utf8').replace(/\0/g, '').trim();
    let gameCode = buffer.subarray(7 + ADHOCCTL_NICKNAME_LEN, 7 + ADHOCCTL_NICKNAME_LEN + PRODUCT_CODE_LENGTH).toString('ascii').replace(/\0/g, '').trim();

    // Sanity checks on MAC address format and Game Product Code
    const validProductCode = /^[A-Z0-9]+$/.test(gameCode);
    const isBroadcastMac = mac.equals(Buffer.from([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]));
    const isZeroMac = mac.equals(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));

    if (!validProductCode || isBroadcastMac || isZeroMac || name.length === 0) {
        console.log(`[Bad Login] Dropped bad payload from ${user.ipString}.`);
        user.socket.destroy();
        return;
    }

    // Apply product code aliases/crosslinks
    gameCode = gameProductOverride(gameCode);

    // Save user details
    user.mac = mac;
    user.macString = Array.from(mac).map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
    user.name = name;
    user.gameCode = gameCode;
    user.state = 'LOGGED_IN';

    // Register user under target game room category
    if (!games.has(gameCode)) {
        games.set(gameCode, { playercount: 0, groups: new Map() });
    }

    const game = games.get(gameCode);
    game.playercount++;

    console.log(`[Login] User "${user.name}" (${user.macString}) joined game "${gameCode}".`);
    updateStatusLog();
}

/**
 * Handles CONNECT requests from users attempting to join a lobby/group within their current game.
 * Broadcasts presence notification packets to other members in the group.
 * @param {Object} user - User object
 * @param {Buffer} buffer - Raw connect payload binary packet
 */
function handleConnectPacket(user, buffer) {
    let rawGroupName = buffer.subarray(1, 1 + ADHOCCTL_GROUPNAME_LEN);
    let groupName = rawGroupName.toString('ascii').replace(/\0/g, '').trim();

    // Group name validation
    if (!/^[A-Za-z0-9]*$/.test(groupName)) {
        console.log(`[Connect Warning] Invalid group name "${groupName}" from ${user.name}.`);
        user.socket.destroy();
        return;
    }

    // Guard against users attempting to join multiple groups simultaneously without leaving
    if (user.groupName !== null) {
        console.log(`[Connect Warning] ${user.name} tried joining without disconnecting from current group.`);
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    let targetGroupName = groupName;

    // Apply cross-region group mapping if applicable
    if (groupnamemap.has(groupName)) {
        const basePrefix = groupnamemap.get(groupName);
        targetGroupName = crossregion(basePrefix, game, user);
    }

    // Create target room group if it doesn't exist yet
    if (!game.groups.has(targetGroupName)) {
        game.groups.set(targetGroupName, { playercount: 0, players: new Set(), bssid: Buffer.from(user.mac) });
    }

    const group = game.groups.get(targetGroupName);

    if (!group.bssid) {
        group.bssid = Buffer.from(user.mac);
    }

    // Construct Virtual BSSID payload packet
    const bssidPacket = Buffer.alloc(SIZES.CONNECT_BSSID_S2C_PACKET);
    bssidPacket.writeUInt8(OPCODES.CONNECT_BSSID, 0);
    //user.mac.copy(bssidPacket, 1);
    group.bssid.copy(bssidPacket, 1);
    // Broadcast user presence to existing group members and notify new user about existing members
    for (let peer of group.players) {
        // Send new user details -> existing peer
        const toPeer = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toPeer.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(user.name, 'utf8').copy(toPeer, 1, 0, ADHOCCTL_NICKNAME_LEN);
        user.mac.copy(toPeer, 1 + ADHOCCTL_NICKNAME_LEN);
        toPeer.writeUInt32BE(user.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        safeWrite(peer, toPeer);

        // Send existing peer details -> new user
        const toUs = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toUs.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(peer.name, 'utf8').copy(toUs, 1, 0, ADHOCCTL_NICKNAME_LEN);
        peer.mac.copy(toUs, 1 + ADHOCCTL_NICKNAME_LEN);
        toUs.writeUInt32BE(peer.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        safeWrite(user, toUs);

        
    }

    group.players.add(user);
    group.playercount++;
    user.groupName = targetGroupName;

    safeWrite(user, bssidPacket);

    console.log(`[Group Join] ${user.name} joined "${targetGroupName}" in ${user.gameCode}.`);
    updateStatusLog();
}

/**
 * Removes a user from their active group and notifies remaining peers in the group.
 * @param {Object} user - User object
 */
function disconnectUser(user) {
    if (user.groupName === null) {
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    if (!game) return;

    const group = game.groups.get(user.groupName);
    if (group) {
        group.players.delete(user);
        group.playercount--;

        // Construct disconnect notification packet
        const disconnectPacket = Buffer.alloc(SIZES.DISCONNECT_S2C_PACKET);
        disconnectPacket.writeUInt8(OPCODES.DISCONNECT, 0);
        disconnectPacket.writeUInt32BE(user.ip, 1);

        // Broadcast departure to room peers
        for (let peer of group.players) {
            safeWrite(peer, disconnectPacket);
        }

        // Clean up empty room group
        if (group.playercount === 0) {
            game.groups.delete(user.groupName);
        }
    }

    console.log(`[Group Leave] ${user.name} left group "${user.groupName}".`);
    user.groupName = null;
    updateStatusLog();
}

/**
 * Handles room scanning requests sent by clients searching for available lobbies.
 * Sends back SCAN packets for each active room group followed by a SCAN_COMPLETE packet.
 * @param {Object} user - User object
 */
function handleScanRequest(user) {
    if (user.groupName !== null) {
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    if (game && game.groups.size > 0) {
        for (const [groupName, group] of game.groups.entries()) {
            const scanPacket = Buffer.alloc(SIZES.SCAN_S2C_PACKET);
            scanPacket.writeUInt8(OPCODES.SCAN, 0);
            
            Buffer.from(groupName, 'ascii').copy(scanPacket, 1, 0, ADHOCCTL_GROUPNAME_LEN);
            
            // Copy the actual group BSSID instead of iterating players
            if (group.bssid) {
                group.bssid.copy(scanPacket, 1 + ADHOCCTL_GROUPNAME_LEN);
            }

            safeWrite(user, scanPacket);
        }
    }

    safeWrite(user, Buffer.from([OPCODES.SCAN_COMPLETE]));
}

/**
 * Relays chat packets to all other peers present in the user's active room group.
 * @param {Object} user - User object sending the chat message
 * @param {Buffer} buffer - Raw client chat packet payload
 */
function handleChatPacket(user, buffer) {
    if (user.groupName === null) {
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    if (!game) return;

    const group = game.groups.get(user.groupName);
    if (!group) return;

    const msgBuffer = buffer.subarray(1, 65);
    const outPacket = Buffer.alloc(SIZES.CHAT_S2C_PACKET);
    outPacket.writeUInt8(OPCODES.CHAT, 0);
    msgBuffer.copy(outPacket, 1);
    Buffer.from(user.name, 'utf8').copy(outPacket, 65, 0, ADHOCCTL_NICKNAME_LEN);

    // Relay chat to every player in the room except the sender
    for (let peer of group.players) {
        if (peer !== user) {
            safeWrite(peer, outPacket);
        }
    }
}

/**
 * Fully logs out a user by removing them from active room groups, game metrics, and server user sets.
 * @param {Object} user - User object disconnecting
 */
function logoutUser(user) {
    if (!activeUsers.has(user)) return;

    if (user.groupName !== null) {
        disconnectUser(user);
    }

    activeUsers.delete(user);

    if (user.gameCode !== null) {
        const game = games.get(user.gameCode);
        if (game) {
            game.playercount--;
            // Clean up game object if no active players remain
            if (game.playercount <= 0) {
                games.delete(user.gameCode);
            }
        }
    }

    console.log(`[Logout] Client ${user.name || user.ipString} disconnected.`);
    updateStatusLog();
}

// --- Safe Shutdown Matrix ---

/**
 * Gracefully shuts down the server: broadcasts shutdown messages to connected clients,
 * destroys active sockets, and terminates process.
 */
function shutdown() {
    console.log("\n[Shutdown] Closing network sockets...");
    const outPacket = Buffer.alloc(SIZES.CHAT_S2C_PACKET);
    outPacket.writeUInt8(OPCODES.CHAT, 0);
    Buffer.from(SERVER_SHUTDOWN_MESSAGE, 'utf8').copy(outPacket, 1, 0, 64);

    for (let user of activeUsers) {
        if (user.groupName !== null) {
            safeWrite(user, outPacket);
        }
        user.socket.destroy();
    }
    
    console.log("[Shutdown] Server offline.");
    process.exit(0);
}

// Process termination signal hooks
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

/**
 * Asynchronously preloads game titles and cross-region mappings from the MySQL database into memory caches.
 */
async function loadGameDatabase() {
    try {
        const [rows] = await db.execute('SELECT game_id, game_name FROM psp_games');
        for (const row of rows) {
            databaseCache.productids.set(row.game_id, row.game_name);
        }

        const [rows2] = await db.execute('SELECT id_from, id_to FROM crosslinks');
        for (const row of rows2) {
            databaseCache.crosslinks.set(row.id_from, row.id_to);
        }

        console.log(`[DB Initialization] Loaded ${databaseCache.productids.size} games and ${databaseCache.crosslinks.size} crosslinks.`);
    } catch (err) {
        console.error('[DB Initialization Error]', err.message);
    }
}

// System Startup Sequence: Initialises DB cache, then begins listening for TCP network connections
loadGameDatabase().then(() => {
    server.listen(SERVER_PORT, '0.0.0.0', () => {
        updateStatusLog();
        console.log(`[System Ready] Server listening on TCP port ${SERVER_PORT}.`);
    });
});