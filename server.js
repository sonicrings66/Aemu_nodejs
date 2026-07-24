const net = require('net');
const fs = require('fs');
const path = require('path');
const db = require('./mysql');
require('./aemu_postoffice.js');

// --- Configuration Constants ---
const SERVER_PORT = 27312;
const SERVER_USER_MAXIMUM = 1024;
const SERVER_USER_TIMEOUT = 15; // in seconds
const SERVER_STATUS_XMLOUT = path.join(__dirname, 'www', 'status.xml');
const SERVER_SHUTDOWN_MESSAGE = "PROMETHEUS HUB IS SHUTTING DOWN!";

// --- Opcodes ---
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
const PRODUCT_CODE_LENGTH = 9;
const ADHOCCTL_GROUPNAME_LEN = 8;
const ADHOCCTL_NICKNAME_LEN = 128;
const ETHER_ADDR_LEN = 6;

// Packet Sizes derived from original C packed structs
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
// Mimicking the double-linked tree hierarchy: Games -> Groups -> Users
let activeUsers = new Set();
let games = new Map(); // gameProductCode -> Game Object

// Simple mock for the SQLite crosslink/product tables
// In a real app, populate this from your sqlite database if needed.
const databaseMock = {
    crosslinks: new Map(), // id_from -> id_to
    productids: new Map()  // id -> display_name
};

const groupnamemap = new Map([
    ['ULES0064', 'CODRTV'],
    ['ULUS1021', 'CODRTV']
]);

// --- Helper Functions ---

function escapeXml(str) {
    return str.replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;');
}

function updateStatusLog() {
    try {
        const dir = path.dirname(SERVER_STATUS_XMLOUT);
        if (!fs.existsSync(dir)) {
            fs.mkdirSync(dir, { recursive: true });
        }
        
        let xml = `<?xml version="1.0" encoding="UTF-8"?>\n`;
        xml += `<?xml-stylesheet type="text/xsl" href="status.xsl"?>\n`;
        xml += `<prometheus usercount="${activeUsers.size}">\n`;

        for (const [productCode, game] of games.entries()) {
            
            // Replace the async db.execute call inside your XML generator loop with this:
                const displayName = escapeXml(databaseMock.productids.get(productCode) || productCode);
                console.log(displayName);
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
            fs.writeFileSync(SERVER_STATUS_XMLOUT, xml);
        //fs.writeFileSync(SERVER_STATUS_XMLOUT, xml);
    } catch (err) {
        console.error('Failed to update XML status log:', err.message);
    }
}

function gameProductOverride(productCode) {
    if (databaseMock.crosslinks.has(productCode)) {
        const crosslink = databaseMock.crosslinks.get(productCode);
        console.log(`Crosslinked ${productCode} to ${crosslink}.`);
        return crosslink;
    }
    if (!databaseMock.productids.has(productCode)) {
        console.log(`Unknown Product ID ${productCode} detected. Adding to database & cache.`);
        
        // Cache it temporarily with its raw ID so it works immediately
        databaseMock.productids.set(productCode, productCode);

        // Fire-and-forget DB insertion in the background
        db.execute('INSERT IGNORE INTO psp_games (game_id) VALUES (?)', [productCode])
            .catch(err => console.error('Failed to auto-insert new game ID:', err.message));
    }
    return productCode;
    /*if (!databaseMock.productids.has(productCode)) {
        databaseMock.productids.set(productCode, productCode);
        console.log(`Added Unknown Product ID ${productCode} to Database.`);
    }
    return productCode;*/
}

// --- Server Definition ---

const server = net.createServer((socket) => {
    // Enforce max user restriction
    if (activeUsers.size >= SERVER_USER_MAXIMUM) {
        socket.destroy();
        return;
    }

    // Convert string IP to raw integer (network byte order as expected by structural conversions)
    const ipString = socket.remoteAddress.replace(/^.*:/, ''); // strip IPv6 prefix if present
    const ipParts = ipString.split('.').map(Number);
    const ipBuf = Buffer.alloc(4);
    if (ipParts.length === 4) {
        ipBuf.writeUInt8(ipParts[0], 0);
        ipBuf.writeUInt8(ipParts[1], 1);
        ipBuf.writeUInt8(ipParts[2], 2);
        ipBuf.writeUInt8(ipParts[3], 3);
    }
    const rawIp = ipBuf.readUInt32BE(0);

    // Guard against duplicate IPs
    /*for (let u of activeUsers) {
        if (u.ip === rawIp) {
            socket.destroy();
            return;
        }
    }*/

    // User Object Structure
    const user = {
        socket: socket,
        ip: rawIp,
        ipString: ipParts.length === 4 ? ipParts.join('.') : '0.0.0.0',
        mac: null,         // Buffer (6 bytes)
        macString: '',
        name: '',
        gameCode: null,    // string
        groupName: null,   // string
        lastRecv: Date.now(),
        rxBuffer: Buffer.alloc(0),
        state: 'WAITING'   // WAITING, LOGGED_IN
    };

    activeUsers.add(user);
    console.log(`New Connection from ${user.ipString}.`);
    updateStatusLog();

    socket.on('data', (data) => {
        user.lastRecv = Date.now();
        user.rxBuffer = Buffer.concat([user.rxBuffer, data]);
        processUserBuffer(user);
    });

    socket.on('close', () => {
        logoutUser(user);
    });

    socket.on('error', (err) => {
        // Silently capture socket disruptions
        logoutUser(user);
    });
});

// Timeout cleaner loop (replaces the manual tick checks every 1ms loop)
setInterval(() => {
    const now = Date.now();
    for (let user of activeUsers) {
        if (now - user.lastRecv >= SERVER_USER_TIMEOUT * 1000) {
            console.log(`User ${user.name || user.ipString} timed out.`);
            user.socket.destroy();
        }
    }
}, 1000);

// --- Protocol Engine ---

function processUserBuffer(user) {
    let processing = true;

    while (processing && user.rxBuffer.length > 0) {
        const opcode = user.rxBuffer[0];

        if (user.state === 'WAITING') {
            if (opcode === OPCODES.LOGIN) {
                if (user.rxBuffer.length >= SIZES.LOGIN_PACKET) {
                    const packet = user.rxBuffer.subarray(0, SIZES.LOGIN_PACKET);
                    user.rxBuffer = user.rxBuffer.subarray(SIZES.LOGIN_PACKET);
                    handleLoginPacket(user, packet);
                } else {
                    processing = false; // Need more data
                }
            } else {
                console.log(`Invalid Opcode 0x${opcode.toString(16).toUpperCase()} in Waiting State from ${user.ipString}.`);
                user.socket.destroy();
                processing = false;
            }
        } else if (user.state === 'OFFLINE' || user.state === 'LOGGED_IN') {
            // Logged-in routing matrix
            if (opcode === OPCODES.PING) {
                user.rxBuffer = user.rxBuffer.subarray(1); // Drop ping byte
            } else if (opcode === OPCODES.CONNECT) {
                if (user.rxBuffer.length >= SIZES.CONNECT_C2S_PACKET) {
                    const packet = user.rxBuffer.subarray(0, SIZES.CONNECT_C2S_PACKET);
                    user.rxBuffer = user.rxBuffer.subarray(SIZES.CONNECT_C2S_PACKET);
                    handleConnectPacket(user, packet);
                } else { processing = false; }
            } else if (opcode === OPCODES.DISCONNECT) {
                user.rxBuffer = user.rxBuffer.subarray(1);
                disconnectUser(user);
            } else if (opcode === OPCODES.SCAN) {
                user.rxBuffer = user.rxBuffer.subarray(1);
                handleScanRequest(user);
            } else if (opcode === OPCODES.CHAT) {
                if (user.rxBuffer.length >= SIZES.CHAT_C2S_PACKET) {
                    const packet = user.rxBuffer.subarray(0, SIZES.CHAT_C2S_PACKET);
                    user.rxBuffer = user.rxBuffer.subarray(SIZES.CHAT_C2S_PACKET);
                    handleChatPacket(user, packet);
                } else { processing = false; }
            } else {
                console.log(`Invalid Opcode 0x${opcode.toString(16).toUpperCase()} in Logged-In State from ${user.name} (MAC: ${user.macString} - IP: ${user.ipString}).`);
                user.socket.destroy();
                processing = false;
            }
        }
    }
}

// --- Request Handlers ---

function handleLoginPacket(user, buffer) {
    // Read elements out of packed structural sequence
    const mac = buffer.subarray(1, 7);
    
    // Read raw fields stripping null properties
    let name = buffer.subarray(7, 7 + ADHOCCTL_NICKNAME_LEN).toString('utf8').replace(/\0/g, '');
    let gameCode = buffer.subarray(7 + ADHOCCTL_NICKNAME_LEN, 7 + ADHOCCTL_NICKNAME_LEN + PRODUCT_CODE_LENGTH).toString('ascii').replace(/\0/g, '');

    // Product Code Integrity Filtering
    const validProductCode = /^[A-Z0-9]+$/.test(gameCode);
    const isBroadcastMac = mac.equals(Buffer.from([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]));
    const isZeroMac = mac.equals(Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]));

    if (!validProductCode || isBroadcastMac || isZeroMac || name.length === 0) {
        console.log(`Invalid Login Packet Contents from ${user.ipString}.`);
        user.socket.destroy();
        return;
    }

    gameCode = gameProductOverride(gameCode);

    user.mac = mac;
    user.macString = Array.from(mac).map(b => b.toString(16).toUpperCase().padStart(2, '0')).join(':');
    user.name = name;
    user.gameCode = gameCode;
    user.state = 'LOGGED_IN';

    // Update global reference map matching gameCode structural patterns
    if (!games.has(gameCode)) {
        games.set(gameCode, { playercount: 0, groups: new Map() });
    }
    const game = games.get(gameCode);
    game.playercount++;

    console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) started playing ${gameCode}.`);
    updateStatusLog();
}

function handleConnectPacket(user, buffer) {
    let rawGroupName = buffer.subarray(1, 1 + ADHOCCTL_GROUPNAME_LEN);
    // Strip trailing null characters safely
    let groupName = rawGroupName.toString('ascii').replace(/\0/g, '');

    // Validate name characters alphanumeric matching C criteria
    if (!/^[A-Za-z0-9]*$/.test(groupName)) {
        console.log(`${user.name} attempted to join invalid ${user.gameCode} group ${groupName || '[Empty]'}.`);
        user.socket.destroy();
        return;
    }

    if (user.groupName !== null) {
        console.log(`${user.name} attempted to join ${user.gameCode} group ${groupName} without disconnecting from ${user.groupName} first.`);
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    let newgroupname = groupName;
    if (groupnamemap.has(groupName)){
       const basePrefix = groupnamemap.get(groupName);
    
        // Pass the base prefix straight into the bucket assigner
        newgroupname = crossregion(basePrefix, game, user);
    } else {
        if (!game.groups.has(newgroupname)) {
            game.groups.set(newgroupname, { playercount: 0, players: new Set() });
        }
    }
    const group = game.groups.get(newgroupname);
    //console.log(newgroupname);
    console.log(newgroupname);
    // Send existing peers metadata updates, and acquire their operational information
    const bssidPacket = Buffer.alloc(SIZES.CONNECT_BSSID_S2C_PACKET);
    bssidPacket.writeUInt8(OPCODES.CONNECT_BSSID, 0);
    user.mac.copy(bssidPacket, 1);

    /*for (let peer of group.players) {
        // Send our data to peer
        const toPeer = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toPeer.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(user.name, 'utf8').copy(toPeer, 1, 0, ADHOCCTL_NICKNAME_LEN);
        user.mac.copy(toPeer, 1 + ADHOCCTL_NICKNAME_LEN);
        toPeer.writeUInt32BE(user.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        peer.socket.write(toPeer);

        // Send peer data to us
        const toUs = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toUs.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(peer.name, 'utf8').copy(toUs, 1, 0, ADHOCCTL_NICKNAME_LEN);
        peer.mac.copy(toUs, 1 + ADHOCCTL_NICKNAME_LEN);
        toUs.writeUInt32BE(peer.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        user.socket.write(toUs);

        // Track ultimate node for BSSID simulation selection
        peer.mac.copy(bssidPacket, 1);
    }*/

        // --- REPLACE YOUR OLD FOR-LOOP WITH THIS DIAGNOSTIC VERSION ---
    for (let peer of group.players) {
        // Diagnostic Log: Check if a physical PSP and emulator are trying to mix
        const isPeerEmulator = peer.name.includes("PPSSPP") || peer.macString.startsWith("02:00");
        const isUserEmulator = user.name.includes("PPSSPP") || user.macString.startsWith("02:00");
        
        if (isPeerEmulator !== isUserEmulator) {
            console.log(`\n[PORT ALERT] Cross-play attempt detected in group "${groupName}"!`);
            console.log(` -> Device 1 (${user.name}): IP ${user.ipString} | MAC: ${user.macString}`);
            console.log(` -> Device 2 (${peer.name}): IP ${peer.ipString} | MAC: ${peer.macString}`);
            console.log(`NOTE: If MOH Heroes fails to connect now, Windows/Android is blocking the underlying UDP sockets.\n`);
        }

        // Send our data to peer
        const toPeer = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toPeer.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(user.name, 'utf8').copy(toPeer, 1, 0, ADHOCCTL_NICKNAME_LEN);
        user.mac.copy(toPeer, 1 + ADHOCCTL_NICKNAME_LEN);
        toPeer.writeUInt32BE(user.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        peer.socket.write(toPeer);

        // Send peer data to us
        const toUs = Buffer.alloc(SIZES.CONNECT_S2C_PACKET);
        toUs.writeUInt8(OPCODES.CONNECT, 0);
        Buffer.from(peer.name, 'utf8').copy(toUs, 1, 0, ADHOCCTL_NICKNAME_LEN);
        peer.mac.copy(toUs, 1 + ADHOCCTL_NICKNAME_LEN);
        toUs.writeUInt32BE(peer.ip, 1 + ADHOCCTL_NICKNAME_LEN + ETHER_ADDR_LEN);
        user.socket.write(toUs);

        // Track ultimate node for BSSID simulation selection
        peer.mac.copy(bssidPacket, 1);
    }

    group.players.add(user);
    group.playercount++;
    user.groupName = newgroupname;

    // Conclude by writing back virtual infrastructure node details
    user.socket.write(bssidPacket);

    console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) joined ${user.gameCode} group ${newgroupname || '[Empty]'}.`);
    updateStatusLog();
}

function disconnectUser(user) {
    if (user.groupName === null) {
        console.log(`${user.name} attempted to leave ${user.gameCode} group without joining one first.`);
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    const group = game.groups.get(user.groupName);

    group.players.delete(user);
    group.playercount--;

    // Broadcast separation flags to network loop
    const disconnectPacket = Buffer.alloc(SIZES.DISCONNECT_S2C_PACKET);
    disconnectPacket.writeUInt8(OPCODES.DISCONNECT, 0);
    disconnectPacket.writeUInt32BE(user.ip, 1);

    for (let peer of group.players) {
        peer.socket.write(disconnectPacket);
    }

    console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) left ${user.gameCode} group ${user.groupName}.`);
    
    const oldGroup = user.groupName;
    user.groupName = null;

    if (group.playercount === 0) {
        game.groups.delete(oldGroup);
    }

    updateStatusLog();
}

function handleScanRequest(user) {
    if (user.groupName !== null) {
        console.log(`${user.name} attempted to scan for ${user.gameCode} groups without disconnecting from ${user.groupName} first.`);
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    if (game && game.groups.size > 0) {
        for (const [groupName, group] of game.groups.entries()) {
            const scanPacket = Buffer.alloc(SIZES.SCAN_S2C_PACKET);
            scanPacket.writeUInt8(OPCODES.SCAN, 0);
            
            // Format dynamic space for Group Strings
            Buffer.from(groupName, 'ascii').copy(scanPacket, 1, 0, ADHOCCTL_GROUPNAME_LEN);
            
            // Target founder tracking
            let founderMac = Buffer.alloc(ETHER_ADDR_LEN);
            for (let p of group.players) {
                founderMac = p.mac; // Grab any or structural last
            }
            founderMac.copy(scanPacket, 1 + ADHOCCTL_GROUPNAME_LEN);
            user.socket.write(scanPacket);
        }
    }

    // Complete transmission marker
    const complete = Buffer.from([OPCODES.SCAN_COMPLETE]);
    user.socket.write(complete);

    console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) requested information on ${game ? game.groups.size : 0} ${user.gameCode} groups.`);
}

function handleChatPacket(user, buffer) {
    let msgBuffer = buffer.subarray(1, 65);
    let msgString = msgBuffer.toString('utf8').replace(/\0/g, '');

    if (user.groupName === null) {
        console.log(`${user.name} attempted to send a text message without joining a ${user.gameCode} group first.`);
        user.socket.destroy();
        return;
    }

    const game = games.get(user.gameCode);
    const group = game.groups.get(user.groupName);
    let counter = 0;

    const outPacket = Buffer.alloc(SIZES.CHAT_S2C_PACKET);
    outPacket.writeUInt8(OPCODES.CHAT, 0);
    msgBuffer.copy(outPacket, 1);
    Buffer.from(user.name, 'utf8').copy(outPacket, 65, 0, ADHOCCTL_NICKNAME_LEN);

    for (let peer of group.players) {
        if (peer === user) continue;
        peer.socket.write(outPacket);
        counter++;
    }

    if (counter > 0) {
        console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) sent "${msgString}" to ${counter} players in ${user.gameCode} group ${user.groupName}.`);
    }
}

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
            console.log(`${user.name} (MAC: ${user.macString} - IP: ${user.ipString}) stopped playing ${user.gameCode}.`);
            if (game.playercount === 0) {
                games.delete(user.gameCode);
            }
        }
    } else {
        console.log(`Dropped Connection to ${user.ipString}.`);
    }

    updateStatusLog();
}

// --- Global System Safe Shutdown Routines ---

function shutdown() {
    console.log("\nShutting down... please wait.");
    if (activeUsers.size > 0) {
        // Send Global Broadcast Notification message 
        const outPacket = Buffer.alloc(SIZES.CHAT_S2C_PACKET);
        outPacket.writeUInt8(OPCODES.CHAT, 0);
        Buffer.from(SERVER_SHUTDOWN_MESSAGE, 'utf8').copy(outPacket, 1, 0, 64);
        // Leaving Name section empty/null indicates system global context
        
        for (let user of activeUsers) {
            if (user.groupName !== null) {
                user.socket.write(outPacket);
            }
            user.socket.destroy();
        }
    }
    console.log("Shutdown complete.");
    process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

// Global memory cache for instant lookups
async function loadGameDatabase() {
    try {
        const [rows] = await db.execute('SELECT game_id, game_name FROM psp_games');
        for (const row of rows) {
            databaseMock.productids.set(row.game_id, row.game_name);
        }
        const [rows2] = await db.execute('SELECT id_from, id_to FROM crosslinks');
        for (const row of rows2) {
            databaseMock.crosslinks.set(row.id_from, row.id_to);
        }
        console.log(`[DB] Successfully cached ${databaseMock.productids.size} PSP game titles and ${databaseMock.crosslinks.size} crosslinks in memory.`);
    } catch (err) {
        console.error('[DB] Failed to load game database cache:', err.message);
    }
}


const groupsize = new Map([
    ['CODRTV', '6']
]);

function crossregion(groupName, game, user) {

    const maxPlayers = parseInt(groupsize.get(groupName) || '6', 10);

    // STEP 1: Check if the user is ALREADY inside an existing bucket!
    // If they are, just return that room so we don't spawn a new one.
    for (const [existingGroupName, group] of game.groups.entries()) {
        if (existingGroupName.startsWith(groupName) && group.players.has(user)) {
            return existingGroupName;
        }
    }

    let bucketIndex = 0;
    let paddedIndex = '';

    while (true){
        // Converts 0 -> "00", 1 -> "01", 9 -> "09", 10 -> "10"
        paddedIndex = `${groupName}${String(bucketIndex).padStart(2, '0')}`;
        const group = game.groups.get(paddedIndex);
        // Always exactly 8 bytes: "CODRTV" + 2 digits
        if (!game.groups.has(paddedIndex)) {
            game.groups.set(paddedIndex, { playercount: 0, players: new Set() });
            return paddedIndex;
        } else if (game.groups.has(paddedIndex) && group.playercount < groupsize.get(groupName)) {
            return paddedIndex;
        }
        
        bucketIndex++;
    }
}

// --- Initialization Block ---
loadGameDatabase().then(() => {
    server.listen(SERVER_PORT, '0.0.0.0', () => {
        updateStatusLog();
        console.log(`Listening for Connections on TCP Port ${SERVER_PORT}.`);
    });
});