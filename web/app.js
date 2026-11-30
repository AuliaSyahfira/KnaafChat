const tabCreateBtn = document.getElementById("tabCreateBtn");
const tabJoinBtn = document.getElementById("tabJoinBtn");
const createRoomForm = document.getElementById("createRoomForm");
const joinRoomForm = document.getElementById("joinRoomForm");

const createUsername = document.getElementById("createUsername");
const createRoomId = document.getElementById("createRoomId");
const createMaxUsers = document.getElementById("createMaxUsers");
const createPin = document.getElementById("createPin");
const generatePinBtn = document.getElementById("generatePin");
const createPinInfoBox = document.getElementById("createPinInfoBox");
const createPinDisplay = document.getElementById("createPinDisplay");
const createPinCountdown = document.getElementById("createPinCountdown");
const submitCreateRoom = document.getElementById("submitCreateRoom");

const joinUsername = document.getElementById("joinUsername");
const joinRoomId = document.getElementById("joinRoomId");
const joinPin = document.getElementById("joinPin");
const submitJoinRoom = document.getElementById("submitJoinRoom");

const lobby = document.getElementById("lobby");
const chatRoom = document.getElementById("chatRoom");
const messages = document.getElementById("messages");
const error = document.getElementById("error");
const connection = document.getElementById("connection");

let socket = null;
let joined = false;
let currentUsername = "";
let sharedCryptoKey = null;
let reconnectTimer = null;
let countdownTimer = null;
const cryptoAvailable = window.isSecureContext
    && window.crypto
    && window.crypto.subtle
    && window.crypto.getRandomValues;

function requireSecureCrypto() {
    if (cryptoAvailable) return true;

    error.textContent = "Enkripsi E2EE memerlukan HTTPS. Buka alamat HTTPS Tailscale (Tailscale Serve), lalu muat ulang halaman.";
    return false;
}

if (!cryptoAvailable) requireSecureCrypto();

tabCreateBtn.onclick = () => {
    tabCreateBtn.classList.add("active");
    tabJoinBtn.classList.remove("active");
    createRoomForm.classList.remove("hidden");
    joinRoomForm.classList.add("hidden");
    error.textContent = "";
};

tabJoinBtn.onclick = () => {
    tabJoinBtn.classList.add("active");
    tabCreateBtn.classList.remove("active");
    joinRoomForm.classList.remove("hidden");
    createRoomForm.classList.add("hidden");
    error.textContent = "";
};

async function deriveRoomKey(rId, rPin) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(`${rId}:${rPin}`),
        { name: "PBKDF2" },
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: encoder.encode("KnaafChat-E2EE-Salt-2026"),
            iterations: 100000,
            hash: "SHA-256"
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

async function encryptMessage(plainText) {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encryptedBuffer = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        sharedCryptoKey,
        encoder.encode(plainText)
    );

    return {
        iv: btoa(String.fromCharCode(...iv)),
        ciphertext: btoa(String.fromCharCode(...new Uint8Array(encryptedBuffer)))
    };
}

async function decryptMessage(ciphertextB64, ivB64) {
    try {
        const iv = Uint8Array.from(atob(ivB64), c => c.charCodeAt(0));
        const ciphertext = Uint8Array.from(atob(ciphertextB64), c => c.charCodeAt(0));

        const decryptedBuffer = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            sharedCryptoKey,
            ciphertext
        );

        return new TextDecoder().decode(decryptedBuffer);
    } catch (e) {
        return "[Gagal mendekripsi pesan: Kunci E2EE tidak cocok]";
    }
}

function startPinCountdown(secondsRemaining) {
    clearInterval(countdownTimer);
    let remaining = secondsRemaining;

    const updateText = () => {
        const mins = Math.floor(remaining / 60);
        const secs = remaining % 60;
        createPinCountdown.textContent = `Berlaku ${mins}m ${secs < 10 ? "0" : ""}${secs}s lagi`;
    };

    updateText();

    countdownTimer = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
            clearInterval(countdownTimer);
            createPinCountdown.textContent = "PIN kedaluwarsa. Generate PIN baru.";
        } else {
            updateText();
        }
    }, 1000);
}

function connect() {
    clearTimeout(reconnectTimer);

    const protocol = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${protocol}//${location.host}/ws`);
    socket = ws;

    ws.onopen = () => {
        if (ws !== socket) return;
        connection.textContent = "Connected (Tailscale Secure)";
    };

    ws.onclose = () => {
        if (ws !== socket) return;
        connection.textContent = "Disconnected";

        if (joined) {
            joined = false;
            sharedCryptoKey = null;
            chatRoom.classList.add("hidden");
            lobby.classList.remove("hidden");
            error.textContent = "Koneksi terputus.";
        }

        reconnectTimer = setTimeout(connect, 2000);
    };

    ws.onmessage = async (event) => {
        if (ws !== socket) return;

        let data;
        try {
            data = JSON.parse(event.data);
        } catch (e) {
            return;
        }

        if (data.type === "error") {
            error.textContent = data.message;
        }

        if (data.type === "pin_info") {
            createPinInfoBox.classList.remove("hidden");
            createPinDisplay.value = data.pin;
            createPin.value = data.pin;
            startPinCountdown(data.remaining);
        }

        if (data.type === "joined") {
            joined = true;
            currentUsername = data.username;

            const activePin = createRoomForm.classList.contains("hidden") ? joinPin.value.trim() : createPin.value.trim();

            try {
                sharedCryptoKey = await deriveRoomKey(data.room_id, activePin);
            } catch (e) {
                send({ action: "leave" });
                joined = false;
                currentUsername = "";
                sharedCryptoKey = null;
                error.textContent = "Kunci E2EE tidak dapat dibuat. Pastikan halaman dibuka melalui HTTPS Tailscale, lalu coba lagi.";
                return;
            }

            lobby.classList.add("hidden");
            chatRoom.classList.remove("hidden");

            document.getElementById("roomTitle").textContent = `Room: ${data.room_id} (Maks. ${data.limit})`;
            messages.innerHTML = "";
            error.textContent = "";

            addSystem(`Berhasil masuk ke room ${data.room_id}. Terlindungi E2EE.`);
        }

        if (data.type === "message") {
            const plainText = await decryptMessage(data.ciphertext, data.iv);
            const isMine = data.username === currentUsername;
            addMessage(data.username, plainText, data.timestamp, isMine);
        }

        if (data.type === "system") {
            addSystem(data.message);
        }
    };
}

function send(data) {
    if (socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify(data));
    } else {
        error.textContent = "Server belum terhubung.";
    }
}

function addMessage(name, message, timestamp, isMine) {
    const item = document.createElement("div");
    item.className = `message ${isMine ? "sent" : "received"}`;

    if (!isMine) {
        const author = document.createElement("strong");
        author.textContent = name;
        item.appendChild(author);
    }

    const content = document.createElement("div");
    content.textContent = message;
    item.appendChild(content);

    const meta = document.createElement("div");
    meta.className = "meta";

    const timeSpan = document.createElement("span");
    timeSpan.textContent = timestamp || "";
    meta.appendChild(timeSpan);

    if (isMine) {
        const tickSpan = document.createElement("span");
        tickSpan.className = "ticks";
        tickSpan.textContent = "✓✓";
        meta.appendChild(tickSpan);
    }

    item.appendChild(meta);
    messages.appendChild(item);
    messages.scrollTop = messages.scrollHeight;
}

function addSystem(message) {
    const item = document.createElement("div");
    item.className = "system";
    item.textContent = message;
    messages.appendChild(item);
    messages.scrollTop = messages.scrollHeight;
}

createPinDisplay.onclick = () => {
    createPinDisplay.select();
    navigator.clipboard.writeText(createPinDisplay.value);
    const oldText = createPinCountdown.textContent;
    createPinCountdown.textContent = "PIN berhasil disalin!";
    setTimeout(() => { createPinCountdown.textContent = oldText; }, 1500);
};

generatePinBtn.onclick = () => {
    error.textContent = "";
    send({
        action: "get_pin",
        room_id: createRoomId.value.trim()
    });
};

submitCreateRoom.onclick = () => {
    if (!requireSecureCrypto()) return;

    error.textContent = "";
    send({
        action: "join",
        is_creator: true,
        username: createUsername.value.trim(),
        room_id: createRoomId.value.trim(),
        max_users: parseInt(createMaxUsers.value, 10),
        pin: createPin.value.trim()
    });
};

submitJoinRoom.onclick = () => {
    if (!requireSecureCrypto()) return;

    error.textContent = "";
    send({
        action: "join",
        is_creator: false,
        username: joinUsername.value.trim(),
        room_id: joinRoomId.value.trim(),
        pin: joinPin.value.trim()
    });
};

document.getElementById("messageForm").onsubmit = async (event) => {
    event.preventDefault();
    const input = document.getElementById("messageInput");
    const plainText = input.value.trim();

    if (!plainText || !joined || !sharedCryptoKey) return;

    const encrypted = await encryptMessage(plainText);
    send({
        action: "message",
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv
    });

    input.value = "";
};

document.getElementById("leaveRoom").onclick = () => {
    if (socket && socket.readyState === WebSocket.OPEN) {
        send({ action: "leave" });
        socket.close();
    }

    joined = false;
    sharedCryptoKey = null;
    chatRoom.classList.add("hidden");
    lobby.classList.remove("hidden");
    connect();
};

connect();