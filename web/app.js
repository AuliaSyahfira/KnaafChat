const username = document.getElementById("username");
const roomType = document.getElementById("roomType");
const maxUsersWrapper = document.getElementById("maxUsersWrapper");
const maxUsers = document.getElementById("maxUsers");
const roomId = document.getElementById("roomId");
const pin = document.getElementById("pin");

const lobby = document.getElementById("lobby");
const chatRoom = document.getElementById("chatRoom");

const messages = document.getElementById("messages");
const error = document.getElementById("error");
const connection = document.getElementById("connection");

const pinInfoBox = document.getElementById("pinInfoBox");
const pinDisplay = document.getElementById("pinDisplay");
const pinCountdown = document.getElementById("pinCountdown");

let socket = null;
let joined = false;
let currentUsername = "";
let sharedCryptoKey = null;
let reconnectTimer = null;
let countdownTimer = null;

// Tampilkan / sembunyikan pengaturan kapasitas berdasarkan jenis room
roomType.onchange = () => {
    if (roomType.value === "group") {
        maxUsersWrapper.classList.remove("hidden");
    } else {
        maxUsersWrapper.classList.add("hidden");
    }
};

// --- MODUL KRIPTOGRAFI E2EE (Web Crypto API - AES-GCM 256-bit) ---
async function deriveRoomKey(rType, rId, rPin) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        encoder.encode(`${rType}:${rId}:${rPin}`),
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

// --- TIMER COUNTDOWN PIN ---
function startPinCountdown(secondsRemaining) {
    clearInterval(countdownTimer);
    let remaining = secondsRemaining;

    const updateText = () => {
        const mins = Math.floor(remaining / 60);
        const secs = remaining % 60;
        pinCountdown.textContent = `Berlaku ${mins}m ${secs < 10 ? "0" : ""}${secs}d lagi`;
    };

    updateText();

    countdownTimer = setInterval(() => {
        remaining--;
        if (remaining <= 0) {
            clearInterval(countdownTimer);
            pinCountdown.textContent = "PIN kedaluwarsa. Klik Lihat PIN Aktif lagi.";
        } else {
            updateText();
        }
    }, 1000);
}

// --- KONEKSI WEBSOCKET ---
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
            error.textContent = "Koneksi terputus. Silakan masuk kembali.";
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
            pinInfoBox.classList.remove("hidden");
            pinDisplay.value = data.pin;
            startPinCountdown(data.remaining);
        }

        if (data.type === "joined") {
            joined = true;
            currentUsername = data.username;

            sharedCryptoKey = await deriveRoomKey(
                data.room_type,
                data.room_id,
                pin.value.trim()
            );

            lobby.classList.add("hidden");
            chatRoom.classList.remove("hidden");

            document.getElementById("roomTitle").textContent =
                `${data.room_type.toUpperCase()} - ${data.room_id} (Maks. ${data.limit})`;

            messages.innerHTML = "";
            error.textContent = "";

            addSystem(`Berhasil masuk. Kapasitas ruang dikunci maksimal ${data.limit} pengguna.`);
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

// --- TAMPILAN BUBBLE CHAT ---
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

// Klik kotak PIN untuk otomatis menyalin ke clipboard
pinDisplay.onclick = () => {
    pinDisplay.select();
    navigator.clipboard.writeText(pinDisplay.value);
    const oldText = pinCountdown.textContent;
    pinCountdown.textContent = "PIN berhasil disalin!";
    setTimeout(() => {
        pinCountdown.textContent = oldText;
    }, 1500);
};

// Meminta PIN aktif
document.getElementById("getPin").onclick = () => {
    error.textContent = "";
    send({
        action: "get_pin",
        room_type: roomType.value
    });
};

// Masuk room
document.getElementById("joinRoom").onclick = () => {
    error.textContent = "";
    const limitVal = roomType.value === "private" ? 2 : parseInt(maxUsers.value, 10);

    send({
        action: "join",
        username: username.value,
        room_type: roomType.value,
        max_users: limitVal,
        room_id: roomId.value,
        pin: pin.value
    });
};

// Mengirim pesan (dienkripsi E2EE dulu di browser)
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

// Keluar room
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