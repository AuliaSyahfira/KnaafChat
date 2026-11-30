const $ = (id) => document.getElementById(id);

const tabCreateBtn = $("tabCreateBtn");
const tabJoinBtn = $("tabJoinBtn");
const createRoomForm = $("createRoomForm");
const joinRoomForm = $("joinRoomForm");

const createUsername = $("createUsername");
const createRoomId = $("createRoomId");
const createMaxUsers = $("createMaxUsers");
const createPin = $("createPin");
const generatePinBtn = $("generatePin");
const createPinInfoBox = $("createPinInfoBox");
const createPinDisplay = $("createPinDisplay");
const createPinCountdown = $("createPinCountdown");
const createPassphrase = $("createPassphrase");
const submitCreateRoom = $("submitCreateRoom");

const joinUsername = $("joinUsername");
const joinRoomId = $("joinRoomId");
const joinPin = $("joinPin");
const joinPassphrase = $("joinPassphrase");
const submitJoinRoom = $("submitJoinRoom");

const lobby = $("lobby");
const chatRoom = $("chatRoom");
const messages = $("messages");
const error = $("error");
const connection = $("connection");

let socket = null;
let joined = false;
let currentUsername = "";
let currentClientId = null;
// ID acak milik tab ini. Ikut dienkripsi di dalam pesan, jadi hanya anggota room yang bisa melihatnya.
const myTag = Array.from(window.crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, "0")).join("");
let sharedCryptoKey = null;
let pendingPin = "";
let pendingPassphrase = "";
let reconnectTimer = null;
let countdownTimer = null;
let pendingTimer = null;
let pendingButton = null;
let fatalBlocked = false;
let messageChain = Promise.resolve();

function showStatus(message, isError = true) {
    error.textContent = message;
    error.style.color = isError ? "" : "#087f74";
}

function startPending(button) {
    endPending();
    pendingButton = button;
    button.dataset.label = button.textContent;
    button.textContent = "Memproses...";
    button.disabled = true;

    pendingTimer = setTimeout(() => {
        endPending();
        showStatus("Server tidak merespons. Periksa koneksi Tailscale lalu coba lagi.");
    }, 10000);
}

function endPending() {
    clearTimeout(pendingTimer);
    if (pendingButton) {
        if (pendingButton.dataset.label) {
            pendingButton.textContent = pendingButton.dataset.label;
        }
        pendingButton.disabled = false;
        pendingButton = null;
    }
}

window.addEventListener("error", (e) => {
    endPending();
    showStatus("Terjadi error di aplikasi: " + (e.message || "tidak diketahui"));
});
window.addEventListener("unhandledrejection", (e) => {
    endPending();
    const reason = e.reason && e.reason.message ? e.reason.message : String(e.reason);
    showStatus("Terjadi error di aplikasi: " + reason);
});

if (typeof sjcl === "undefined") {
    showStatus("Library enkripsi (sjcl.js) gagal dimuat. Pastikan file web/sjcl.js ada.");
}

tabCreateBtn.onclick = () => {
    tabCreateBtn.classList.add("active");
    tabJoinBtn.classList.remove("active");
    createRoomForm.classList.remove("hidden");
    joinRoomForm.classList.add("hidden");
    showStatus("");
};

tabJoinBtn.onclick = () => {
    tabJoinBtn.classList.add("active");
    tabCreateBtn.classList.remove("active");
    joinRoomForm.classList.remove("hidden");
    createRoomForm.classList.add("hidden");
    showStatus("");
};

function deriveRoomKey(rId, passphrase) {
    return sjcl.misc.pbkdf2(passphrase, "KnaafChat-E2EE-v2:" + rId, 100000, 256);
}

async function encryptMessage(plainText) {
    const iv = window.crypto.getRandomValues(new Uint32Array(3));
    const ivBits = Array.from(iv, (n) => n | 0);
    // Bungkus teks bersama ID pengirim, lalu enkripsi keduanya.
    const payload = JSON.stringify({ s: myTag, t: plainText });
    const encryptedBits = sjcl.mode.gcm.encrypt(
        new sjcl.cipher.aes(sharedCryptoKey),
        sjcl.codec.utf8String.toBits(payload),
        ivBits,
        [],
        128
    );

    return {
        iv: sjcl.codec.base64.fromBits(ivBits),
        ciphertext: sjcl.codec.base64.fromBits(encryptedBits)
    };
}

async function decryptMessage(ciphertextB64, ivB64) {
    try {
        const decryptedBits = sjcl.mode.gcm.decrypt(
            new sjcl.cipher.aes(sharedCryptoKey),
            sjcl.codec.base64.toBits(ciphertextB64),
            sjcl.codec.base64.toBits(ivB64),
            [],
            128
        );

        return sjcl.codec.utf8String.fromBits(decryptedBits);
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

function resetToLobby() {
    joined = false;
    currentUsername = "";
    currentClientId = null;
    sharedCryptoKey = null;
    chatRoom.classList.add("hidden");
    lobby.classList.remove("hidden");
}

function connect() {
    clearTimeout(reconnectTimer);

    const protocol = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${protocol}//${location.host}/ws`);
    socket = ws;
    connection.textContent = "Connecting...";

    ws.onopen = () => {
        if (ws !== socket) return;
        connection.textContent = "Connected (Tailscale Secure)";
    };

    ws.onclose = () => {
        if (ws !== socket) return;
        connection.textContent = "Disconnected";

        const wasPending = !!pendingButton;
        endPending();

        if (joined) {
            resetToLobby();
            showStatus("Koneksi terputus.");
        } else if (wasPending && !fatalBlocked) {
            showStatus("Koneksi ke server terputus. Mencoba menyambung lagi...");
        }

        if (!fatalBlocked) {
            reconnectTimer = setTimeout(connect, 2000);
        }
    };

    ws.onmessage = (event) => {
        messageChain = messageChain
            .then(() => handleServerMessage(ws, event))
            .catch((e) => {
                endPending();
                showStatus("Gagal memproses data dari server: " + (e && e.message ? e.message : e));
            });
    };
}

async function handleServerMessage(ws, event) {
    if (ws !== socket) return;

    let data;
    try {
        data = JSON.parse(event.data);
    } catch (e) {
        return;
    }

    if (data.type === "error") {
        endPending();
        showStatus(data.message);
        if (data.fatal) {
            fatalBlocked = true;
        }
        return;
    }

    if (data.type === "pin_info") {
        endPending();
        showStatus("");
        createPinInfoBox.classList.remove("hidden");
        createPinDisplay.value = data.pin;
        createPin.value = data.pin;
        startPinCountdown(data.remaining);
        return;
    }

    if (data.type === "joined") {
        endPending();
        showStatus("Menyiapkan kunci enkripsi...", false);

        await new Promise((resolve) => setTimeout(resolve, 50));

        try {
            sharedCryptoKey = deriveRoomKey(data.room_id, pendingPassphrase);
        } catch (e) {
            send({ action: "leave" });
            resetToLobby();
            showStatus("Kunci E2EE tidak dapat dibuat: " + (e && e.message ? e.message : e));
            return;
        }

        joined = true;
        currentUsername = data.username;
        currentClientId = data.client_id;
        pendingPassphrase = "";

        lobby.classList.add("hidden");
        chatRoom.classList.remove("hidden");

        $("roomTitle").textContent = `Room: ${data.room_id} (Maks. ${data.limit})`;
        messages.innerHTML = "";
        showStatus("");

        addSystem(`Berhasil masuk ke room ${data.room_id}. Terlindungi E2EE.`);
        return;
    }

    if (data.type === "message") {
        if (!joined) return;
        const decrypted = await decryptMessage(data.ciphertext, data.iv);

        // Buka bungkusan: kalau isinya {s, t} maka s = ID pengirim, t = teks pesan.
        let plainText = decrypted;
        let isMine = false;
        try {
            const parsed = JSON.parse(decrypted);
            if (parsed && typeof parsed === "object" && typeof parsed.t === "string") {
                plainText = parsed.t;
                isMine = parsed.s === myTag;
            }
        } catch (e) { }

        addMessage(data.username, plainText, data.timestamp, isMine);
        return;
    }

    if (data.type === "system") {
        if (!joined) return;
        addSystem(data.message);
    }
}

function send(data) {
    if (socket && socket.readyState === WebSocket.OPEN) {
        socket.send(JSON.stringify(data));
        return true;
    }
    showStatus(
        fatalBlocked
            ? "Server menolak koneksi ini (bukan IP Tailscale). Buka lewat alamat 100.x.x.x milik server."
            : "Belum terhubung ke server. Sedang mencoba menyambung ulang..."
    );
    return false;
}

function addMessage(name, message, timestamp, isMine) {
    const item = document.createElement("div");
    item.className = `message ${isMine ? "sent" : "received"}`;

    const author = document.createElement("strong");
    author.textContent = name;
    item.appendChild(author);

    const content = document.createElement("div");
    content.textContent = message;
    item.appendChild(content);

    const meta = document.createElement("div");
    meta.className = "meta";

    const timeSpan = document.createElement("span");
    timeSpan.textContent = timestamp || "";
    meta.appendChild(timeSpan);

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

async function copyPin() {
    createPinDisplay.select();
    let ok = false;
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(createPinDisplay.value);
            ok = true;
        }
    } catch (e) { }

    if (!ok) {
        try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
    }

    const oldText = createPinCountdown.textContent;
    createPinCountdown.textContent = ok ? "PIN berhasil disalin!" : "Tekan lama / blok PIN lalu salin manual.";
    setTimeout(() => { createPinCountdown.textContent = oldText; }, 1500);
}

createPinDisplay.onclick = copyPin;

generatePinBtn.onclick = () => {
    showStatus("");
    const roomId = createRoomId.value.trim();
    if (!roomId) {
        showStatus("Isi Nama / ID Room dulu sebelum generate PIN.");
        return;
    }
    if (send({ action: "get_pin", room_id: roomId })) {
        startPending(generatePinBtn);
    }
};

submitCreateRoom.onclick = () => {
    showStatus("");

    const roomId = createRoomId.value.trim();
    const pin = createPin.value.trim();
    const passphrase = createPassphrase.value;
    const maxUsers = parseInt(createMaxUsers.value, 10);

    if (!roomId) {
        showStatus("Isi Nama / ID Room dulu.");
        return;
    }
    if (!/^\d{6}$/.test(pin)) {
        showStatus("PIN harus 6 digit. Klik 'Generate PIN' dulu.");
        return;
    }
    if (passphrase.length < 8) {
        showStatus("Kata sandi room minimal 8 karakter.");
        return;
    }
    if (!Number.isInteger(maxUsers) || maxUsers < 2 || maxUsers > 10) {
        showStatus("Kapasitas room harus antara 2 hingga 10 orang.");
        return;
    }

    pendingPin = pin;
    pendingPassphrase = passphrase;
    if (send({
        action: "join",
        is_creator: true,
        username: createUsername.value.trim(),
        room_id: roomId,
        max_users: maxUsers,
        pin: pin,
        passphrase: passphrase
    })) {
        startPending(submitCreateRoom);
    }
};

submitJoinRoom.onclick = () => {
    showStatus("");

    const roomId = joinRoomId.value.trim();
    const pin = joinPin.value.trim();
    const passphrase = joinPassphrase.value;

    if (!roomId) {
        showStatus("Isi ID Room tujuan dulu.");
        return;
    }
    if (!/^\d{6}$/.test(pin)) {
        showStatus("PIN harus 6 digit angka.");
        return;
    }
    if (!passphrase) {
        showStatus("Isi kata sandi room dari pembuat room.");
        return;
    }

    pendingPin = pin;
    pendingPassphrase = passphrase;
    if (send({
        action: "join",
        is_creator: false,
        username: joinUsername.value.trim(),
        room_id: roomId,
        pin: pin,
        passphrase: passphrase
    })) {
        startPending(submitJoinRoom);
    }
};

$("messageForm").onsubmit = async (event) => {
    event.preventDefault();
    const input = $("messageInput");
    const plainText = input.value.trim();

    if (!plainText || !joined || !sharedCryptoKey) return;

    try {
        const encrypted = await encryptMessage(plainText);
        if (send({
            action: "message",
            ciphertext: encrypted.ciphertext,
            iv: encrypted.iv
        })) {
            input.value = "";
        }
    } catch (e) {
        addSystem("Pesan gagal dienkripsi: " + (e && e.message ? e.message : e));
    }
};

$("leaveRoom").onclick = () => {
    if (socket && socket.readyState === WebSocket.OPEN) {
        send({ action: "leave" });
        socket.close();
    }

    resetToLobby();
    fatalBlocked = false;
    connect();
};

connect();