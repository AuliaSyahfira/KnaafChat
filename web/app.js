const username = document.getElementById("username");
const roomType = document.getElementById("roomType");
const roomId = document.getElementById("roomId");
const pin = document.getElementById("pin");

const lobby = document.getElementById("lobby");
const chatRoom = document.getElementById("chatRoom");

const messages = document.getElementById("messages");
const error = document.getElementById("error");
const connection = document.getElementById("connection");

let socket = null;
let joined = false;
let reconnectTimer = null;


function connect() {

    clearTimeout(reconnectTimer);

    const protocol =
        location.protocol === "https:" ? "wss:" : "ws:";

    const ws = new WebSocket(
        `${protocol}//${location.host}/ws`
    );

    socket = ws;

    ws.onopen = () => {
        if (ws !== socket) return;

        connection.textContent = "Connected";
    };

    ws.onclose = () => {
        // Abaikan socket lama (misalnya setelah menekan tombol Keluar).
        if (ws !== socket) return;

        connection.textContent = "Disconnected";
        if (joined) {
            joined = false;
            chatRoom.classList.add("hidden");
            lobby.classList.remove("hidden");
            error.textContent =
                "Koneksi terputus. Silakan masuk kembali.";
        }

        // Coba sambungkan kembali secara otomatis.
        reconnectTimer = setTimeout(connect, 2000);
    };

    ws.onmessage = (event) => {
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
            pin.value = data.pin;
            document.getElementById("pinInfo").textContent =
                `PIN aktif: ${data.pin} | Berlaku ${Math.ceil(data.remaining / 60)} menit lagi`;
        }

        if (data.type === "joined") {
            joined = true;
            lobby.classList.add("hidden");
            chatRoom.classList.remove("hidden");
            document.getElementById("roomTitle").textContent =
                data.room_type + " - " + data.room_id;
            messages.innerHTML = "";
            error.textContent = "";
            addSystem("Berhasil masuk ke room.");
        }

        if (data.type === "message") {
            addMessage(data.username, data.message);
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

function addMessage(name, message) {
    const item = document.createElement("div");
    item.className = "message";

    const author = document.createElement("strong");
    author.textContent = name;

    const content = document.createElement("span");
    content.textContent = message;

    item.appendChild(author);
    item.appendChild(content);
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
    send({
        action: "join",
        username: username.value,
        room_type: roomType.value,
        room_id: roomId.value,
        pin: pin.value
    });
};

// Mengirim pesan
document.getElementById("messageForm").onsubmit = (event) => {
    event.preventDefault();
    const input = document.getElementById("messageInput");
    const message = input.value.trim();
    if (!message || !joined) return;
    send({
        action: "message",
        message: message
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
    chatRoom.classList.add("hidden");
    lobby.classList.remove("hidden");
    connect();
};

connect();