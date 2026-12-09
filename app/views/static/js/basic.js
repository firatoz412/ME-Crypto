//soket bağlantısı, ortak durum, mesajlaşma ve arayüz yardımcıları

const socket = io({
    transports: ['polling', 'websocket']
});

let currentUser = {
    username: "",
    room: "genel",
    sid: ""
};

let currentHandshake = {
    method: "RSA",
    status: "NOT_STARTED"
};

//oturum anahtarı tut.
let clientSession = {
    aes_key_bytes: null
};

//sayfa yüklenince
window.addEventListener("DOMContentLoaded", () => {
    const inputMessage = document.getElementById("message-input");
    if (inputMessage) {
        inputMessage.addEventListener("keypress", (e) => {
            if (e.key === "Enter") sendMessage(); //entera bastım mı mesaj gönder
        });
    }

    //dosya seçici
    let fileInput = document.getElementById("file-input");
    if (!fileInput) {
        fileInput = document.createElement("input");
        fileInput.type = "file";
        fileInput.id = "file-input";
        fileInput.style.display = "none";
        document.body.appendChild(fileInput);
    }
    fileInput.accept = "image/*,application/pdf,text/plain";
    fileInput.addEventListener("change", handleFileUpload);

    //dosya seçme butonu = paperclipBtn
    const paperclipBtn = document.querySelector(".fa-paperclip")?.parentElement || document.querySelector("i.fa-paperclip");
    if (paperclipBtn) {
        paperclipBtn.style.cursor = "pointer";
        paperclipBtn.onclick = (e) => {
            e.preventDefault();
            fileInput.click();
        };
    }

    //anahtar yöntemi seç, rsa, dh, ecc, kyber 
    const keySelect = document.getElementById("key-select");
    if (keySelect) {
        keySelect.addEventListener("change", (e) => {
            initiateHandshake(e.target.value);
        });
    }

    //mesaj gönderme modunu seç güvenli ya da güvensiz mod
    const modeSelect = document.getElementById("mode-select");
    if (modeSelect) {
        modeSelect.addEventListener("change", (e) => {
            if (e.target.value === "GUVENLI") {
                const currentKey = document.getElementById("key-select")?.value || "RSA";
                initiateHandshake(currentKey);
            }
        });
    }
});

//socket eventları
socket.on("connect", () => {
    const status = document.getElementById("connection-status");
    if (status) {
        status.textContent = "Bağlandı (Çevrimiçi)";
        status.style.color = "#22c55e";
    }
});

socket.on("disconnect", () => {
    const status = document.getElementById("connection-status");
    if (status) {
        status.textContent = "Bağlantı Kesildi";
        status.style.color = "#ef4444";
    }
});

socket.on("connection_response", (data) => {
    currentUser.sid = data.client_id;
    const profileSid = document.getElementById("profile-session-id");
    if (profileSid) profileSid.value = data.client_id;
});

//kullanıcı listesini güncelle
socket.on("room_users", (users) => {
    updateOnlineList(users);
});

//gelen mesajı(data) mesajlaşma bölümüne yaz
socket.on("receive_message", (data) => {
    renderIncomingMessage(data);
});

//sistem mesajı yazdırma
socket.on("system_error", (data) => {
    appendSystemMessage(`[X] ${data.message}`);
});


function generateMessageId() {//mesaj id'si silme için
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
}

socket.on("message_deleted", (data) => {
    markMessageDeleted(data.id);
});

function markMessageDeleted(id) {
    if (!id) return;
    const bubble = document.querySelector(`.message-bubble[data-id="${CSS.escape(id)}"]`);
    if (!bubble || bubble.classList.contains("deleted")) return;

    const sender = bubble.querySelector(".msg-sender");
    const meta = bubble.querySelector(".msg-meta");
    if (meta) meta.querySelector(".crypto-tag")?.remove();

    bubble.classList.add("deleted");
    bubble.innerHTML = "";
    if (sender) bubble.appendChild(sender);

    const note = document.createElement("div");
    note.className = "deleted-text";
    note.innerHTML = '<i class="fa-solid fa-ban"></i> Bu mesaj silindi';
    bubble.appendChild(note);

    if (meta) bubble.appendChild(meta);
    saveChatHistory();
}
// kullanıcı listesini güncelle
function updateOnlineList(users) {
    const list = document.getElementById("online-users-list");
    const count = document.getElementById("user-count");
    if (!list) return;

    if (!Array.isArray(users) || users.length === 0) {
        users = [currentUser.username || "Siz"];
    }

    // Tekrar eden kullanıcı adlarını temizle
    const uniqueUsers = [...new Set(users)];

    list.innerHTML = "";
    uniqueUsers.forEach(u => {
        const isMe = u === currentUser.username;
        const li = document.createElement("li");
        li.innerHTML = `<i class="fa-solid fa-circle" style="color: #22c55e; font-size: 8px;"></i> ${escapeHtml(u)} ${isMe ? '(Sen)' : ''}`;
        list.appendChild(li);
    });

    if (count) count.textContent = uniqueUsers.length;
}

// Mesaj modunu ayarla
async function transmit(text, plainTag,id) {
    const mode = document.getElementById("mode-select")?.value || "GUVENLI";
    const keyMethod = document.getElementById("key-select")?.value || currentHandshake.method;

    if (mode === "GUVENSIZ") {
        socket.emit("send_message", { mode: "UNENCRYPTED", payload: text,id });
        return plainTag;
    }

    // Güvenli mod kontrolü
    if (!clientSession || !clientSession.aes_key_bytes || currentHandshake.status !== "SECURE") {
        appendSystemMessage("[!] Güvenli tünel henüz kurulmadı. Anahtar yöntemi seçiniz veya birkaç saniye bekleyin.");
        return null;
    }

    try {
        const ciphertext = await aesEncryptText(text, clientSession.aes_key_bytes);
        socket.emit("send_message", { mode: "ENCRYPTED", payload: { ciphertext },id });
        return keyMethod + " + AES-128";
    } catch (error) {
        console.error("[DEBUG transmit] Şifreleme sırasında kritik hata:", error);
        appendSystemMessage("[!] Şifreleme hatası oluştu.");
        return null;
    }
}

async function sendMessage() {
    const messageInput = document.getElementById("message-input");
    const text = messageInput.value.trim();
    if (!text) return;

    const id = generateMessageId();
    const tag = await transmit(text, "Açık Metin",id);
    if (!tag) return;

    renderMyMessage(text, tag,id);
    messageInput.value = "";
}

//en fazla 5mb lik dosyaya izin var...
function handleFileUpload(event) {
    const file = event.target.files[0];
    if (!file) return;

    if (file.size > 5 * 1024 * 1024) {
        alert("Dosya boyutu 5 MB'dan küçük olmalıdır.");
        event.target.value = "";
        return;
    }

    const isImage = checkIfImage(file.name, file.type);
    const reader = new FileReader();

    reader.onload = async function (e) {
        const base64Data = e.target.result;
        const filePayload = JSON.stringify({
            is_file: true,
            is_image: isImage,
            file_name: file.name,
            file_data: base64Data
        });

        const id = generateMessageId();
        const tag = await transmit(filePayload, "Açık Dosya");
        if (!tag) return;

        renderMyMedia(file.name, base64Data, isImage, tag,id);
    };

    reader.readAsDataURL(file);
    event.target.value = "";
}

function checkIfImage(fileName, fileType = "") {
    if (fileType && fileType.startsWith("image/")) return true;
    const lowerName = fileName.toLowerCase();
    return lowerName.endsWith(".png") ||
           lowerName.endsWith(".jpg") ||
           lowerName.endsWith(".jpeg") ||
           lowerName.endsWith(".gif") ||
           lowerName.endsWith(".webp");
}

//mesajı renderla yani ekranda göster, yaz
function renderMyMessage(text, tagText,id) {
    const container = document.getElementById("messages-container");
    if (!container) return;
    const msgDiv = document.createElement("div");
    msgDiv.className = "message-bubble out";
    if(id) msgDiv.dataset.id = id;

    msgDiv.innerHTML = `
        <span class="msg-sender">Sen</span>
        ${escapeHtml(text)}
        <div class="msg-meta">
            <span class="crypto-tag">${escapeHtml(tagText)}</span>
            ${getCurrentTime()}
        </div>
    `;
    container.appendChild(msgDiv);
    container.scrollTop = container.scrollHeight;
    saveChatHistory();
}

function buildMediaHtml(fileName, dataUrl, isImage) {
    if (isImage) {
        return `
            <div style="margin: 6px 0;">
                <img src="${dataUrl}" alt="${escapeHtml(fileName)}" style="max-width: 240px; max-height: 220px; border-radius: 8px; display: block; object-fit: contain; background: rgba(0,0,0,0.2); cursor: pointer;" onclick="window.open('${dataUrl}')">
                <a href="${dataUrl}" download="${escapeHtml(fileName)}" style="display: inline-block; font-size: 11px; color: #93c5fd; margin-top: 4px; text-decoration: underline;">
                    <i class="fa-solid fa-download"></i> İndir (${escapeHtml(fileName)})
                </a>
            </div>
        `;
    }
    return `
        <div style="display:flex; align-items:center; gap:8px; margin: 4px 0;">
            <i class="fa-solid fa-file" style="font-size: 26px; color: #ef4444;"></i>
            <a href="${dataUrl}" download="${escapeHtml(fileName)}" style="color: #60a5fa; text-decoration: underline; font-weight: 500;">${escapeHtml(fileName)}</a>
        </div>
    `;
}

//medyayı renderla
function renderMyMedia(fileName, base64Data, isImage, tagText,id) {
    if (!isSafeDataUrl(base64Data)) return;   // XSS koruması

    const container = document.getElementById("messages-container");
    if (!container) return;
    const msgDiv = document.createElement("div");
    msgDiv.className = "message-bubble out";
    if (id) msgDiv.dataset.id = id;

    msgDiv.innerHTML = `
        <span class="msg-sender">Sen</span>
        ${buildMediaHtml(fileName, base64Data, isImage)}
        <div class="msg-meta">
            <span class="crypto-tag">${escapeHtml(tagText)}</span>
            ${getCurrentTime()}
        </div>
    `;
    container.appendChild(msgDiv);
    container.scrollTop = container.scrollHeight;
    saveChatHistory();
}

//gelen mesajı renderla
async function renderIncomingMessage(data) {
    const container = document.getElementById("messages-container");
    if (!container) return;
    const msgDiv = document.createElement("div");
    msgDiv.className = "message-bubble in";
    if (data.id) msgDiv.dataset.id = data.id;

    const isEncrypted = data.mode === "ENCRYPTED";
    let displayText = data.text;

    //mesaj şifreliyse oturum anahtarıyla çöz
    if (isEncrypted && data.ciphertext) {
        try {
            displayText = await aesDecryptText(data.ciphertext, clientSession.aes_key_bytes);
        } catch (e) {
            console.warn("Çözme hatası:", e);
            displayText = "[Mesaj çözülemedi]";
        }
    }

    let fileInfo = null;
    try {
        const parsed = JSON.parse(displayText);
        if (parsed && parsed.is_file) {
            fileInfo = parsed;
            if (fileInfo.is_image === undefined) {
                fileInfo.is_image = checkIfImage(fileInfo.file_name);
            }
        }
    } catch (_) {}

    //xss
    if (fileInfo && !isSafeDataUrl(fileInfo.file_data)) {
        fileInfo = null;
        displayText = "[Geçersiz dosya engellendi]";
    }

    const tagText = isEncrypted ? `AES-128 (${data.cipher_preview || 'Şifreli'})` : "Açık Metin";
    const sender = escapeHtml(data.sender || data.server || 'Bilinmeyen');

    const body = fileInfo
        ? buildMediaHtml(fileInfo.file_name, fileInfo.file_data, fileInfo.is_image || checkIfImage(fileInfo.file_name))
        : escapeHtml(displayText);

    msgDiv.innerHTML = `
        <span class="msg-sender">${sender}</span>
        ${body}
        <div class="msg-meta">
            <span class="crypto-tag">${escapeHtml(tagText)}</span>
            ${getCurrentTime()}
        </div>
    `;

    container.appendChild(msgDiv);
    container.scrollTop = container.scrollHeight;
    saveChatHistory();
}

function appendSystemMessage(text) {
    const container = document.getElementById("messages-container");
    if (!container) return;
    const sysDiv = document.createElement("div");
    sysDiv.className = "system-message";
    sysDiv.innerHTML = `<span>${escapeHtml(text)}</span>`;
    container.appendChild(sysDiv);
    container.scrollTop = container.scrollHeight;
}

function getCurrentTime() {
    const now = new Date();
    return now.getHours().toString().padStart(2, '0') + ':' + now.getMinutes().toString().padStart(2, '0');
}

function openProfileModal() {
    const m = document.getElementById("profile-modal");
    const usernameInput = document.getElementById("profile-username-input");
    if (usernameInput) usernameInput.value = currentUser.username || "";
    if (m) m.style.display = "flex";
}

function closeProfileModal() {
    const m = document.getElementById("profile-modal");
    if (m) m.style.display = "none";
}

async function saveProfileSettings() {
    const newUsername = document.getElementById("profile-username-input")?.value.trim();
    if (newUsername && newUsername !== currentUser.username) {
        try {
            const res = await fetch("/api/update-username", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ new_username: newUsername })
            });
            const data = await res.json();

            if (!data.success) {
                alert(data.message || "Kullanıcı adı güncellenemedi!");
                return;
            }

        currentUser.username = newUsername;
        sessionStorage.setItem("crypto_username", newUsername);

        const displayUsername = document.getElementById("display-username");
        if (displayUsername) displayUsername.textContent = newUsername;

        const avatar = document.getElementById("my-avatar");
        if (avatar) avatar.textContent = newUsername.charAt(0).toUpperCase();

        // Sunucudaki ve odadaki kullanıcı listesini de güncelle
        socket.emit("join", { username: newUsername, room: currentUser.room || "genel" });
        appendSystemMessage(`[i] Kullanıcı adınız "${newUsername}" olarak güncellendi.`);
    } catch (err) {
            alert("Sunucuya bağlanılamadı!");
            return;
        }
    }
    const defaultKey = document.getElementById("profile-default-key")?.value || "RSA";
    const keySelect = document.getElementById("key-select");
    if (keySelect) keySelect.value = defaultKey;
    closeProfileModal();
    initiateHandshake(defaultKey);
}

function clearChatHistory() {
    const container = document.getElementById("messages-container");
    if (container) {
        container.innerHTML = `<div class="system-message"><span>Sohbet geçmişi temizlendi.</span></div>`;
        saveChatHistory();
    }
}

function filterMessages() {
    const query = document.getElementById("chat-search-input")?.value.toLowerCase() || "";
    const bubbles = document.querySelectorAll(".message-bubble");
    bubbles.forEach(bubble => {
        if (bubble.textContent.toLowerCase().includes(query)) {
            bubble.classList.remove("hidden-search");
        } else {
            bubble.classList.add("hidden-search");
        }
    });
}

// XSS koruması
function escapeHtml(text) {
    if (!text) return "";
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// XSS koruması: sadece resim ,txt ve PDF data URL'lerine izin ver
function isSafeDataUrl(url) {
    return typeof url === "string" &&
        /^data:(image\/[a-z0-9.+-]+|application\/pdf|text\/plain)(;charset=[a-z0-9-]+)?;base64,[A-Za-z0-9+/=]+$/i.test(url);
}

// Oturum boyunca mesaj geçmişini koruma (sessionStorage)
function saveChatHistory() {
    const container = document.getElementById("messages-container");
    if (!container) return;
    const roomKey = "chat_history_" + (currentUser.room || "genel");
    sessionStorage.setItem(roomKey, container.innerHTML);
}

function loadChatHistory() {
    const container = document.getElementById("messages-container");
    if (!container) return;
    const roomKey = "chat_history_" + (currentUser.room || "genel");
    const savedHtml = sessionStorage.getItem(roomKey);
    if (savedHtml) {
        container.innerHTML = savedHtml;
        container.scrollTop = container.scrollHeight;
    }
}

//mesajın üzerine gelince açılan menü
(function () {
    const container = document.getElementById("messages-container");
    const menu = document.getElementById("context-menu");
    if (!container || !menu) return;

    let selectedBubble = null;

    function openMenu(x, y, bubble) {
        selectedBubble = bubble;
        const isDeleted = bubble.classList.contains("deleted");
        const canDelete = bubble.classList.contains("out") && bubble.dataset.id && !isDeleted;

        document.getElementById("ctx-copy").style.display = isDeleted ? "none" : "block";
        document.getElementById("ctx-delete").style.display = canDelete ? "block" : "none";

        if (isDeleted) { return; }//mesaj silimişse menü yok..

        menu.classList.add("show");

        const w = menu.offsetWidth;
        const h = menu.offsetHeight;

        menu.style.left = Math.min(x, window.innerWidth - w - 8) + "px";
        menu.style.top = Math.min(y, window.innerHeight - h - 8) + "px";
    }

    function closeMenu() {
        menu.classList.remove("show");
        selectedBubble = null;
    }

    function getBubbleText(bubble) {
        //sadece dosya adı
        const fileLink = bubble.querySelector("a[download]");
        if (fileLink) return fileLink.getAttribute("download");

        const clone = bubble.cloneNode(true);
        clone.querySelectorAll(".msg-sender, .msg-meta").forEach(el => el.remove());
        return clone.textContent.trim();
    }

    async function copyText(text) {
        try {
            await navigator.clipboard.writeText(text);
        } catch (err) {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            document.execCommand("copy");
            ta.remove();
        }
    }

    //sağ tık
    container.addEventListener("contextmenu", (e) => {
        const bubble = e.target.closest(".message-bubble");
        if (!bubble) return;
        e.preventDefault();
        openMenu(e.clientX, e.clientY, bubble);
    });


    let pressTimer;//telefon için
    container.addEventListener("touchstart", (e) => {
        const bubble = e.target.closest(".message-bubble");
        if (!bubble) return;
        const t = e.touches[0];
        pressTimer = setTimeout(() => openMenu(t.clientX, t.clientY, bubble), 500);
    }, { passive: true });
    container.addEventListener("touchend", () => clearTimeout(pressTimer));
    container.addEventListener("touchmove", () => clearTimeout(pressTimer));

    
    document.addEventListener("click", closeMenu);
    container.addEventListener("scroll", closeMenu);
    document.addEventListener("keydown", (e) => {if (e.key === "Escape") closeMenu();});
    document.getElementById("ctx-copy").addEventListener("click", () => {if (selectedBubble) copyText(getBubbleText(selectedBubble));});
        
    document.getElementById("ctx-delete").addEventListener("click", () => {
         if (!selectedBubble || !selectedBubble.dataset.id) return;
         socket.emit("delete_message", { id: selectedBubble.dataset.id });
    });
})();