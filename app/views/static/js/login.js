let currentAuthMode = "login";

window.addEventListener("DOMContentLoaded", () => {
    const passwordInput = document.getElementById("password-input");
    if (passwordInput) {
        passwordInput.addEventListener("keypress", (e) => {
            if (e.key === "Enter") handleAuthSubmit();
        });
    }

    const privatePwdInput = document.getElementById("private-room-password");
    if (privatePwdInput) {
        privatePwdInput.addEventListener("keypress", (e) => {
            if (e.key === "Enter") handleAuthSubmit();
        });
    }

    checkSession();
});

function togglePrivateRoomInput() {
    const roomSelect = document.getElementById("room-select");
    const wrapper = document.getElementById("private-room-wrapper");
    if (!roomSelect || !wrapper) return;

    wrapper.style.display = roomSelect.value === "ozel" ? "block" : "none";
}

function resolveRoomInfo() {
    const roomSelect = document.getElementById("room-select");
    const selectedVal = roomSelect ? roomSelect.value : "genel";

    if (selectedVal === "ozel") {
        const roomPwd = document.getElementById("private-room-password")?.value.trim();
        if (!roomPwd) {
            return { error: "Özel odaya katılmak için bir oda şifresi giriniz!" };
        }
        const hash = CryptoJS.SHA256(roomPwd).toString().substring(0, 16);
        return {
            roomId: "ozel_" + hash,
            roomLabel: "Özel Oda (Şifreli)"
        };
    }

    const label = roomSelect ? roomSelect.options[roomSelect.selectedIndex].text : "Genel Sohbet Odası";
    return {
        roomId: selectedVal,
        roomLabel: label
    };
}

function checkSession() {
    const savedUser = sessionStorage.getItem("crypto_username");
    const savedRoom = sessionStorage.getItem("crypto_room");
    const savedRoomLabel = sessionStorage.getItem("crypto_room_label");

    if (savedUser && savedRoom) {
        oturumuArayuzeYukle(savedUser, savedRoom, savedRoomLabel || savedRoom);
        return;
    }

    fetch("/api/check-session")
        .then(r => r.json())
        .then(data => {
            if (!data.logged_in) return;
            oturumuArayuzeYukle(data.username, data.room || "genel", data.room || "genel");
        })
        .catch(() => {});
}

function oturumuArayuzeYukle(username, roomId, roomLabel) {
    currentUser.username = username;
    currentUser.room = roomId;

    const displayUser = document.getElementById("display-username");
    if (displayUser) displayUser.textContent = username;

    const avatar = document.getElementById("my-avatar");
    if (avatar) avatar.textContent = username.charAt(0).toUpperCase();

    const profInput = document.getElementById("profile-username-input");
    if (profInput) profInput.value = username;

    const roomBadge = document.getElementById("current-room-badge");
    if (roomBadge) roomBadge.textContent = roomLabel || roomId;

    const modal = document.getElementById("login-modal");
    if (modal) modal.style.display = "none";

    if (typeof loadChatHistory === "function") {
        loadChatHistory();
    }

    updateOnlineList([username]);

    const keySel = document.getElementById("key-select");
    const selectedKey = keySel ? keySel.value : "RSA";

    const baglanVeElSikis = () => {
        if (typeof window.initiateHandshake !== "function") {
            setTimeout(baglanVeElSikis, 100);
            return;
        }

        socket.once("connect", () => {
            socket.emit("join", {
                username: currentUser.username,
                room: currentUser.room
            });
            setTimeout(() => {
                window.initiateHandshake(selectedKey);
            }, 200);
        });

        socket.disconnect();
        socket.connect();
    };

    baglanVeElSikis();
}

function switchAuthTab(mode) {
    currentAuthMode = mode;
    clearAuthMessages();

    const loginTab = document.getElementById("tab-login-btn");
    const registerTab = document.getElementById("tab-register-btn");
    const mainBtn = document.getElementById("auth-main-btn");

    const setActive = (tab, active) => {
        if (!tab) return;
        tab.style.color = active ? "#38bdf8" : "#94a3b8";
        tab.style.borderBottom = active ? "2px solid #38bdf8" : "2px solid transparent";
    };

    setActive(loginTab, mode === "login");
    setActive(registerTab, mode !== "login");
    if (mainBtn) mainBtn.textContent = mode === "login" ? "Giriş Yap" : "Kayıt Ol ve Giriş Yap";
}

function togglePasswordVisibility() {
    const pwd = document.getElementById("password-input");
    const icon = document.getElementById("toggle-password");
    if (!pwd || !icon) return;

    if (pwd.type === "password") {
        pwd.type = "text";
        icon.classList.remove("fa-eye-slash");
        icon.classList.add("fa-eye");
    } else {
        pwd.type = "password";
        icon.classList.remove("fa-eye");
        icon.classList.add("fa-eye-slash");
    }
}

async function handleAuthSubmit() {
    if (currentAuthMode === "login") {
        await handleLogin();
    } else {
        await handleRegisterAndLogin();
    }
}

async function handleLogin() {
    const username = document.getElementById("username-input")?.value.trim();
    const password = document.getElementById("password-input")?.value.trim();

    clearAuthMessages();

    if (!username || !password) {
        showAuthMessage("Lütfen kullanıcı adı ve şifre girin!", "error");
        return;
    }

    const roomInfo = resolveRoomInfo();
    if (roomInfo.error) {
        showAuthMessage(roomInfo.error, "error");
        return;
    }

    try {
        const res = await fetch("/api/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username,
                password,
                room: roomInfo.roomId
            })
        });
        const data = await res.json();

        if (data.success) {
            sessionStorage.setItem("crypto_username", username);
            sessionStorage.setItem("crypto_room", roomInfo.roomId);
            sessionStorage.setItem("crypto_room_label", roomInfo.roomLabel);

            oturumuArayuzeYukle(username, roomInfo.roomId, roomInfo.roomLabel);
        } else {
            showAuthMessage(data.message || "Giriş başarısız!", "error");
        }
    } catch (err) {
        showAuthMessage("Sunucuya bağlanılamadı!", "error");
    }
}

async function handleRegisterAndLogin() {
    const username = document.getElementById("username-input")?.value.trim();
    const password = document.getElementById("password-input")?.value.trim();

    clearAuthMessages();

    if (!username || !password) {
        showAuthMessage("Kayıt için kullanıcı adı ve şifre giriniz!", "error");
        return;
    }

    const roomInfo = resolveRoomInfo();
    if (roomInfo.error) {
        showAuthMessage(roomInfo.error, "error");
        return;
    }

    try {
        const res = await fetch("/api/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json();

        if (data.success) {
            showAuthMessage("Hesap oluşturuldu, odaya bağlanılıyor...", "success");
            setTimeout(() => handleLogin(), 500);
        } else {
            showAuthMessage(data.message || "Kayıt başarısız!", "error");
        }
    } catch (err) {
        showAuthMessage("Sunucuya bağlanılamadı!", "error");
    }
}

async function logoutUser() {
    const activeUser = currentUser.username || sessionStorage.getItem("crypto_username");
    const roomKey = "chat_history_" + (currentUser.room || sessionStorage.getItem("crypto_room") || "genel");

    sessionStorage.removeItem("crypto_username");
    sessionStorage.removeItem("crypto_room");
    sessionStorage.removeItem("crypto_room_label");
    sessionStorage.removeItem(roomKey);

    try {
        await fetch('/api/logout', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: activeUser })
        });
    } catch (error) {
        console.error("Çıkış isteği başarısız:", error);
    } finally {
        if (socket && socket.connected) {
            socket.disconnect();
        }
        window.location.reload();
    }
}

function showAuthMessage(msg, type) {
    const errBox = document.getElementById("auth-error-msg");
    const succBox = document.getElementById("auth-success-msg");

    if (type === "error" && errBox) {
        errBox.textContent = msg;
        errBox.style.display = "block";
    } else if (type === "success" && succBox) {
        succBox.textContent = msg;
        succBox.style.display = "block";
    }
}

function clearAuthMessages() {
    const errBox = document.getElementById("auth-error-msg");
    const succBox = document.getElementById("auth-success-msg");
    if (errBox) errBox.style.display = "none";
    if (succBox) succBox.style.display = "none";
}