/* =========================================================
   ORIGON58 EVOLUÇÃO #005
   Cofre pessoal criptografado com suporte a fotos

   - 3 senhas de acesso
   - Cofre criptografado no localStorage
   - AES-GCM + PBKDF2 / SHA-256
   - Texto, foto ou texto + foto
   - Senha individual para cada dado
   - Exportação de arquivos .enc
   - Importação e descriptografia de .enc
   - Compatibilidade com itens de texto da versão 5
   - Limpeza do cofre e dos dados temporários
   - Funcionamento offline com Service Worker
   - Sem servidor ou banco de dados remoto
   ========================================================= */


/* =========================================================
   CONFIGURAÇÕES
   ========================================================= */

const CONFIG_KEY = "origon58_config_v6";
const VAULT_KEY = "origon58_vault_v6";
const SETUP_COMPLETE_KEY = "origon58_setup_complete_v1";

const CONFIG_VERSION = 6;
const VAULT_VERSION = 6;
const ITEM_VERSION = 6;
const LEGACY_ITEM_VERSION = 5;
const PBKDF2_ITERATIONS = 250000;
const ITEM_PBKDF2_ITERATIONS = 600000;
const BACKUP_PBKDF2_ITERATIONS = 600000;
const MAX_ENC_FILE_SIZE = 10 * 1024 * 1024;
const MAX_BACKUP_FILE_SIZE = 25 * 1024 * 1024;
const SECURITY_SETTINGS_KEY = "origon58_security_v1";
const MAX_PHOTO_SIZE = 2 * 1024 * 1024;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();


/* =========================================================
   ESTADO
   ========================================================= */

let currentVaultKey = null;
let currentVaultSalt = null;
let currentVaultData = [];
let forceNewVaultSetup = false;

let temporaryBackupData = null;
let photoPreviewUrl = null;
let resultPhotoUrl = null;
let lastActivityAt = Date.now();
let hiddenAt = null;
let idleTimer = null;
let activeOperations = 0;


/* =========================================================
   ELEMENTOS HTML
   ========================================================= */

const setupScreen = document.getElementById("setupScreen");
const loginScreen = document.getElementById("loginScreen");
const vaultScreen = document.getElementById("vaultScreen");

const setupForm = document.getElementById("setupForm");
const loginForm = document.getElementById("loginForm");

const setupPassword1 = document.getElementById("setupPassword1");
const setupPassword1Confirm = document.getElementById("setupPassword1Confirm");
const setupPassword2 = document.getElementById("setupPassword2");
const setupPassword2Confirm = document.getElementById("setupPassword2Confirm");
const setupPassword3 = document.getElementById("setupPassword3");
const setupPassword3Confirm = document.getElementById("setupPassword3Confirm");

const loginPassword1 = document.getElementById("loginPassword1");
const loginPassword2 = document.getElementById("loginPassword2");
const loginPassword3 = document.getElementById("loginPassword3");

const setupMessage = document.getElementById("setupMessage");
const loginMessage = document.getElementById("loginMessage");

const lockButton = document.getElementById("lockButton");
const logoutButton = document.getElementById("logoutButton");

const addDataButton = document.getElementById("addDataButton");
const dataList = document.getElementById("dataList");
const dataCount = document.getElementById("dataCount");

const clearVaultButton = document.getElementById("clearVaultButton");
const clearTemporaryButton = document.getElementById("clearTemporaryButton");
const decryptSavedButton = document.getElementById("decryptSavedButton");
const decryptItemModal = document.getElementById("decryptItemModal");
const decryptItemTitle = document.getElementById("decryptItemTitle");
const decryptItemPassword = document.getElementById("decryptItemPassword");
const decryptItemMessage = document.getElementById("decryptItemMessage");
const cancelDecryptItemButton = document.getElementById("cancelDecryptItemButton");
const confirmDecryptItemButton = document.getElementById("confirmDecryptItemButton");
let pendingDecryptItemIndex = null;


/* =========================================================
   MODAL: ADICIONAR DADO
   ========================================================= */

const addDataModal = document.getElementById("addDataModal");

const newDataText = document.getElementById("newDataText");
const newDataPassword = document.getElementById("newDataPassword");
const newDataPasswordConfirm =
    document.getElementById("newDataPasswordConfirm");

const cancelAddDataButton =
    document.getElementById("cancelAddDataButton");

const encryptDataButton =
    document.getElementById("encryptDataButton");

const addDataMessage =
    document.getElementById("addDataMessage");


/* =========================================================
   CONTROLES DE FOTO
   ========================================================= */

const choosePhotoButton = document.getElementById("choosePhotoButton");
const newDataPhoto = document.getElementById("newDataPhoto");
const newDataPhotoName = document.getElementById("newDataPhotoName");
const newDataPhotoPreviewContainer =
    document.getElementById("newDataPhotoPreviewContainer");
const newDataPhotoPreview =
    document.getElementById("newDataPhotoPreview");
const removePhotoButton = document.getElementById("removePhotoButton");


/* =========================================================
   MODAL: LIMPAR COFRE
   ========================================================= */

const clearVaultModal = document.getElementById("clearVaultModal");
const clearVaultPassword = document.getElementById("clearVaultPassword");
const clearVaultPasswordConfirm =
    document.getElementById("clearVaultPasswordConfirm");

const cancelClearVaultButton =
    document.getElementById("cancelClearVaultButton");

const confirmClearVaultButton =
    document.getElementById("confirmClearVaultButton");

const clearVaultMessage = document.getElementById("clearVaultMessage");


/* =========================================================
   MODAL: DESCRIPTOGRAFAR ARQUIVO
   ========================================================= */

const decryptSavedModal = document.getElementById("decryptSavedModal");
const savedDataFile = document.getElementById("savedDataFile");
const savedDataPassword = document.getElementById("savedDataPassword");

const cancelDecryptSavedButton =
    document.getElementById("cancelDecryptSavedButton");

const confirmDecryptSavedButton =
    document.getElementById("confirmDecryptSavedButton");

const decryptSavedMessage =
    document.getElementById("decryptSavedMessage");

const savedDataResult = document.getElementById("savedDataResult");
const savedDataResultText = document.getElementById("savedDataResultText");
const idleTimeoutSelect = document.getElementById("idleTimeoutSelect");
const settingsScreen = document.getElementById("settingsScreen");
const settingsButton = document.getElementById("settingsButton");
const backToVaultButton = document.getElementById("backToVaultButton");
const idleTimeoutStatus = document.getElementById("idleTimeoutStatus");
const exportBackupButton = document.getElementById("exportBackupButton");
const importBackupButton = document.getElementById("importBackupButton");
const backupFileInput = document.getElementById("backupFileInput");



/* =========================================================
   DIÁLOGOS PRÓPRIOS DO ORIGON58
   Substituem alert(), confirm() e prompt() do navegador.
   ========================================================= */
function createAppDialog({ title, message, inputType = null, confirmLabel = "OK", cancelLabel = "CANCELAR", danger = false, minLength = 0 }) {
    return new Promise(resolve => {
        const overlay = document.createElement("div");
        overlay.className = "modal app-dialog";
        const box = document.createElement("div");
        box.className = "modal-box";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        const eyebrow = document.createElement("span");
        eyebrow.className = "eyebrow";
        eyebrow.textContent = "ORIGON58";
        const heading = document.createElement("h2");
        heading.textContent = title;
        const description = document.createElement("p");
        description.className = "modal-description";
        description.textContent = message;
        box.append(eyebrow, heading, description);
        let input = null;
        if (inputType) {
            const field = document.createElement("div");
            field.className = "field";
            const label = document.createElement("label");
            label.textContent = inputType === "password" ? "Senha" : "Informação";
            input = document.createElement("input");
            input.type = inputType;
            input.autocomplete = "off";
            input.minLength = minLength;
            input.required = true;
            field.append(label, input);
            box.append(field);
        }
        const actions = document.createElement("div");
        actions.className = "modal-actions";
        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "secondary-button";
        cancel.textContent = cancelLabel;
        const confirm = document.createElement("button");
        confirm.type = "button";
        confirm.className = danger ? "danger-button" : "primary-button";
        confirm.textContent = confirmLabel;
        actions.append(cancel, confirm);
        box.append(actions);
        overlay.append(box);
        document.body.append(overlay);
        const finish = value => { overlay.remove(); resolve(value); };
        cancel.addEventListener("click", () => finish(inputType ? null : false));
        confirm.addEventListener("click", () => {
            if (input && (!input.value || input.value.length < minLength)) {
                input.setCustomValidity("Informe pelo menos " + minLength + " caracteres.");
                input.reportValidity();
                return;
            }
            finish(input ? input.value : true);
        });
        overlay.addEventListener("click", event => { if (event.target === overlay) finish(inputType ? null : false); });
        box.addEventListener("keydown", event => {
            if (event.key === "Escape") finish(inputType ? null : false);
            if (event.key === "Enter") confirm.click();
        });
        if (input) { input.addEventListener("input", () => input.setCustomValidity("")); setTimeout(() => input.focus(), 30); }
        else confirm.focus();
    });
}
function confirmApp(message, title = "Confirmar ação", confirmLabel = "CONFIRMAR") {
    return createAppDialog({ title, message, confirmLabel, danger: true });
}
function promptApp(message, title = "Digite a senha", inputType = "password") {
    return createAppDialog({ title, message, inputType, confirmLabel: "CONTINUAR", minLength: 1 });
}
function showAppNotice(message, title = "Aviso") {
    createAppDialog({ title, message, confirmLabel: "ENTENDI" });
}


/* =========================================================
   RESTAURAÇÃO DA SESSÃO NA MESMA ABA (APÓS RECARREGAR)
   A chave AES é não exportável e fica apenas em IndexedDB.
   O marcador de sessão fica em sessionStorage e desaparece
   quando a sessão da aba termina. O bloqueio manual/automático
   apaga a chave persistida.
   ========================================================= */
const SESSION_DB_NAME = "origon58_session_db_v1";
const SESSION_STORE_NAME = "session";
const SESSION_MARKER_KEY = "origon58_session_active_v1";
const SESSION_SCREEN_KEY = "origon58_session_screen_v1";
const SESSION_ACTIVITY_KEY = "origon58_session_activity_v1";

function openSessionDatabase() {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open(SESSION_DB_NAME, 1);
        request.onupgradeneeded = () => {
            if (!request.result.objectStoreNames.contains(SESSION_STORE_NAME)) {
                request.result.createObjectStore(SESSION_STORE_NAME);
            }
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error || new Error("Não foi possível abrir o armazenamento temporário da sessão."));
    });
}
async function writeSessionKey(key, salt) {
    const db = await openSessionDatabase();
    try {
        await new Promise((resolve, reject) => {
            const tx = db.transaction(SESSION_STORE_NAME, "readwrite");
            tx.objectStore(SESSION_STORE_NAME).put({ key, salt, savedAt: Date.now() }, "active");
            tx.oncomplete = resolve;
            tx.onerror = () => reject(tx.error);
            tx.onabort = () => reject(tx.error || new Error("Falha ao salvar sessão."));
        });
    } finally { db.close(); }
}
async function readSessionKey() {
    const db = await openSessionDatabase();
    try {
        return await new Promise((resolve, reject) => {
            const tx = db.transaction(SESSION_STORE_NAME, "readonly");
            const request = tx.objectStore(SESSION_STORE_NAME).get("active");
            request.onsuccess = () => resolve(request.result || null);
            request.onerror = () => reject(request.error);
        });
    } finally { db.close(); }
}
async function deleteSessionKey() {
    try {
        const db = await openSessionDatabase();
        try {
            await new Promise((resolve, reject) => {
                const tx = db.transaction(SESSION_STORE_NAME, "readwrite");
                tx.objectStore(SESSION_STORE_NAME).delete("active");
                tx.oncomplete = resolve;
                tx.onerror = () => reject(tx.error);
                tx.onabort = () => reject(tx.error || new Error("Falha ao limpar sessão."));
            });
        } finally { db.close(); }
    } catch (error) { console.warn("Não foi possível limpar a chave de sessão:", error); }
}
async function persistUnlockedSession(screenName = "vault") {
    try {
        await writeSessionKey(currentVaultKey, currentVaultSalt);
        sessionStorage.setItem(SESSION_MARKER_KEY, "active");
        sessionStorage.setItem(SESSION_SCREEN_KEY, screenName);
        sessionStorage.setItem(SESSION_ACTIVITY_KEY, String(Date.now()));
    } catch (error) {
        sessionStorage.removeItem(SESSION_MARKER_KEY);
        sessionStorage.removeItem(SESSION_SCREEN_KEY);
        await deleteSessionKey();
        console.warn("A sessão não poderá ser restaurada após recarregar:", error);
    }
}
async function restoreUnlockedSession() {
    if (sessionStorage.getItem(SESSION_MARKER_KEY) !== "active") {
        await deleteSessionKey();
        return false;
    }
    try {
        const saved = await readSessionKey();
        const lastActivity = Number(sessionStorage.getItem(SESSION_ACTIVITY_KEY) || saved?.savedAt || 0);
        if (!saved || !saved.key || !saved.salt || !lastActivity || Date.now() - lastActivity > getIdleTimeoutMs()) {
            await clearPersistedUnlockedSession();
            return false;
        }
        currentVaultKey = saved.key;
        currentVaultSalt = saved.salt;
        await loadEncryptedVault();
        renderVault();
        const target = sessionStorage.getItem(SESSION_SCREEN_KEY) === "settings" ? settingsScreen : vaultScreen;
        showScreen(target);
        lastActivityAt = Date.now();
        resetIdleTimer();
        return true;
    } catch (error) {
        console.warn("Não foi possível restaurar a sessão:", error);
        currentVaultKey = null;
        currentVaultSalt = null;
        currentVaultData = [];
        await clearPersistedUnlockedSession();
        return false;
    }
}
async function clearPersistedUnlockedSession() {
    sessionStorage.removeItem(SESSION_MARKER_KEY);
    sessionStorage.removeItem(SESSION_SCREEN_KEY);
    sessionStorage.removeItem(SESSION_ACTIVITY_KEY);
    await deleteSessionKey();
}

/* =========================================================
   INICIALIZAÇÃO
   ========================================================= */

document.addEventListener("DOMContentLoaded", initialize);

async function initialize() {
    try {
        registerEvents();
        registerServiceWorker();
        hideAllScreens();

        const rawConfig = localStorage.getItem(CONFIG_KEY);
        const rawVault = localStorage.getItem(VAULT_KEY);
        const setupComplete = localStorage.getItem(SETUP_COMPLETE_KEY) === "true";

        // A presença dos dois pacotes é o critério confiável para reconhecer
        // um cofre criado. A flag auxiliar não pode forçar uma nova configuração.
        if (rawConfig !== null && rawVault !== null) {
            const restored = await restoreUnlockedSession();
            if (!restored) showScreen(loginScreen);
        } else if (rawConfig !== null || rawVault !== null) {
            forceNewVaultSetup = true;
            showScreen(setupScreen);
            setMessage(setupMessage, "Nova configuração solicitada. O pacote antigo será preservado localmente como recuperação, mas não poderá ser aberto com as novas senhas.", "error");
        } else {
            showScreen(setupScreen);
        }
    } catch (error) {
        console.error("Erro na inicialização:", error);
        showScreen(loginScreen);
        setMessage(loginMessage, "Não foi possível iniciar o cofre.", "error");
    }
}


/* =========================================================
   EVENTOS
   ========================================================= */

function registerEvents() {
    setupForm.addEventListener("submit", handleSetup);
    loginForm.addEventListener("submit", handleLogin);

    lockButton.addEventListener("click", lockVault);
    logoutButton.addEventListener("click", lockVault);

    addDataButton.addEventListener("click", openAddDataModal);
    cancelAddDataButton.addEventListener("click", closeAddDataModal);
    encryptDataButton.addEventListener("click", handleEncryptNewData);

    choosePhotoButton.addEventListener("click", () => newDataPhoto.click());
    newDataPhoto.addEventListener("change", handlePhotoSelection);
    removePhotoButton.addEventListener("click", removeSelectedPhoto);

    clearVaultButton.addEventListener("click", openClearVaultModal);
    cancelClearVaultButton.addEventListener("click", closeClearVaultModal);
    confirmClearVaultButton.addEventListener("click", handleClearVault);

    clearTemporaryButton.addEventListener("click", clearTemporaryState);

    decryptSavedButton.addEventListener("click", openDecryptSavedModal);
    cancelDecryptItemButton.addEventListener("click", closeDecryptItemModal);
    confirmDecryptItemButton.addEventListener("click", handleDecryptVaultItem);
    decryptItemPassword.addEventListener("keydown", event => {
        if (event.key === "Enter") handleDecryptVaultItem();
    });
    cancelDecryptSavedButton.addEventListener("click", closeDecryptSavedModal);
    confirmDecryptSavedButton.addEventListener("click", handleDecryptSaved);
    registerIdleLock();
    settingsButton.addEventListener("click", openSettingsScreen);
    backToVaultButton.addEventListener("click", () => {
        sessionStorage.setItem("origon58_session_screen_v1", "vault");
        showScreen(vaultScreen);
    });
    idleTimeoutSelect.addEventListener("change", saveIdleTimeoutSetting);
    exportBackupButton.addEventListener("click", exportFullBackup);
    importBackupButton.addEventListener("click", () => backupFileInput.click());
    backupFileInput.addEventListener("change", importFullBackup);
}


/* =========================================================
   SERVICE WORKER
   ========================================================= */

function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) return;

    window.addEventListener("load", async () => {
        const hadController = Boolean(navigator.serviceWorker.controller);
        try {
            const registration = await navigator.serviceWorker.register("sw.js", {
                updateViaCache: "none"
            });

            // Solicita uma verificação no servidor sempre que o app abre.
            await registration.update();

            // Se houver uma versão aguardando ativação, solicita a ativação.
            if (registration.waiting) {
                registration.waiting.postMessage({ type: "SKIP_WAITING" });
            }

            let reloadedForUpdate = false;
            navigator.serviceWorker.addEventListener("controllerchange", () => {
                // Evita recarregar na primeira instalação e impede ciclos de reload.
                if (!hadController || reloadedForUpdate) return;
                reloadedForUpdate = true;
                window.location.reload();
            });

            registration.addEventListener("updatefound", () => {
                const installing = registration.installing;
                if (!installing) return;
                installing.addEventListener("statechange", () => {
                    if (installing.state === "installed" && navigator.serviceWorker.controller) {
                        installing.postMessage({ type: "SKIP_WAITING" });
                    }
                });
            });
        } catch (error) {
            console.warn("Service Worker: não foi possível verificar atualização.", error);
        }
    });
}


/* =========================================================
   TELAS
   ========================================================= */

function hideAllScreens() {
    setupScreen.classList.add("hidden");
    loginScreen.classList.add("hidden");
    vaultScreen.classList.add("hidden");
    settingsScreen.classList.add("hidden");
}

function showScreen(screen) {
    hideAllScreens();
    screen.classList.remove("hidden");
    window.scrollTo({ top: 0, behavior: "auto" });
}


/* =========================================================
   CONFIGURAÇÃO
   ========================================================= */

function loadConfig() {
    try {
        const raw = localStorage.getItem(CONFIG_KEY);
        if (!raw) return null;

        const config = JSON.parse(raw);

        if (
            !config ||
            config.version !== CONFIG_VERSION ||
            !Array.isArray(config.passwordVerifiers) ||
            config.passwordVerifiers.length !== 3 ||
            !isValidBase64(config.vaultSalt, 16)
        ) {
            return null;
        }

        if (!config.passwordVerifiers.every(isValidPasswordVerifier)) return null;
        return config;
    } catch (error) {
        console.error("Erro ao carregar configuração:", error);
        return null;
    }
}


/* =========================================================
   CRIAR ACESSO
   ========================================================= */

async function handleSetup(event) {
    event.preventDefault();
    clearMessage(setupMessage);

    const passwords = [
        [setupPassword1.value, setupPassword1Confirm.value],
        [setupPassword2.value, setupPassword2Confirm.value],
        [setupPassword3.value, setupPassword3Confirm.value]
    ];

    if (passwords.some(pair => !pair[0] || !pair[1])) {
        setMessage(setupMessage, "Preencha e confirme as três senhas.", "error");
        return;
    }

    if (passwords.some(pair => pair[0] !== pair[1])) {
        setMessage(setupMessage, "As senhas não conferem com as confirmações.", "error");
        return;
    }

    if (passwords.some(pair => pair[0].length < 12)) { setMessage(setupMessage, "Use frases-senha com pelo menos 12 caracteres.", "error"); return; }
    if (new Set(passwords.map(pair => pair[0])).size !== 3) { setMessage(setupMessage, "Escolha três senhas diferentes.", "error"); return; }
    const previousConfig = localStorage.getItem(CONFIG_KEY);
    const previousVault = localStorage.getItem(VAULT_KEY);
    const hasPreviousVault = previousConfig !== null || previousVault !== null;
    if (hasPreviousVault && !forceNewVaultSetup) {
        setMessage(setupMessage, "Já existem dados neste navegador. A configuração foi bloqueada para evitar sobrescrita.", "error");
        return;
    }
    if (hasPreviousVault && !(await confirmApp("Você está criando um NOVO cofre. O pacote antigo será preservado localmente, mas as novas senhas não abrirão os dados antigos. Deseja continuar?", "Criar novo cofre", "CONTINUAR"))) {
        return;
    }

    let recoveryKey = null;
    if (hasPreviousVault) {
        recoveryKey = "origon58_recovery_" + Date.now();
        try {
            localStorage.setItem(recoveryKey, JSON.stringify({
                archivedAt: new Date().toISOString(),
                config: previousConfig,
                vault: previousVault
            }));
        } catch (archiveError) {
            setMessage(setupMessage, "Não foi possível preservar o cofre anterior neste navegador. Nenhuma alteração foi feita. Exporte ou libere espaço antes de tentar novamente.", "error");
            return;
        }
    }

    const button = setupForm.querySelector("button[type='submit']");
    if (button) button.disabled = true;

    try {
        const verifiers = [];

        for (const [password] of passwords) {
            verifiers.push(await createPasswordVerifier(password));
        }

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const vaultSalt = bytesToBase64(salt);

        const config = {
            version: CONFIG_VERSION,
            createdAt: new Date().toISOString(),
            passwordVerifiers: verifiers,
            vaultSalt
        };

        const key = await deriveVaultKey(
            passwords[0][0],
            passwords[1][0],
            passwords[2][0],
            vaultSalt
        );

        currentVaultKey = key;
        currentVaultSalt = vaultSalt;
        currentVaultData = [];

        localStorage.setItem(CONFIG_KEY, JSON.stringify(config));
        try {
            await saveEncryptedVault();
        } catch (saveError) {
            if (previousConfig === null) localStorage.removeItem(CONFIG_KEY);
            else localStorage.setItem(CONFIG_KEY, previousConfig);
            if (previousVault === null) localStorage.removeItem(VAULT_KEY);
            else localStorage.setItem(VAULT_KEY, previousVault);
            if (recoveryKey) localStorage.removeItem(recoveryKey);
            currentVaultKey = null;
            currentVaultSalt = null;
            currentVaultData = [];
            throw saveError;
        }
        localStorage.setItem(SETUP_COMPLETE_KEY, "true");
        forceNewVaultSetup = false;

        setupForm.reset();
        setMessage(setupMessage, "Acesso criado com sucesso.", "success");

        setTimeout(() => {
            clearMessage(setupMessage);
            loginForm.reset();
            showScreen(loginScreen);
        }, 700);
    } catch (error) {
        console.error("Erro ao criar acesso:", error);
        setMessage(setupMessage, "Não foi possível criar o acesso.", "error");
    } finally {
        if (button) button.disabled = false;
    }
}


/* =========================================================
   LOGIN
   ========================================================= */

async function handleLogin(event) {
    event.preventDefault();
    clearMessage(loginMessage);

    const passwords = [
        loginPassword1.value,
        loginPassword2.value,
        loginPassword3.value
    ];

    if (passwords.some(password => !password)) {
        setMessage(loginMessage, "por que quer entrar aqui 🤨", "error");
        return;
    }

    try {
        const config = loadConfig();

        if (!config) {
            if (localStorage.getItem(CONFIG_KEY) === null) showScreen(setupScreen);
            else setMessage(loginMessage, "Configuração inválida ou corrompida. O cofre não será reinicializado automaticamente.", "error");
            return;
        }

        for (let i = 0; i < 3; i++) {
            const valid = await verifyPassword(
                passwords[i],
                config.passwordVerifiers[i]
            );

            if (!valid) {
                setMessage(loginMessage, "por que quer entrar aqui 🤨", "error");
                loginForm.reset();
                return;
            }
        }

        currentVaultKey = await deriveVaultKey(
            passwords[0],
            passwords[1],
            passwords[2],
            config.vaultSalt
        );

        currentVaultSalt = config.vaultSalt;

        await loadEncryptedVault();
        await persistUnlockedSession("vault");

        loginForm.reset();
        clearMessage(loginMessage);
        renderVault();
        showScreen(vaultScreen);
        lastActivityAt = Date.now(); resetIdleTimer();
    } catch (error) {
        console.error("Erro no login:", error);
        currentVaultKey = null;
        currentVaultSalt = null;
        currentVaultData = [];

        setMessage(loginMessage, "por que quer entrar aqui 🤨", "error");
        loginForm.reset();
    }
}


/* =========================================================
   VERIFICADORES DE SENHA
   ========================================================= */

async function createPasswordVerifier(password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));

    const hash = await derivePBKDF2Bytes(
        password,
        salt,
        PBKDF2_ITERATIONS,
        32
    );

    return {
        algorithm: "PBKDF2",
        hash: "SHA-256",
        iterations: PBKDF2_ITERATIONS,
        salt: bytesToBase64(salt),
        verifier: bytesToBase64(hash)
    };
}

async function verifyPassword(password, verifier) {
    if (!password || !isValidPasswordVerifier(verifier)) return false;

    const derived = await derivePBKDF2Bytes(
        password,
        base64ToBytes(verifier.salt),
        verifier.iterations,
        32
    );

    return constantTimeEqual(
        derived,
        base64ToBytes(verifier.verifier)
    );
}


/* =========================================================
   CHAVE DO COFRE
   ========================================================= */

async function deriveVaultKey(password1, password2, password3, vaultSalt) {
    const combined = password1 + "\u0000" + password2 + "\u0000" + password3;

    const material = await crypto.subtle.importKey(
        "raw",
        TEXT_ENCODER.encode(combined),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: base64ToBytes(vaultSalt),
            iterations: PBKDF2_ITERATIONS,
            hash: "SHA-256"
        },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}


/* =========================================================
   PBKDF2
   ========================================================= */

async function derivePBKDF2Bytes(password, salt, iterations, length) {
    const material = await crypto.subtle.importKey(
        "raw",
        TEXT_ENCODER.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt,
            iterations,
            hash: "SHA-256"
        },
        material,
        length * 8
    );

    return new Uint8Array(bits);
}


/* =========================================================
   SALVAR COFRE CRIPTOGRAFADO
   ========================================================= */

async function saveEncryptedVault() {
    if (!currentVaultKey) {
        throw new Error("Chave do cofre indisponível.");
    }

    const payload = {
        version: VAULT_VERSION,
        updatedAt: new Date().toISOString(),
        items: currentVaultData
    };

    const iv = crypto.getRandomValues(new Uint8Array(12));

    const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        currentVaultKey,
        TEXT_ENCODER.encode(JSON.stringify(payload))
    );

    const vaultPackage = {
        format: "Origon58 Encrypted Vault",
        version: VAULT_VERSION,
        cipher: {
            name: "AES-GCM",
            iv: bytesToBase64(iv),
            ciphertext: bytesToBase64(new Uint8Array(ciphertext))
        }
    };

    const serialized = JSON.stringify(vaultPackage);
    const previous = localStorage.getItem(VAULT_KEY);
    try { localStorage.setItem(VAULT_KEY, serialized); if (localStorage.getItem(VAULT_KEY) !== serialized) throw new Error("Falha na verificação da gravação."); }
    catch (error) { try { if (previous === null) localStorage.removeItem(VAULT_KEY); else localStorage.setItem(VAULT_KEY, previous); } catch (restoreError) { console.error("Falha ao restaurar pacote anterior:", restoreError); } throw error; }
}


/* =========================================================
   CARREGAR COFRE CRIPTOGRAFADO
   ========================================================= */

async function loadEncryptedVault() {
    if (!currentVaultKey) {
        throw new Error("Chave do cofre indisponível.");
    }

    const raw = localStorage.getItem(VAULT_KEY);

    if (!raw) throw new Error("Pacote do cofre ausente. A criação automática de um cofre vazio foi bloqueada.");

    const pack = JSON.parse(raw);

    if (!pack || pack.format !== "Origon58 Encrypted Vault" || pack.version !== VAULT_VERSION || !pack.cipher || pack.cipher.name !== "AES-GCM" || !isValidBase64(pack.cipher.iv, 12) || !isValidBase64(pack.cipher.ciphertext, null, 16)) {
        throw new Error("Formato do cofre inválido.");
    }

    const plaintext = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: base64ToBytes(pack.cipher.iv)
        },
        currentVaultKey,
        base64ToBytes(pack.cipher.ciphertext)
    );

    const payload = JSON.parse(TEXT_DECODER.decode(plaintext));

    if (
        !payload ||
        payload.version !== VAULT_VERSION ||
        !Array.isArray(payload.items) ||
        payload.items.length > 10000 ||
        !payload.items.every(isValidEncItem)
    ) {
        throw new Error("Dados do cofre inválidos ou incompatíveis.");
    }

    currentVaultData = payload.items;
}


/* =========================================================
   MOSTRAR COFRE
   ========================================================= */

function renderVault() {
    dataList.innerHTML = "";
    dataCount.textContent = String(currentVaultData.length);

    if (currentVaultData.length === 0) {
        const empty = document.createElement("p");
        empty.className = "panel-description";
        empty.textContent = "Nenhum dado criptografado no cofre.";
        dataList.appendChild(empty);
        return;
    }

    currentVaultData.forEach((item, index) => {
        dataList.appendChild(createDataCard(item, index));
    });
}


/* =========================================================
   CARTÃO DE DADO
   ========================================================= */

function createDataCard(item, index) {
    const card = document.createElement("article");
    card.className = "data-card";

    const title = document.createElement("h3");
    title.textContent = item.title || `Dado ${index + 1}`;

    const status = document.createElement("p");
    status.className = "panel-description";
    status.textContent = "🔐 Informação criptografada";

    const actions = document.createElement("div");
    actions.className = "data-actions";

    const decryptButton = createButton(
        "🔓 DESCRIPTOGRAFAR",
        "secondary-button",
        () => decryptVaultItem(index)
    );

    const saveButton = createButton(
        "💾 SALVAR .ENC",
        "secondary-button",
        () => saveVaultItemAsEnc(index)
    );

    const deleteButton = createButton(
        "🗑️ EXCLUIR",
        "danger-button",
        () => deleteVaultItem(index)
    );

    actions.append(decryptButton, saveButton, deleteButton);
    card.append(title, status, actions);

    return card;
}

function createButton(text, className, callback) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.textContent = text;
    button.addEventListener("click", callback);
    return button;
}


/* =========================================================
   MODAL DE ADIÇÃO
   ========================================================= */

function openAddDataModal() {
    resetAddDataForm();
    addDataModal.classList.remove("hidden");
}

function closeAddDataModal() {
    addDataModal.classList.add("hidden");
    resetAddDataForm();
}

function resetAddDataForm() {
    newDataText.value = "";
    newDataPassword.value = "";
    newDataPasswordConfirm.value = "";

    removeSelectedPhoto();
    clearMessage(addDataMessage);
}


/* =========================================================
   SELECIONAR FOTO
   ========================================================= */

function handlePhotoSelection() {
    clearMessage(addDataMessage);

    const file = newDataPhoto.files[0];

    if (!file) {
        removeSelectedPhoto();
        return;
    }

    if (!file.type.startsWith("image/")) {
        removeSelectedPhoto();
        setMessage(addDataMessage, "Selecione um arquivo de imagem.", "error");
        return;
    }

    if (file.size > MAX_PHOTO_SIZE) {
        removeSelectedPhoto();
        setMessage(
            addDataMessage,
            "A foto ultrapassa o limite de 2 MB. Escolha uma imagem menor.",
            "error"
        );
        return;
    }

    if (photoPreviewUrl) {
        URL.revokeObjectURL(photoPreviewUrl);
    }

    photoPreviewUrl = URL.createObjectURL(file);

    newDataPhotoName.textContent = file.name;
    newDataPhotoPreview.src = photoPreviewUrl;
    newDataPhotoPreviewContainer.classList.remove("hidden");
}

function removeSelectedPhoto() {
    if (photoPreviewUrl) {
        URL.revokeObjectURL(photoPreviewUrl);
        photoPreviewUrl = null;
    }

    newDataPhoto.value = "";
    newDataPhotoName.textContent = "";
    newDataPhotoPreview.removeAttribute("src");
    newDataPhotoPreviewContainer.classList.add("hidden");
}


/* =========================================================
   CRIPTOGRAFAR NOVO DADO
   ========================================================= */

async function handleEncryptNewData() {
    clearMessage(addDataMessage);

    const text = newDataText.value;
    const password = newDataPassword.value;
    const confirmation = newDataPasswordConfirm.value;
    const photoFile = newDataPhoto.files[0];

    if (!text.trim() && !photoFile) {
        setMessage(addDataMessage, "Digite um texto ou selecione uma foto.", "error");
        return;
    }

    if (!password) {
        setMessage(addDataMessage, "Crie uma senha para este dado.", "error");
        return;
    }

    if (password !== confirmation) {
        setMessage(addDataMessage, "As senhas deste dado não conferem.", "error");
        return;
    }

    if (photoFile && photoFile.size > MAX_PHOTO_SIZE) {
        setMessage(addDataMessage, "A foto ultrapassa o limite de 2 MB.", "error");
        return;
    }

    if (photoFile && !photoFile.type.startsWith("image/")) {
        setMessage(addDataMessage, "O arquivo selecionado não é uma imagem.", "error");
        return;
    }

    encryptDataButton.disabled = true;
    activeOperations++;

    try {
        let photo = null;

        if (photoFile) {
            const bytes = new Uint8Array(await photoFile.arrayBuffer());

            photo = {
                name: photoFile.name,
                mimeType: photoFile.type || "image/jpeg",
                dataBase64: bytesToBase64(bytes)
            };
        }

        const cleanText = text.trim();

        const payload = {
            marker: "Origon58Payload",
            version: 1,
            kind: photo && cleanText ? "photo+text" : photo ? "photo" : "text",
            text: cleanText,
            photo
        };

        const itemTitle = photo
            ? (cleanText ? "Foto + texto" : "Foto protegida")
            : "Texto protegido";
        const encryptedItem = await encryptIndividualItem(
            JSON.stringify(payload),
            password,
            itemTitle
        );

        currentVaultData.push(encryptedItem);

        try {
            await saveEncryptedVault();
        } catch (saveError) {
            currentVaultData.pop();
            throw saveError;
        }

        closeAddDataModal();
        renderVault();
    } catch (error) {
        console.error("Erro ao criptografar dado:", error);

        const message = error && error.name === "QuotaExceededError"
            ? "O armazenamento do navegador está cheio. Exporte e exclua dados antigos."
            : "Não foi possível criptografar o dado.";

        setMessage(addDataMessage, message, "error");
    } finally {
        activeOperations = Math.max(0, activeOperations - 1);
        markActivity();
        encryptDataButton.disabled = false;
    }
}


/* =========================================================
   CRIPTOGRAFIA INDIVIDUAL
   ========================================================= */

async function encryptIndividualItem(text, password, titleLabel = null) {
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const id = createRandomId(), createdAt = new Date().toISOString(), title = titleLabel || `Dado ${id}`;
    const kdf = { name: "PBKDF2", hash: "SHA-256", iterations: ITEM_PBKDF2_ITERATIONS, salt: bytesToBase64(salt) };
    const cipher = { name: "AES-GCM", iv: bytesToBase64(iv) };
    const metadata = { format: "Origon58 Secure Item", version: ITEM_VERSION, id, title, createdAt, kdf, cipher };
    const key = await deriveItemKey(password, salt, ITEM_PBKDF2_ITERATIONS);
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: TEXT_ENCODER.encode(JSON.stringify(metadata)) }, key, TEXT_ENCODER.encode(text));
    return { ...metadata, ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
}

async function deriveItemKey(password, salt, iterations = PBKDF2_ITERATIONS) {
    const material = await crypto.subtle.importKey(
        "raw",
        TEXT_ENCODER.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt,
            iterations: PBKDF2_ITERATIONS,
            hash: "SHA-256"
        },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}


/* =========================================================
   DESCRIPTOGRAFAR DADO DO COFRE
   ========================================================= */

function decryptVaultItem(index) {
    const item = currentVaultData[index];
    if (!item) return;
    pendingDecryptItemIndex = index;
    decryptItemTitle.textContent = item.title || "Descriptografar dado";
    decryptItemPassword.value = "";
    clearMessage(decryptItemMessage);
    decryptItemModal.classList.remove("hidden");
    setTimeout(() => decryptItemPassword.focus(), 50);
}

function closeDecryptItemModal() {
    decryptItemModal.classList.add("hidden");
    decryptItemPassword.value = "";
    clearMessage(decryptItemMessage);
    pendingDecryptItemIndex = null;
}

async function handleDecryptVaultItem() {
    const index = pendingDecryptItemIndex;
    const item = currentVaultData[index];
    const password = decryptItemPassword.value;
    clearMessage(decryptItemMessage);
    if (!item) {
        closeDecryptItemModal();
        return;
    }
    if (!password) {
        setMessage(decryptItemMessage, "Digite a senha deste dado.", "error");
        return;
    }
    confirmDecryptItemButton.disabled = true;
    try {
        const plaintext = await decryptIndividualItem(item, password);
        closeDecryptItemModal();
        showDecryptedData(item, plaintext);
    } catch (error) {
        console.error("Erro ao descriptografar:", error);
        setMessage(decryptItemMessage, "Senha incorreta ou dado inválido. Confira a senha e tente novamente.", "error");
        decryptItemPassword.value = "";
        decryptItemPassword.focus();
    } finally {
        confirmDecryptItemButton.disabled = false;
    }
}

async function decryptIndividualItem(item, password) {
    if (!isValidEncItem(item)) throw new Error("Formato de dado inválido.");
    const salt = base64ToBytes(item.kdf.salt), iv = base64ToBytes(item.cipher.iv), ciphertext = base64ToBytes(item.ciphertext);
    const legacy = item.version === LEGACY_ITEM_VERSION;
    const key = await deriveItemKey(password, salt, legacy ? PBKDF2_ITERATIONS : ITEM_PBKDF2_ITERATIONS);
    const params = { name: "AES-GCM", iv };
    if (!legacy) params.additionalData = TEXT_ENCODER.encode(JSON.stringify({ format: item.format, version: item.version, id: item.id, title: item.title, createdAt: item.createdAt, kdf: item.kdf, cipher: item.cipher }));
    return TEXT_DECODER.decode(await crypto.subtle.decrypt(params, key, ciphertext));
}


/* =========================================================
   LER CONTEÚDO DESCRIPTOGRAFADO

   Itens antigos continham texto simples. Se o texto
   descriptografado não for nosso envelope, ele é exibido
   como texto antigo.
   ========================================================= */

function parseDecryptedPayload(plaintext) {
    try {
        const parsed = JSON.parse(plaintext);

        if (
            parsed &&
            parsed.marker === "Origon58Payload" &&
            parsed.version === 1
        ) {
            return parsed;
        }
    } catch (_) {
        // Texto antigo, sem envelope JSON.
    }

    return {
        marker: "Origon58Payload",
        version: 1,
        kind: "text",
        text: plaintext,
        photo: null
    };
}


/* =========================================================
   MOSTRAR TEXTO E/OU FOTO
   ========================================================= */

function showDecryptedData(item, plaintext) {
    const payload = parseDecryptedPayload(plaintext);

    const modal = document.createElement("div");
    modal.className = "modal";

    const box = document.createElement("div");
    box.className = "modal-box";

    const eyebrow = document.createElement("span");
    eyebrow.className = "eyebrow";
    eyebrow.textContent = "CONTEÚDO DESCRIPTOGRAFADO";

    const title = document.createElement("h2");
    title.textContent = item.title || "Dado";

    const content = document.createElement("div");
    content.className = "result-text";

    appendPayloadContent(content, payload);

    const close = createButton("FECHAR", "secondary-button", () => {
        if (resultPhotoUrl) {
            URL.revokeObjectURL(resultPhotoUrl);
            resultPhotoUrl = null;
        }

        modal.remove();
    });

    box.append(eyebrow, title, content, close);
    modal.appendChild(box);
    document.body.appendChild(modal);
}

function appendPayloadContent(container, payload) {
    container.replaceChildren();

    if (payload.text) {
        const text = document.createElement("p");
        text.textContent = payload.text;
        container.appendChild(text);
    }

    if (payload.photo && payload.photo.dataBase64) {
        const image = document.createElement("img");
        image.alt = payload.photo.name || "Foto descriptografada";
        image.className = "decrypted-photo";

        const bytes = base64ToBytes(payload.photo.dataBase64);
        const blob = new Blob([bytes], {
            type: payload.photo.mimeType || "image/jpeg"
        });

        if (resultPhotoUrl) {
            URL.revokeObjectURL(resultPhotoUrl);
        }

        resultPhotoUrl = URL.createObjectURL(blob);
        image.src = resultPhotoUrl;

        container.appendChild(image);

        if (payload.photo.name) {
            const name = document.createElement("p");
            name.className = "panel-description";
            name.textContent = payload.photo.name;
            container.appendChild(name);
        }
    }
}


/* =========================================================
   EXPORTAR ARQUIVO .ENC
   ========================================================= */

async function saveVaultItemAsEnc(index) {
    const item = currentVaultData[index];
    if (!item) return;

    try {
        const content = JSON.stringify(item, null, 2);

        const blob = new Blob([content], {
            type: "application/octet-stream"
        });

        const fileName = `origon58-${item.id}.enc`;

        if ("showSaveFilePicker" in window) {
            const handle = await window.showSaveFilePicker({
                suggestedName: fileName,
                types: [{
                    description: "Arquivo criptografado Origon58",
                    accept: {
                        "application/octet-stream": [".enc"]
                    }
                }]
            });

            const writable = await handle.createWritable();
            await writable.write(blob);
            await writable.close();

            showAppNotice("Arquivo .enc salvo com sucesso! 💾");
            return;
        }

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = fileName;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(() => URL.revokeObjectURL(url), 1500);

        showAppNotice("Arquivo .enc criado com sucesso! 💾");
    } catch (error) {
        if (error && error.name === "AbortError") return;

        console.error("Erro ao salvar .enc:", error);
        showAppNotice("Não foi possível salvar o arquivo .enc.");
    }
}


/* =========================================================
   EXCLUIR DADO
   ========================================================= */

async function deleteVaultItem(index) {
    const item = currentVaultData[index];
    if (!item) return;

    if (!(await confirmApp("Deseja realmente excluir este dado do cofre?", "Excluir informação", "EXCLUIR"))) return;

    const removed = currentVaultData.splice(index, 1)[0];

    try {
        await saveEncryptedVault();
        renderVault();
    } catch (error) {
        currentVaultData.splice(index, 0, removed);

        console.error("Erro ao excluir dado:", error);
        showAppNotice("Não foi possível atualizar o cofre.");
    }
}


/* =========================================================
   LIMPAR COFRE
   ========================================================= */

function openClearVaultModal() {
    clearVaultPassword.value = "";
    clearVaultPasswordConfirm.value = "";
    clearMessage(clearVaultMessage);
    clearVaultModal.classList.remove("hidden");
}

function closeClearVaultModal() {
    clearVaultModal.classList.add("hidden");
    clearVaultPassword.value = "";
    clearVaultPasswordConfirm.value = "";
    clearMessage(clearVaultMessage);
}

async function handleClearVault() {
    clearMessage(clearVaultMessage);

    const password = clearVaultPassword.value;
    const confirmation = clearVaultPasswordConfirm.value;

    if (!password) {
        setMessage(clearVaultMessage, "Informe uma senha.", "error");
        return;
    }

    if (password !== confirmation) {
        setMessage(clearVaultMessage, "As senhas não conferem.", "error");
        return;
    }

    const config = loadConfig();

    if (!config) {
        setMessage(clearVaultMessage, "Configuração não encontrada.", "error");
        return;
    }

    try {
        const valid = await verifyAnyAccessPassword(password, config);

        if (!valid) {
            setMessage(clearVaultMessage, "Senha de limpeza incorreta.", "error");
            return;
        }

        if (!(await confirmApp("Tem certeza? Todos os dados do cofre serão apagados.", "Apagar conteúdo do cofre", "APAGAR TUDO"))) {
            return;
        }

        const previousData = currentVaultData;
        currentVaultData = [];

        try {
            await saveEncryptedVault();
        } catch (error) {
            currentVaultData = previousData;
            throw error;
        }

        closeClearVaultModal();
        renderVault();
        showAppNotice("Cofre limpo com sucesso.");
    } catch (error) {
        console.error("Erro ao limpar cofre:", error);
        setMessage(clearVaultMessage, "Não foi possível limpar o cofre.", "error");
    }
}

async function verifyAnyAccessPassword(password, config) {
    for (const verifier of config.passwordVerifiers) {
        if (await verifyPassword(password, verifier)) {
            return true;
        }
    }

    return false;
}


/* =========================================================
   LIMPAR TEMPORÁRIOS
   ========================================================= */

function clearTemporaryState() {
    temporaryBackupData = null;

    savedDataFile.value = "";
    savedDataPassword.value = "";

    clearSavedDataResult();
    clearMessage(decryptSavedMessage);

    showAppNotice("Dados temporários do backup foram excluídos.");
}

function clearSavedDataResult() {
    if (resultPhotoUrl) {
        URL.revokeObjectURL(resultPhotoUrl);
        resultPhotoUrl = null;
    }

    savedDataResultText.replaceChildren();
    savedDataResult.classList.add("hidden");
}


/* =========================================================
   ABRIR / FECHAR DESCRIPTOGRAFIA DE .ENC
   ========================================================= */

function openDecryptSavedModal() {
    savedDataFile.value = "";
    savedDataPassword.value = "";
    clearSavedDataResult();
    clearMessage(decryptSavedMessage);

    decryptSavedModal.classList.remove("hidden");
}

function closeDecryptSavedModal() {
    decryptSavedModal.classList.add("hidden");
    savedDataFile.value = "";
    savedDataPassword.value = "";
    clearSavedDataResult();
    clearMessage(decryptSavedMessage);
}


/* =========================================================
   DESCRIPTOGRAFAR ARQUIVO .ENC
   ========================================================= */

async function handleDecryptSaved() {
    clearMessage(decryptSavedMessage);

    const file = savedDataFile.files[0];
    const password = savedDataPassword.value;

    if (!file || !file.name.toLowerCase().endsWith(".enc")) {
        setMessage(decryptSavedMessage, "Selecione um arquivo .enc.", "error");
        return;
    }

    if (!password) {
        setMessage(decryptSavedMessage, "Informe a senha deste dado.", "error");
        return;
    }

    confirmDecryptSavedButton.disabled = true;

    try {
        if (file.size > MAX_ENC_FILE_SIZE) throw new Error("Arquivo excede o limite de 10 MB.");
        const item = JSON.parse(await file.text());

        const plaintext = await decryptIndividualItem(item, password);
        const payload = parseDecryptedPayload(plaintext);

        clearSavedDataResult();
        appendPayloadContent(savedDataResultText, payload);

        savedDataResult.classList.remove("hidden");

        setMessage(
            decryptSavedMessage,
            "Dado descriptografado com sucesso!",
            "success"
        );
    } catch (error) {
        console.error("Erro ao descriptografar .enc:", error);

        clearSavedDataResult();

        setMessage(
            decryptSavedMessage,
            "Senha incorreta ou arquivo .enc inválido.",
            "error"
        );
    } finally {
        savedDataPassword.value = "";
        confirmDecryptSavedButton.disabled = false;
    }
}


/* =========================================================
   BLOQUEAR / SAIR
   ========================================================= */

function lockVault() {
    clearTimeout(idleTimer); idleTimer = null;
    clearPersistedUnlockedSession();
    currentVaultKey = null;
    currentVaultSalt = null;
    currentVaultData = [];

    resetAddDataForm();
    closeClearVaultModal();
    closeDecryptSavedModal();
    closeAllDecryptedViews();

    loginForm.reset();
    hideAllScreens();
    showScreen(loginScreen);
}


/* =========================================================
   MENSAGENS
   ========================================================= */

function setMessage(element, text, type) {
    if (!element) return;

    element.textContent = text;
    element.classList.remove("success", "error");

    if (type) {
        element.classList.add(type);
    }
}

function clearMessage(element) {
    if (!element) return;

    element.textContent = "";
    element.classList.remove("success", "error");
}


/* =========================================================
   UTILITÁRIOS
   ========================================================= */

function createRandomId() {
    const bytes = crypto.getRandomValues(new Uint8Array(6));

    return Array.from(
        bytes,
        byte => byte.toString(16).padStart(2, "0")
    ).join("");
}

function bytesToBase64(bytes) {
    let binary = "";
    const chunkSize = 0x8000;

    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(
            ...bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
        );
    }

    return btoa(binary);
}

function base64ToBytes(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

function constantTimeEqual(a, b) {
    if (a.length !== b.length) return false;

    let result = 0;

    for (let i = 0; i < a.length; i++) {
        result |= a[i] ^ b[i];
    }

    return result === 0;
}


function isValidBase64(value, exactLength = null, minLength = 0) {
    if (typeof value !== "string" || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return false;
    try { const n = atob(value).length; return (exactLength === null || n === exactLength) && n >= minLength; } catch (_) { return false; }
}
function isValidPasswordVerifier(v) {
    return !!v && v.algorithm === "PBKDF2" && v.hash === "SHA-256" && Number.isInteger(v.iterations) && v.iterations >= 100000 && v.iterations <= 1000000 && isValidBase64(v.salt, 16) && isValidBase64(v.verifier, 32);
}
function isValidEncItem(item) {
    if (!item || typeof item !== "object" || item.format !== "Origon58 Secure Item" || ![LEGACY_ITEM_VERSION, ITEM_VERSION].includes(item.version) ||
        typeof item.id !== "string" || !/^[a-f0-9]{12}$/i.test(item.id) || typeof item.title !== "string" || item.title.length > 200 ||
        typeof item.createdAt !== "string" || Number.isNaN(Date.parse(item.createdAt)) || !item.kdf || item.kdf.name !== "PBKDF2" || item.kdf.hash !== "SHA-256" ||
        item.kdf.iterations !== (item.version === LEGACY_ITEM_VERSION ? PBKDF2_ITERATIONS : ITEM_PBKDF2_ITERATIONS) || !isValidBase64(item.kdf.salt, 16) ||
        !item.cipher || item.cipher.name !== "AES-GCM" || !isValidBase64(item.cipher.iv, 12) || !isValidBase64(item.ciphertext, null, 16)) return false;
    return true;
}
function closeAllDecryptedViews() {
    document.querySelectorAll("body > .modal").forEach(node => node.remove());
    if (resultPhotoUrl) { URL.revokeObjectURL(resultPhotoUrl); resultPhotoUrl = null; }
    if (photoPreviewUrl) { URL.revokeObjectURL(photoPreviewUrl); photoPreviewUrl = null; }
}
function getIdleTimeoutMs() {
    const allowed = [1, 5, 10, 15, 30];
    try { const n = JSON.parse(localStorage.getItem(SECURITY_SETTINGS_KEY) || "{}").idleMinutes; return allowed.includes(n) ? n * 60000 : 300000; } catch (_) { return 300000; }
}
function saveIdleTimeoutSetting() {
    const idleMinutes = Number(idleTimeoutSelect.value);
    if (![1, 5, 10, 15, 30].includes(idleMinutes)) return;
    localStorage.setItem(SECURITY_SETTINGS_KEY, JSON.stringify({ idleMinutes }));
    if (idleTimeoutStatus) idleTimeoutStatus.textContent = "Configuração salva: o cofre bloqueará após " + idleMinutes + (idleMinutes === 1 ? " minuto" : " minutos") + " sem atividade.";
    resetIdleTimer();
}
function openSettingsScreen() {
    if (!currentVaultKey) return;
    sessionStorage.setItem("origon58_session_screen_v1", "settings");
    idleTimeoutSelect.value = String(getIdleTimeoutMs() / 60000);
    if (idleTimeoutStatus) idleTimeoutStatus.textContent = "Tempo atual: " + (getIdleTimeoutMs() / 60000) + ((getIdleTimeoutMs() / 60000) === 1 ? " minuto." : " minutos.");
    showScreen(settingsScreen);
}
function registerIdleLock() {
    idleTimeoutSelect.value = String(getIdleTimeoutMs() / 60000);
    if (idleTimeoutStatus) idleTimeoutStatus.textContent = "Tempo atual: " + (getIdleTimeoutMs() / 60000) + " minutos.";
    ["pointerdown", "keydown", "touchstart", "click"].forEach(type => document.addEventListener(type, markActivity, { passive: true }));
    document.addEventListener("visibilitychange", () => {
        if (document.hidden) hiddenAt = Date.now();
        else { const elapsed = hiddenAt === null ? 0 : Date.now() - hiddenAt; hiddenAt = null; if (currentVaultKey && elapsed >= getIdleTimeoutMs()) lockVault(); else resetIdleTimer(); }
    });
}
function markActivity() { if (!currentVaultKey || document.hidden) return; lastActivityAt = Date.now(); sessionStorage.setItem(SESSION_ACTIVITY_KEY, String(lastActivityAt)); resetIdleTimer(); }
function resetIdleTimer() {
    clearTimeout(idleTimer); if (!currentVaultKey) return;
    idleTimer = setTimeout(() => { if (activeOperations > 0) { lastActivityAt = Date.now(); resetIdleTimer(); return; } if (currentVaultKey) lockVault(); }, Math.max(0, getIdleTimeoutMs() - (Date.now() - lastActivityAt)));
}
async function deriveBackupKey(password, salt) {
    const material = await crypto.subtle.importKey("raw", TEXT_ENCODER.encode(password), "PBKDF2", false, ["deriveKey"]);
    return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: BACKUP_PBKDF2_ITERATIONS, hash: "SHA-256" }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function exportFullBackup() {
    if (!currentVaultKey || !Array.isArray(currentVaultData)) return;
    const password = await promptApp("Crie uma senha exclusiva para este backup (mínimo 12 caracteres).", "Senha do backup", "password");
    if (password === null) return;
    const confirmation = await promptApp("Digite novamente a senha exclusiva do backup.", "Confirmar senha", "password");
    if (password.length < 12 || password !== confirmation) { showAppNotice("A senha precisa ter pelo menos 12 caracteres e as confirmações devem ser iguais."); return; }
    exportBackupButton.disabled = true; activeOperations++;
    try {
        const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12)), key = await deriveBackupKey(password, salt);
        const aad = TEXT_ENCODER.encode(JSON.stringify({ format: "Origon58 Full Vault Backup", version: 1, kdf: "PBKDF2-SHA-256", iterations: BACKUP_PBKDF2_ITERATIONS, cipher: "AES-256-GCM" }));
        const payload = { format: "Origon58 Full Vault Backup", version: 1, createdAt: new Date().toISOString(), items: currentVaultData };
        const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, TEXT_ENCODER.encode(JSON.stringify(payload)));
        const backup = { format: "Origon58 Full Vault Backup", version: 1, kdf: { name: "PBKDF2", hash: "SHA-256", iterations: BACKUP_PBKDF2_ITERATIONS, salt: bytesToBase64(salt) }, cipher: { name: "AES-GCM", iv: bytesToBase64(iv) }, aadVersion: 1, ciphertext: bytesToBase64(new Uint8Array(ciphertext)) };
        const backupBlob = new Blob([JSON.stringify(backup, null, 2)], { type: "application/octet-stream" });
        if (backupBlob.size > MAX_BACKUP_FILE_SIZE) { showAppNotice("O backup ultrapassa o limite de 25 MB para restauração. Exporte os itens em arquivos .ENC individuais."); return; }
        const url = URL.createObjectURL(backupBlob);
        const link = document.createElement("a"); link.href = url; link.download = "origon58-backup.obk"; document.body.appendChild(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
        showAppNotice("Backup criptografado exportado. Guarde o arquivo e a senha separadamente.");
    } catch (error) { console.error("Falha no backup:", error); showAppNotice("Não foi possível criar o backup."); }
    finally { activeOperations = Math.max(0, activeOperations - 1); exportBackupButton.disabled = false; markActivity(); }
}
async function importFullBackup() {
    const file = backupFileInput.files[0]; backupFileInput.value = ""; if (!file) return;
    if (file.size > MAX_BACKUP_FILE_SIZE) { showAppNotice("Backup excede 25 MB."); return; }
    const password = await promptApp("Informe a senha usada para criptografar este backup.", "Abrir backup", "password");
    if (password === null || !password) return;
    importBackupButton.disabled = true; activeOperations++;
    try {
        const backup = JSON.parse(await file.text());
        if (!backup || backup.format !== "Origon58 Full Vault Backup" || backup.version !== 1 || backup.aadVersion !== 1 || !backup.kdf || backup.kdf.name !== "PBKDF2" || backup.kdf.hash !== "SHA-256" || backup.kdf.iterations !== BACKUP_PBKDF2_ITERATIONS || !isValidBase64(backup.kdf.salt, 16) || !backup.cipher || backup.cipher.name !== "AES-GCM" || !isValidBase64(backup.cipher.iv, 12) || !isValidBase64(backup.ciphertext, null, 16)) throw new Error("Estrutura inválida.");
        const key = await deriveBackupKey(password, base64ToBytes(backup.kdf.salt));
        const aad = TEXT_ENCODER.encode(JSON.stringify({ format: "Origon58 Full Vault Backup", version: 1, kdf: "PBKDF2-SHA-256", iterations: BACKUP_PBKDF2_ITERATIONS, cipher: "AES-256-GCM" }));
        const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: base64ToBytes(backup.cipher.iv), additionalData: aad }, key, base64ToBytes(backup.ciphertext));
        const payload = JSON.parse(TEXT_DECODER.decode(plain));
        if (!payload || payload.format !== "Origon58 Full Vault Backup" || payload.version !== 1 || !Array.isArray(payload.items) || payload.items.length > 10000 || !payload.items.every(isValidEncItem)) throw new Error("Conteúdo inválido.");
        if (!(await confirmApp("O backup contém " + payload.items.length + " item(ns) e substituirá o conteúdo atual. Uma cópia local será preservada. Continuar?", "Restaurar backup", "SUBSTITUIR COFRE"))) return;
        const oldRaw = localStorage.getItem(VAULT_KEY), oldData = currentVaultData;
        if (oldRaw !== null) localStorage.setItem(VAULT_KEY + "_recovery_" + Date.now(), oldRaw);
        currentVaultData = payload.items;
        try { await saveEncryptedVault(); await loadEncryptedVault(); renderVault(); }
        catch (error) { currentVaultData = oldData; if (oldRaw === null) localStorage.removeItem(VAULT_KEY); else localStorage.setItem(VAULT_KEY, oldRaw); throw error; }
        showAppNotice("Backup restaurado. O pacote anterior foi preservado localmente para reversão.");
    } catch (error) { console.error("Falha ao importar backup:", error); showAppNotice("Backup inválido, corrompido ou senha incorreta. O cofre atual não foi alterado."); }
    finally { activeOperations = Math.max(0, activeOperations - 1); importBackupButton.disabled = false; markActivity(); }
}
