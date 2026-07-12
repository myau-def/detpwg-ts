import { generateMasterKey, generatePassword, Login, AlphabetConfig, CharSet } from './detpwg';

// --- СОСТОЯНИЕ ---
let cachedMasterKey: Uint8Array | null = null;
let masterInputTimeout: ReturnType<typeof setTimeout> | null = null;
let isVisualMode = false; // Режим просмотра по умолчанию будет выставляться при загрузке
let currentActiveLoginId: string | null = null; // Для подсветки в менеджере

interface SavedLogin {
    id: string;
    service: string;
    login: string;
    counter: number;
    length: number;
    exclude: string;
    incLowers: boolean;
    incUppers: boolean;
    incDigits: boolean;
    incSpecials: boolean;
}

const el = {
    masterName: document.getElementById('masterName') as HTMLInputElement,
    masterPass: document.getElementById('masterPass') as HTMLInputElement,
    fingerprint: document.getElementById('fingerprint') as HTMLDivElement,
    
    service: document.getElementById('service') as HTMLInputElement,
    login: document.getElementById('login') as HTMLInputElement,
    counter: document.getElementById('counter') as HTMLInputElement,
    length: document.getElementById('length') as HTMLInputElement,
    exclude: document.getElementById('excludeChars') as HTMLInputElement,
    incLowers: document.getElementById('incLowers') as HTMLInputElement,
    incUppers: document.getElementById('incUppers') as HTMLInputElement,
    incDigits: document.getElementById('incDigits') as HTMLInputElement,
    incSpecials: document.getElementById('incSpecials') as HTMLInputElement,
    
    alphabetDisplay: document.getElementById('alphabetDisplay') as HTMLDivElement,
    resultPass: document.getElementById('resultPass') as HTMLInputElement,
    
    editBtn: document.getElementById('editBtn') as HTMLButtonElement,
    saveLoginBtn: document.getElementById('saveLoginBtn') as HTMLButtonElement,
    cancelBtn: document.getElementById('cancelBtn') as HTMLButtonElement,
    toggleVisibilityBtn: document.getElementById('toggleVisibilityBtn') as HTMLButtonElement,
    copyBtn: document.getElementById('copyBtn') as HTMLButtonElement,
    newLoginBtn: document.getElementById('newLoginBtn') as HTMLButtonElement,
    
    savedLoginsList: document.getElementById('savedLoginsList') as HTMLDivElement,
    noSavedMsg: document.getElementById('noSavedMsg') as HTMLParagraphElement,
};

// --- УПРАВЛЕНИЕ РЕЖИМАМИ (VIEW / EDIT) ---
function setVisualMode(visual: boolean) {
    isVisualMode = visual;
    
    // Блокируем/разблокируем поля формы
    const inputs = [el.service, el.login, el.counter, el.length, el.exclude, el.incLowers, el.incUppers, el.incDigits, el.incSpecials];
    inputs.forEach(input => input.disabled = visual);

    // Управляем видимостью кнопок в шапке
    el.editBtn.style.display = visual ? 'block' : 'none';
    el.saveLoginBtn.style.display = visual ? 'none' : 'block';
    el.cancelBtn.style.display = visual ? 'none' : 'block';
}

// --- ХЭШИРОВАНИЕ, ГЕНЕРАЦИЯ, UI ---
async function computeFingerprint(key: Uint8Array): Promise<string> {
    const hashBuffer = await crypto.subtle.digest('SHA-256', key);
    return Array.from(new Uint8Array(hashBuffer))
        .map(b => b.toString(16).padStart(2, '0'))
        .join('').substring(0, 8).toUpperCase();
}

// Отрисовка алфавита КАРТОЧКАМИ
function renderAlphabetDisplay(alphabet: CharSet[]) {
    el.alphabetDisplay.innerHTML = '';
    alphabet.forEach(cs => {
        const card = document.createElement('div');
        card.className = 'alpha-card';
        card.innerHTML = `
            <div class="alpha-title">${cs.name}</div>
            <div class="alpha-chars">${cs.runeSet.toString() || '—'}</div>
        `;
        el.alphabetDisplay.appendChild(card);
    });
}

async function updateGeneration() {
    const config = new AlphabetConfig(el.exclude.value, el.incLowers.checked, el.incUppers.checked, el.incDigits.checked, el.incSpecials.checked);
    const alphabet = config.buildAlphabet();
    renderAlphabetDisplay(alphabet);

    if (!cachedMasterKey) {
        el.resultPass.value = "";
        el.resultPass.placeholder = "Waiting for master key...";
        return;
    }

    try {
        const loginObj = new Login(el.service.value, el.login.value, "account on service", parseInt(el.counter.value) || 1);
        const password = await generatePassword(cachedMasterKey, loginObj, alphabet, parseInt(el.length.value) || 16);
        el.resultPass.value = password;
    } catch (e: any) {
        el.resultPass.value = "";
        el.resultPass.placeholder = `Error: ${e.message}`;
    }
}

function onMasterDataChange() {
    cachedMasterKey = null;
    el.fingerprint.className = "fingerprint loading";
    el.fingerprint.textContent = "COMPUTING...";
    updateGeneration();

    if (masterInputTimeout) clearTimeout(masterInputTimeout);

    const name = el.masterName.value;
    const pass = el.masterPass.value;

    if (!name || !pass) {
        el.fingerprint.className = "fingerprint empty";
        el.fingerprint.textContent = "NO KEY";
        return;
    }

    masterInputTimeout = setTimeout(async () => {
        try {
            cachedMasterKey = await generateMasterKey(name, pass);
            el.fingerprint.className = "fingerprint";
            el.fingerprint.textContent = await computeFingerprint(cachedMasterKey);
            updateGeneration();
        } catch (e) {
            el.fingerprint.className = "fingerprint empty";
            el.fingerprint.textContent = "ERROR";
        }
    }, 800);
}

// --- МЕНЕДЖЕР ЛОГИНОВ ---
function loadSavedLogins(): SavedLogin[] {
    const data = localStorage.getItem('detpwg_logins');
    return data ? JSON.parse(data) : [];
}

function saveLoginsData(logins: SavedLogin[]) {
    localStorage.setItem('detpwg_logins', JSON.stringify(logins));
    renderSavedLogins();
}

function loadLoginToUI(log: SavedLogin) {
    currentActiveLoginId = log.id;
    el.service.value = log.service;
    el.login.value = log.login;
    el.counter.value = log.counter.toString();
    el.length.value = log.length.toString();
    el.exclude.value = log.exclude;
    el.incLowers.checked = log.incLowers;
    el.incUppers.checked = log.incUppers;
    el.incDigits.checked = log.incDigits;
    el.incSpecials.checked = log.incSpecials;
    setVisualMode(true); // Включаем режим просмотра
    updateGeneration();
    renderSavedLogins(); // Обновляем подсветку активного элемента
}

function renderSavedLogins() {
    const logins = loadSavedLogins();
    el.savedLoginsList.innerHTML = '';
    
    if (logins.length === 0) {
        el.noSavedMsg.style.display = 'block';
        return;
    }
    
    el.noSavedMsg.style.display = 'none';
    
    logins.forEach(log => {
        const div = document.createElement('div');
        div.className = `saved-login ${log.id === currentActiveLoginId ? 'active' : ''}`;
        div.innerHTML = `
            <div>
                <span>${log.service}</span><br>
                <small>${log.login} (v${log.counter})</small>
            </div>
            <button class="delete-btn" data-id="${log.id}">X</button>
        `;
        
        div.addEventListener('click', (e) => {
            if ((e.target as HTMLElement).classList.contains('delete-btn')) return;
            loadLoginToUI(log);
        });

        div.querySelector('.delete-btn')!.addEventListener('click', () => {
            if(confirm('Delete this login config?')) {
                const newLogins = loadSavedLogins().filter(l => l.id !== log.id);
                if (log.id === currentActiveLoginId) currentActiveLoginId = null;
                saveLoginsData(newLogins);
            }
        });

        el.savedLoginsList.appendChild(div);
    });
}

// --- ОБРАБОТЧИКИ СОБЫТИЙ ---
el.masterName.addEventListener('input', onMasterDataChange);
el.masterPass.addEventListener('input', onMasterDataChange);

const triggerInputs = [el.service, el.login, el.counter, el.length, el.exclude, el.incLowers, el.incUppers, el.incDigits, el.incSpecials];
triggerInputs.forEach(input => {
    input.addEventListener('input', updateGeneration);
    input.addEventListener('change', updateGeneration);
});

// Кнопки управления режимами
el.editBtn.addEventListener('click', () => setVisualMode(false));
el.cancelBtn.addEventListener('click', () => {
    if (currentActiveLoginId) {
        const log = loadSavedLogins().find(l => l.id === currentActiveLoginId);
        if (log) loadLoginToUI(log); // Возвращаем сохраненные значения
        else setVisualMode(true);
    } else {
        setVisualMode(true);
    }
});

el.newLoginBtn.addEventListener('click', () => {
    currentActiveLoginId = null;
    el.service.value = "";
    el.login.value = "";
    el.counter.value = "1";
    setVisualMode(false); // Открываем для редактирования
    el.service.focus();
    updateGeneration();
    renderSavedLogins(); // Сбросит подсветку активного
});

el.saveLoginBtn.addEventListener('click', saveCurrentForm);

function saveCurrentForm() {
    if (isVisualMode) return; // Защита
    const logins = loadSavedLogins();
    const id = `${el.service.value}:${el.login.value}`;
    
    const newLogin: SavedLogin = {
        id,
        service: el.service.value,
        login: el.login.value,
        counter: parseInt(el.counter.value) || 1,
        length: parseInt(el.length.value) || 16,
        exclude: el.exclude.value,
        incLowers: el.incLowers.checked,
        incUppers: el.incUppers.checked,
        incDigits: el.incDigits.checked,
        incSpecials: el.incSpecials.checked
    };

    const existingIndex = logins.findIndex(l => l.id === id);
    if (existingIndex >= 0) logins[existingIndex] = newLogin;
    else logins.push(newLogin);

    currentActiveLoginId = id;
    saveLoginsData(logins);
    setVisualMode(true); // Переводим в ReadOnly после сохранения
}

async function copyPassword() {
    if (el.resultPass.value) {
        await navigator.clipboard.writeText(el.resultPass.value);
        const originalText = el.copyBtn.innerHTML;
        el.copyBtn.innerHTML = "Copied!";
        setTimeout(() => el.copyBtn.innerHTML = originalText, 1500);
    }
}

el.toggleVisibilityBtn.addEventListener('click', () => { el.resultPass.type = el.resultPass.type === 'password' ? 'text' : 'password'; });
el.copyBtn.addEventListener('click', copyPassword);

// --- КЕЙБИНДИНГИ (HOTKEYS) ---
document.addEventListener('keydown', (e) => {
    // Esc: Отмена редактирования или снятие фокуса
    if (e.key === 'Escape') {
        if (!isVisualMode) el.cancelBtn.click();
        (document.activeElement as HTMLElement)?.blur();
    }
    
    // Ctrl+S / Cmd+S: Сохранить
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveCurrentForm();
    }
    
    // Ctrl+E / Cmd+E: Редактировать
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        setVisualMode(false);
        el.service.focus();
    }

    // Ctrl+Shift+C / Cmd+Shift+C: Скопировать пароль
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'c') {
        e.preventDefault();
        copyPassword();
    }
});

// Инициализация
setVisualMode(true); // По умолчанию закрыто от случайного редактирования
renderSavedLogins();
updateGeneration();
