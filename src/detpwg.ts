import { argon2id } from 'hash-wasm';

// --- MODELS ---

export class RuneSet {
    set: Set<string>;

    constructor(chars: string, exclude?: RuneSet) {
        this.set = new Set(chars.split(''));
        if (exclude) {
            for (const char of exclude.set) {
                this.set.delete(char);
            }
        }
    }

    exclude(rs: RuneSet) {
        for (const char of rs.set) {
            this.set.delete(char);
        }
    }

    clone(): RuneSet {
        const c = new RuneSet("");
        c.set = new Set(this.set);
        return c;
    }

    pool(): string[] {
        return Array.from(this.set).sort();
    }

    toString(): string {
        return this.pool().join('');
    }
}

export class CharSet {
    constructor(public name: string, public runeSet: RuneSet) {}

    clone(): CharSet {
        return new CharSet(this.name, this.runeSet.clone());
    }
}

export const Digits = new CharSet("digits", new RuneSet("0123456789"));
export const Lowers = new CharSet("lowercase", new RuneSet("abcdefghijklmnopqrstuvwxyz"));
export const Uppers = new CharSet("uppercase", new RuneSet("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
export const Specials = new CharSet("specials", new RuneSet("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"));

export const DefaultAlphabet = [Digits, Lowers, Uppers, Specials];

export class Login {
    constructor(
        public service: string,
        public login: string,
        public info: string = "account on service",
        public counter: number = 1
    ) {}

    salt(): Uint8Array {
        const str = `${this.service}\n${this.info}\n${this.login}\n${this.counter}`;
        return new TextEncoder().encode(str);
    }
}

export class AlphabetConfig {
    constructor(
        public exclude: string = "",
        public includeLowercase: boolean = true,
        public includeUppercase: boolean = true,
        public includeDigits: boolean = true,
        public includeSpecial: boolean = true
    ) {}

    buildAlphabet(): CharSet[] {
        const alphabet: CharSet[] = [];
        const excluded = new RuneSet(this.exclude);

        if (this.includeDigits) {
            const digits = Digits.clone();
            digits.runeSet.exclude(excluded);
            alphabet.push(digits);
        }
        if (this.includeLowercase) {
            const lowers = Lowers.clone();
            lowers.runeSet.exclude(excluded);
            alphabet.push(lowers);
        }
        if (this.includeUppercase) {
            const uppers = Uppers.clone();
            uppers.runeSet.exclude(excluded);
            alphabet.push(uppers);
        }
        if (this.includeSpecial) {
            const specials = Specials.clone();
            specials.runeSet.exclude(excluded);
            alphabet.push(specials);
        }

        return alphabet;
    }
}

// Утилиты массивов из Go
function swapAndPop<T>(arr: T[], i: number): [T[], T] {
    const last = arr.length - 1;
    if (last < 0) throw new Error("pop from empty slice");
    
    if (i !== last) {
        const temp = arr[i];
        arr[i] = arr[last];
        arr[last] = temp;
    }
    const popped = arr.pop() as T;
    return [arr, popped];
}

function swapToBack<T>(arr: T[], i: number, e: T): T[] {
    if (i < 0 || i > arr.length) throw new Error("index out of range");
    if (i === arr.length) {
        arr.push(e);
        return arr;
    }
    arr.push(arr[i]);
    arr[i] = e;
    return arr;
}

// --- LIB ---

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
    const key = await crypto.subtle.importKey("raw", ikm, { name: "HKDF" }, false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt, info },
        key,
        length * 8
    );
    return new Uint8Array(bits);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
    let hex = '0x';
    for (const b of bytes) hex += b.toString(16).padStart(2, '0');
    return BigInt(hex);
}

export async function generateMasterKey(master: string, password: string): Promise<Uint8Array> {
    const enc = new TextEncoder();
    const salt = await hkdf(
        enc.encode(master), 
        enc.encode("deterministic password generation"), 
        enc.encode("master key salt expand"), 
        16
    );

    const hashHex = await argon2id({
        password: password,
        salt: salt,
        iterations: 3,
        memorySize: 256 * 1024,
        parallelism: 4,
        hashLength: 32,
        outputType: 'hex'
    });

    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
        key[i] = parseInt(hashHex.substring(i * 2, i * 2 + 2), 16);
    }
    return key;
}

export async function generatePasswordEntropy(key: Uint8Array, login: Login): Promise<Uint8Array> {
    const enc = new TextEncoder();
    return await hkdf(key, login.salt(), enc.encode("password entropy generation"), 128);
}

export function renderPassword(entropy: Uint8Array, alphabet: CharSet[], length: number): string {
    if (length < alphabet.length) {
        throw new Error("password length must be greater than or equal to count of charsets");
    }

    if (alphabet.length === 0) throw new Error("no charsets in alphabet");
    let poolSize = 0;
    const globalPoolSet = new Set<string>();

    for (const cs of alphabet) {
        if (cs.runeSet.set.size === 0) throw new Error(`no chars in charset ${cs.name}`);
        for (const char of cs.runeSet.set) {
            if (globalPoolSet.has(char)) throw new Error(`intersects char ${char} in charset ${cs.name}`);
            globalPoolSet.add(char);
        }
        poolSize += cs.runeSet.set.size;
    }

    const pool = Array.from(globalPoolSet).sort();
    let currentAlphabet = alphabet.map(cs => cs.clone());
    let intEntropy = bytesToBigInt(entropy);
    let password: string[] = [];

    while (length - password.length !== currentAlphabet.length) {
        const base = BigInt(pool.length);
        const index = intEntropy % base;
        intEntropy = intEntropy / base;
        
        const r = pool[Number(index)];
        password.push(r);

        for (let i = 0; i < currentAlphabet.length; i++) {
            if (currentAlphabet[i].runeSet.set.has(r)) {
                [currentAlphabet] = swapAndPop(currentAlphabet, i);
                break;
            }
        }
    }

    if (currentAlphabet.length !== 0) {
        let sets = currentAlphabet.map(cs => cs.runeSet.toString()).sort();
        let setStr = "";

        while (sets.length !== 0) {
            let base = BigInt(sets.length);
            let index = intEntropy % base;
            intEntropy = intEntropy / base;
            [sets, setStr] = swapAndPop(sets, Number(index));
            
            const pPool = setStr.split('');
            base = BigInt(pPool.length);
            index = intEntropy % base;
            intEntropy = intEntropy / base;
            const r = pPool[Number(index)];

            base = BigInt(password.length + 1);
            index = intEntropy % base;
            intEntropy = intEntropy / base;
            password = swapToBack(password, Number(index), r);
        }
    }

    if (intEntropy < (1n << 128n)) {
        throw new Error("entropy is over");
    }

    return password.join('');
}

export async function generatePassword(key: Uint8Array, login: Login, alphabet: CharSet[], length: number): Promise<string> {
    const entropy = await generatePasswordEntropy(key, login);
    return renderPassword(entropy, alphabet, length);
}
