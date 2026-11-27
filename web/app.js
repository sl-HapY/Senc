/**
 * senc — CORE APPLICATION CONTROLLER
 * Monochromatic Minimalist Apple Architecture (Zero Blur, Crisp Solid Panels)
 * Preserves 100% Cryptographic Compatibility & Offline Static Operations
 */

(function () {
    'use strict';

    // Force HTTPS on GitHub Pages and production domains (Web Crypto API requires HTTPS)
    if (typeof location !== 'undefined' && location.protocol === 'http:') {
        const host = location.hostname;
        if (host !== 'localhost' && host !== '127.0.0.1' && !host.startsWith('192.168.') && !host.startsWith('10.')) {
            location.replace(location.href.replace('http:', 'https:'));
        }
    }

    // --- STATE VARIABLES ---
    let mode = 'text';
    let imgData = null;
    let stegoImgData = null;
    let selectedFiles = [];
    let encryptedFileBlob = null;
    let decryptedFileBlob = null;
    let decryptedFileName = "decrypted_file";

    const C = window.Senc;
    if (!C) {
        throw new Error("Senc (senc/javascript/senc.js) must be loaded before app.js");
    }

    const MARKER = C.MARKER;
    const MARKER_V4 = C.MARKER_V4;
    const MAX_FILE = 50 * 1024 * 1024;
    const isTg = !!(window.Telegram && window.Telegram.WebApp);

    // --- UTILITIES ---
    function s(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }
    function $(id) { return document.getElementById(id); }
    function $$(sel) { return document.querySelectorAll(sel); }

    // Universal cross-browser file reader (supporting mobile webviews, Safari iOS, etc.)
    function readFileAsArrayBuffer(file) {
        if (!file) return Promise.reject(new Error("No file selected"));
        if (typeof file.arrayBuffer === 'function') {
            return file.arrayBuffer().catch(() => {
                return new Promise((resolve, reject) => {
                    const reader = new FileReader();
                    reader.onload = () => resolve(reader.result);
                    reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
                    reader.readAsArrayBuffer(file);
                });
            });
        }
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => resolve(reader.result);
            reader.onerror = () => reject(reader.error || new Error("Failed to read file"));
            reader.readAsArrayBuffer(file);
        });
    }

    // --- CRYPTOGRAPHY DELEGATED TO Senc ---
    const u8b64 = C.u8b64;
    const b64u8 = C.b64u8;
    const genKey = C.generateKey;

    function getKeys() {
        const k = [];
        $$('#keyLayers .key-layer-item input').forEach(i => {
            if (i.value.trim()) k.push(i.value.trim());
        });
        return k;
    }

    // --- IMAGE & STEGANOGRAPHY CANVAS ADAPTERS ---
    function embedTxt(cv, cx, txt, keys) {
        const id = cx.getImageData(0, 0, cv.width, cv.height);
        C.stegoEmbedRGBA(id.data, cv.width, cv.height, txt, keys, true);
        cx.putImageData(id, 0, 0);
    }

    function extractTxt(cv, cx, keys) {
        const id = cx.getImageData(0, 0, cv.width, cv.height);
        const res = C.stegoExtractRGBA(id.data, cv.width, cv.height, keys);
        return res.found ? res.text : null;
    }

    function procImg(cv, cx, keys, enc) {
        const id = cx.getImageData(0, 0, cv.width, cv.height);
        C.processImageRGBA(id.data, keys, enc, true);
        cx.putImageData(id, 0, 0);
    }

    // --- CLIPBOARD & FILE HELPERS ---
    // Native bridge (Android shell): two-way request/response over the
    // AndroidBridge JavaScriptChannel with window.__bridgeApply callbacks.
    window.__bridgeWaiters = window.__bridgeWaiters || {};
    window.__bridgeId = window.__bridgeId || 0;
    window.__bridgeApply = function (s) {
        try {
            const m = JSON.parse(s);
            const w = window.__bridgeWaiters[m.id];
            if (w) {
                delete window.__bridgeWaiters[m.id];
                if (m.err) w.reject(new Error(m.err));
                else w.resolve(m.value);
            }
        } catch (e) { }
    };

    function bridgeAvailable() {
        return !!(window.AndroidBridge && typeof window.AndroidBridge.postMessage === 'function');
    }

    function bridgeCall(type, payload) {
        return new Promise((resolve, reject) => {
            if (!bridgeAvailable()) { reject(new Error('no bridge')); return; }
            const id = ++window.__bridgeId;
            window.__bridgeWaiters[id] = { resolve: resolve, reject: reject };
            window.AndroidBridge.postMessage(JSON.stringify(Object.assign({ t: type, id: id }, payload || {})));
            setTimeout(() => {
                if (window.__bridgeWaiters[id]) {
                    delete window.__bridgeWaiters[id];
                    reject(new Error('bridge timeout'));
                }
            }, 8000);
        });
    }

    function bridgeSaveFile(name, base64) {
        if (window.AndroidBridge && typeof window.AndroidBridge.saveFile === 'function') {
            window.AndroidBridge.saveFile(name, base64);
            return true;
        }
        if (bridgeAvailable()) {
            window.AndroidBridge.postMessage(JSON.stringify({ t: 'save', name: name, data: base64 }));
            return true;
        }
        return false;
    }

    // Native save feedback (success path + real error surfaced from Kotlin/Dart)
    function onSaveEvent(e) {
        const d = e.detail || {};
        if (d.ok) toast('Saved: ' + (d.path || 'file'), 'success');
        else toast('Save failed: ' + (d.err || 'unknown'), 'error');
    }
    window.addEventListener('sencSave', onSaveEvent);
    window.addEventListener('salistSave', onSaveEvent);

    async function safeCopy(text) {
        // Native clipboard first (WebView blocks navigator.clipboard)
        if (bridgeAvailable()) {
            try { await bridgeCall('clipboardWrite', { text: text }); return true; } catch (e) { }
        }
        try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText(text);
                return true;
            }
        } catch (e) { }
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.cssText = 'position:fixed;left:0;top:0;width:1px;height:1px;opacity:0.01';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        let ok = false;
        try { ok = document.execCommand('copy'); } catch (e) { }
        document.body.removeChild(ta);
        return ok;
    }

    // On the Android shell there is no clipboard image write: save instead.
    async function safeCopyImg(src) {
        if (bridgeAvailable()) {
            try {
                const b64 = await toBase64(src);
                bridgeSaveFile('senc_image_' + Date.now() + '.png', b64);
                return 'saved';
            } catch (e) { }
        }
        try {
            if (!isTg && navigator.clipboard && window.ClipboardItem) {
                const r = await fetch(src);
                const b = await r.blob();
                await navigator.clipboard.write([new ClipboardItem({ [b.type]: b })]);
                return true;
            }
        } catch (e) { }
        return false;
    }

    async function safePaste() {
        // Native clipboard first
        if (bridgeAvailable()) {
            try {
                const t2 = await bridgeCall('clipboardRead', {});
                if (t2) return { type: 'text', data: t2 };
            } catch (e) { }
        }
        try {
            if (!isTg && navigator.clipboard && navigator.clipboard.readText) {
                const t2 = await navigator.clipboard.readText();
                if (t2) return { type: 'text', data: t2 };
            }
        } catch (e) { }
        try {
            if (!isTg && navigator.clipboard && navigator.clipboard.read) {
                const items = await navigator.clipboard.read();
                for (const item of items) {
                    if (item.types.includes('text/plain')) {
                        const b = await item.getType('text/plain');
                        return { type: 'text', data: await b.text() };
                    }
                    for (const type of item.types) {
                        if (type.startsWith('image/')) {
                            const b = await item.getType(type);
                            return { type: 'image', data: b };
                        }
                    }
                }
            }
        } catch (e) { }
        return null;
    }

    async function safePasteImg(pid, cid, cb, fallbackInputId) {
        try {
            if (!isTg && navigator.clipboard && navigator.clipboard.read) {
                const items = await navigator.clipboard.read();
                for (const item of items) {
                    for (const type of item.types) {
                        if (type.startsWith('image/')) {
                            const blob = await item.getType(type);
                            if (blob.size > MAX_FILE) {
                                toast('File too large', 'error');
                                return;
                            }
                            const r = new FileReader();
                            r.onload = e => loadImg(e.target.result, pid, cid, cb);
                            r.readAsDataURL(blob);
                            return;
                        }
                    }
                }
            }
        } catch (e) { }
        if (fallbackInputId) { $(fallbackInputId).click(); return; }
        toast('No image in clipboard', 'error');
    }

    function safeDl(blobOrUrl, filename) {
        // Android native shell: window.AndroidBridge.saveFile(name, base64)
        if (window.AndroidBridge && typeof window.AndroidBridge.saveFile === 'function') {
            toBase64(blobOrUrl).then(b64 => window.AndroidBridge.saveFile(filename, b64));
            return;
        }
        // Flutter shell: JavaScriptChannel named AndroidBridge (postMessage + JSON)
        if (window.AndroidBridge && typeof window.AndroidBridge.postMessage === 'function') {
            toBase64(blobOrUrl).then(b64 => window.AndroidBridge.postMessage(
                JSON.stringify({ t: 'save', name: filename, data: b64 })
            ));
            return;
        }
        let url = typeof blobOrUrl === 'string' ? blobOrUrl : URL.createObjectURL(blobOrUrl);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.style.display = 'none';
        document.body.appendChild(a);
        a.click();
        setTimeout(() => {
            document.body.removeChild(a);
            if (typeof blobOrUrl !== 'string') URL.revokeObjectURL(url);
        }, 3000);
    }

    // Blob or data URL → base64 (without blowing memory on big files)
    function toBase64(blobOrUrl) {
        return new Promise((resolve, reject) => {
            const done = r => {
                const fr = new FileReader();
                fr.onload = () => resolve(String(fr.result).split(',')[1] || '');
                fr.onerror = () => reject(fr.error);
                fr.readAsDataURL(r);
            };
            if (typeof blobOrUrl === 'string') {
                fetch(blobOrUrl).then(r => r.blob()).then(done).catch(reject);
            } else {
                done(blobOrUrl);
            }
        });
    }

    // --- TOAST NOTIFICATIONS ---
    function toast(msg, type = 'info') {
        const c = $('toastContainer');
        if (!c) return;
        const d = document.createElement('div');
        d.className = 'toast toast-' + type;
        const icons = {
            success: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
            error: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
            info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
        };
        d.innerHTML = (icons[type] || icons.info) + '<span>' + msg + '</span>';
        c.appendChild(d);
        setTimeout(() => {
            d.classList.add('removing');
            setTimeout(() => d.remove(), 160);
        }, 2400);
    }

    // --- BUTTON SPINNER LOADING (NO SCREEN FLICKER / RELOAD) ---
    function setButtonBusy(btn, isBusy) {
        if (!btn) return;
        if (isBusy) {
            btn._origHtml = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = '<span class="btn-spinner"></span>';
        } else {
            if (btn._origHtml) btn.innerHTML = btn._origHtml;
            btn.disabled = false;
        }
    }

    // --- THEME ---
    function setTheme(th) {
        document.documentElement.setAttribute('data-theme', th);
        s('theme', th);
        const icon = th === 'dark'
            ? '<svg id="themeIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>'
            : '<svg id="themeIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
        const currentIcon = $('themeIcon');
        if (currentIcon) currentIcon.outerHTML = icon;
    }

    // --- GLISSE TAB BAR CONTROLLER ---
    function switchTab(tab, tabIndex) {
        const tabBar = document.querySelector('.lg-tab-bar');
        const tabs = $$('.lg-tab');
        const contents = $$('.tab-content');

        tabs.forEach((t2, i) => {
            const isMatch = (t2.dataset.tab === tab);
            if (isMatch) {
                t2.setAttribute('data-selected', '');
                t2.setAttribute('aria-selected', 'true');
                if (tabBar) tabBar.style.setProperty('--lg-index', i);
            } else {
                t2.removeAttribute('data-selected');
                t2.setAttribute('aria-selected', 'false');
            }
        });

        contents.forEach(c => c.classList.toggle('active', c.dataset.content === tab));
        mode = tab;
        resetResult();

        // If on Tools tab: Hide bottom key layers section and encrypt/decrypt buttons!
        const isTools = (tab === 'tools');
        const keySection = $('keyLayersSection');
        const actionSection = $('mainActionsSection');
        if (keySection) keySection.style.display = isTools ? 'none' : '';
        if (actionSection) actionSection.style.display = isTools ? 'none' : '';

        if (isTools) {
            generatePassword();
            const inp = $('inputText') ? $('inputText').value : '';
            if (inp) {
                if ($('hashInput')) $('hashInput').value = inp;
                updateHashes(inp);
            }
        }
    }

    // --- KEY LAYERS MANAGEMENT ---
    function updateKeyBadge() {
        const n = $$('#keyLayers .key-layer-item').length;
        const b = $('keyCountBadge');
        if (b) b.textContent = `${n} Layer${n > 1 ? 's' : ''}`;
    }

    function updateNums() {
        $$('#keyLayers .key-layer-item').forEach((l, i) => {
            l.querySelector('.key-index').textContent = i + 1;
            l.dataset.layer = i + 1;
        });
        updateKeyBadge();
    }

    function makeKeyLayer(n) {
        const d = document.createElement('div');
        d.className = 'key-layer-item';
        d.dataset.layer = n;
        d.innerHTML = `
            <span class="key-index">${n}</span>
            <input type="password" class="key-input" placeholder="Enter password or key...">
            <div class="key-btn-group">
                <button type="button" class="key-action-btn toggle-vis" title="Show/Hide">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>
                    </svg>
                </button>
                <button type="button" class="key-action-btn copy-key" title="Copy">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>
                    </svg>
                </button>
                <button type="button" class="key-action-btn remove-key-btn" title="Remove">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
                    </svg>
                </button>
            </div>
        `;
        return d;
    }

    // --- RESULT & WARNINGS ---
    function resetResult() {
        const rs = $('resultSection');
        if (rs) rs.classList.remove('show');
        if ($('outputText')) {
            $('outputText').value = '';
            $('outputText').style.display = 'block';
        }
        if ($('resultImage')) {
            $('resultImage').classList.remove('show');
            $('resultImage').src = '';
        }
        if ($('downloadBtn')) $('downloadBtn').style.display = 'none';
        if ($('qrBtn')) $('qrBtn').style.display = 'none';
        if ($('qrContainer')) $('qrContainer').classList.remove('show');
        if ($('verifiedBadge')) $('verifiedBadge').classList.remove('show');
        encryptedFileBlob = null;
        decryptedFileBlob = null;
        hideWarnings();
    }

    function hideWarnings() { $$('.warning-bar').forEach(w => w.classList.remove('show')); }
    function showWarning(id) { const el = $(id); if (el) el.classList.add('show'); }

    // --- STEGO CAPACITY ---
    function updateCap() {
        const txt = $('secretText') ? $('secretText').value : '';
        const info = $('stegoInfo');
        const fill = $('capacityFill');
        const ct = $('capacityText');
        if (!stegoImgData) {
            if (info) info.classList.remove('show');
            return;
        }
        if (info) info.classList.add('show');
        const mx = Math.floor(stegoImgData.w * stegoImgData.h * 3 / 12);
        const pct = mx > 0 ? (txt.length / mx) * 100 : 0;
        if (fill) {
            fill.style.width = Math.min(pct, 100) + '%';
            fill.className = 'progress-fill ' + (pct > 90 ? 'danger' : pct > 70 ? 'warn' : '');
        }
        if (ct) ct.textContent = `${txt.length} / ${mx} (${pct.toFixed(1)}%)`;
    }

    function loadImg(src, pid, cid, cb, dropZoneId) {
        const img = new Image();
        img.crossOrigin = 'anonymous';
        img.onload = () => {
            const previewEl = $(pid);
            if (previewEl) previewEl.src = src;
            const containerEl = $(cid);
            if (containerEl) containerEl.classList.add('show');
            // Hide the dropzone card on selection
            if (dropZoneId && $(dropZoneId)) $(dropZoneId).style.display = 'none';
            cb(img);
            toast('Image loaded successfully', 'success');
        };
        img.onerror = () => toast('Image load error', 'error');
        img.src = src;
    }

    function handleFile(file, pid, cid, cb, dropZoneId) {
        if (!file) return;
        if (file.size > MAX_FILE) { toast('File exceeds 50MB limit', 'error'); return; }
        const r = new FileReader();
        r.onload = e => loadImg(e.target.result, pid, cid, cb, dropZoneId);
        r.readAsDataURL(file);
    }

    // --- QR CODE GENERATION & SCANNING ---
    function genQRInto(data, targetContainerId, targetCodeId) {
        if (!data || !data.trim()) {
            toast('Enter text to generate QR', 'error');
            return false;
        }
        try {
            if (typeof qrcode === 'undefined') {
                toast('QR generator unavailable', 'error');
                return false;
            }
            const qr = qrcode(0, 'M');
            qr.addData(data.trim());
            qr.make();
            const targetCode = $(targetCodeId);
            const targetContainer = $(targetContainerId);
            if (targetCode && targetContainer) {
                targetCode.innerHTML = qr.createSvgTag({ cellSize: 6, margin: 4 });
                targetContainer.classList.add('show');
                toast('QR Code generated', 'success');
                return true;
            }
        } catch (e) {
            toast('QR error: ' + (e.message || 'overflow'), 'error');
        }
        return false;
    }

    // Renders an inline QR <svg> onto a canvas and returns a PNG data URL (for copy/download)
    function qrSvgToPng(svgEl) {
        return new Promise((resolve, reject) => {
            if (!svgEl) { reject(new Error("No QR SVG")); return; }
            const xml = new XMLSerializer().serializeToString(svgEl);
            const svg64 = btoa(unescape(encodeURIComponent(xml)));
            const img = new Image();
            img.onload = () => {
                const c = document.createElement('canvas');
                c.width = 512;
                c.height = 512;
                const ctx = c.getContext('2d');
                ctx.fillStyle = '#ffffff';
                ctx.fillRect(0, 0, 512, 512);
                ctx.drawImage(img, 0, 0, 512, 512);
                resolve(c.toDataURL('image/png'));
            };
            img.onerror = () => reject(new Error("SVG render failed"));
            img.src = 'data:image/svg+xml;base64,' + svg64;
        });
    }

    async function scanQR(src) {
        return new Promise(res => {
            const img = new Image();
            img.crossOrigin = 'anonymous';
            img.onload = () => {
                const c = document.createElement('canvas');
                c.width = img.width;
                c.height = img.height;
                const cx = c.getContext('2d');
                cx.drawImage(img, 0, 0);
                const id = cx.getImageData(0, 0, c.width, c.height);
                if (typeof jsQR !== 'undefined') {
                    const code = jsQR(id.data, id.width, id.height);
                    res(code ? code.data : null);
                } else {
                    res(null);
                }
            };
            img.onerror = () => res(null);
            img.src = src;
        });
    }

    // --- GLISSE SLIDER PROGRESS (ZERO-LATENCY, INSTANT SYNC) ---
    function updateSliderProgress(slider) {
        if (!slider) return;
        const min = parseFloat(slider.min) || 6;
        const max = parseFloat(slider.max) || 64;
        const val = parseFloat(slider.value) || min;
        const progress = max > min ? Math.min(1, Math.max(0, (val - min) / (max - min))) : 0;
        const wrap = slider.closest('.lg-slider');
        if (wrap) wrap.style.setProperty('--lg-progress', progress);
        if ($('passLengthVal')) $('passLengthVal').textContent = val;
    }

    // --- PASSWORD GENERATOR & ENTROPY (Delegated to Senc) ---
    function calculateEntropy(pass) {
        return C.calculateEntropy(pass);
    }

    function isSwitchChecked(id) {
        const el = $(id);
        return el ? el.getAttribute('aria-checked') === 'true' : false;
    }

    function generatePassword() {
        const slider = $('passLengthSlider');
        if (!slider) return;
        const len = parseInt(slider.value, 10);
        updateSliderProgress(slider);

        const res = C.generatePassword({
            length: len,
            upper: isSwitchChecked('optUpper'),
            lower: isSwitchChecked('optLower'),
            numbers: isSwitchChecked('optNumbers'),
            symbols: isSwitchChecked('optSymbols')
        });

        if ($('genPassOutput')) $('genPassOutput').value = res.password;
        const ent = res.entropy;
        if ($('entropyBadge')) $('entropyBadge').textContent = ent.bits + " bits";
        if ($('entropyFill')) {
            $('entropyFill').style.width = ent.pct + "%";
            $('entropyFill').style.background = ent.pct > 75 ? "var(--status-success)" : ent.pct > 40 ? "var(--status-warning)" : "var(--status-danger)";
        }
    }

    // --- HASH & CHECKSUM SUITE (Delegated to Senc) ---
    async function updateHashes(textOrBuffer) {
        try {
            const dataBytes = typeof textOrBuffer === 'string'
                ? C.utf8Encode(textOrBuffer)
                : new Uint8Array(textOrBuffer);

            if (dataBytes.length === 0) {
                if ($('hashMd5')) $('hashMd5').textContent = '-';
                if ($('hashSha1')) $('hashSha1').textContent = '-';
                if ($('hashSha256')) $('hashSha256').textContent = '-';
                if ($('hashSha512')) $('hashSha512').textContent = '-';
                return;
            }

            const hashes = await C.digestAll(dataBytes);
            if ($('hashMd5')) $('hashMd5').textContent = hashes.md5;
            if ($('hashSha1')) $('hashSha1').textContent = hashes.sha1;
            if ($('hashSha256')) $('hashSha256').textContent = hashes.sha256;
            if ($('hashSha512')) $('hashSha512').textContent = hashes.sha512;
        } catch (e) { }
    }

    // --- SMART AUTO-DETECTION ---
    function checkSmartDetection(str) {
        const banner = $('smartBanner');
        const badge = $('smartBadge');
        const text = $('smartText');
        const btn = $('smartActionBtn');
        if (!banner || !badge || !text || !btn) return;

        if (!str || str.length < 8) {
            banner.classList.remove('show');
            return;
        }

        const trimmed = str.trim();
        if (trimmed.startsWith('S:')) {
            badge.textContent = "COMPACT CIPHER";
            text.textContent = "Encrypted Stream Payload";
            btn.textContent = "Decrypt";
            btn.onclick = () => { switchTab('text'); $('decryptBtn').click(); };
            banner.classList.add('show');
        } else if (trimmed.startsWith(MARKER_V4 + ':') || trimmed.startsWith('SALISTv4:')) {
            badge.textContent = "AES-256-GCM";
            text.textContent = "Cascaded Authenticated Payload";
            btn.textContent = "Decrypt";
            btn.onclick = () => { switchTab('text'); $('decryptBtn').click(); };
            banner.classList.add('show');
        } else if (trimmed.startsWith(MARKER + ':') || trimmed.startsWith('SALIST:')) {
            badge.textContent = "LEGACY CIPHER";
            text.textContent = "Encrypted Stream Payload";
            btn.textContent = "Decrypt Legacy";
            btn.onclick = () => { switchTab('text'); $('decryptBtn').click(); };
            banner.classList.add('show');
        } else if (/^[a-fA-F0-9]{32,128}$/.test(trimmed)) {
            badge.textContent = "HASH CHECKSUM";
            text.textContent = "Cryptographic Digest (" + trimmed.length * 4 + "-bit)";
            btn.textContent = "View Tools";
            btn.onclick = () => switchTab('tools');
            banner.classList.add('show');
        } else {
            banner.classList.remove('show');
        }
    }

    function renderSelectedFiles() {
        const list = $('selectedFileList');
        const box = $('fileSelectionBox');
        const drop = $('fileDropZone');
        if (!list) return;

        if (selectedFiles.length === 0) {
            if (box) box.style.display = 'none';
            if (drop) drop.style.display = '';
            list.innerHTML = '';
            return;
        }

        if (drop) drop.style.display = 'none';
        if (box) box.style.display = 'flex';
        if ($('fileCountLabel')) $('fileCountLabel').textContent = `Selected Files (${selectedFiles.length})`;

        list.innerHTML = '';
        selectedFiles.forEach((f) => {
            const row = document.createElement('div');
            row.className = 'file-item';
            row.innerHTML = `
                <div class="file-item-left">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
                        <polyline points="14 2 14 8 20 8"/>
                    </svg>
                    <span class="file-item-name">${f.name}</span>
                </div>
                <span class="file-item-size">${(f.size / 1024).toFixed(1)} KB</span>
            `;
            list.appendChild(row);
        });
    }

    // --- INITIALIZATION ---
    document.addEventListener('DOMContentLoaded', () => {
        const savedTheme = s('theme') || 'dark';
        setTheme(savedTheme);

        if ($('themeToggle')) {
            $('themeToggle').addEventListener('click', () => {
                const cur = document.documentElement.getAttribute('data-theme');
                setTheme(cur === 'dark' ? 'light' : 'dark');
            });
        }

        // Glisse TabBar listener
        $$('.lg-tab').forEach((tab, idx) => {
            tab.addEventListener('click', () => switchTab(tab.dataset.tab, idx));
        });

        // Glisse Switches setup
        $$('.lg-switch').forEach(sw => {
            sw.addEventListener('click', () => {
                const current = sw.getAttribute('aria-checked') === 'true';
                sw.setAttribute('aria-checked', !current);
                generatePassword();
            });
        });

        // Glisse Slider setup (instant zero lag)
        const slider = $('passLengthSlider');
        if (slider) {
            updateSliderProgress(slider);
            slider.addEventListener('input', () => {
                updateSliderProgress(slider);
                generatePassword();
            });
        }

        // Key Layers
        if ($('addKeyBtn')) {
            $('addKeyBtn').addEventListener('click', () => {
                const layers = $('keyLayers');
                if (layers.children.length >= 5) return;
                const n = layers.children.length + 1;
                layers.appendChild(makeKeyLayer(n));
                updateNums();
            });
        }
        if ($('generateKeyBtn')) {
            $('generateKeyBtn').addEventListener('click', () => {
                $$('#keyLayers .key-layer-item input').forEach(inp => inp.value = genKey());
                toast('Secure keys generated', 'success');
            });
        }

        if ($('keyLayers')) {
            $('keyLayers').addEventListener('click', e => {
                const togBtn = e.target.closest('.toggle-vis');
                if (togBtn) {
                    const inp = togBtn.closest('.key-layer-item').querySelector('input');
                    inp.type = inp.type === 'password' ? 'text' : 'password';
                    const isVis = inp.type === 'text';
                    togBtn.innerHTML = isVis
                        ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>'
                        : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
                    return;
                }
                const cpBtn = e.target.closest('.copy-key');
                if (cpBtn) {
                    const inp = cpBtn.closest('.key-layer-item').querySelector('input');
                    if (inp.value) {
                        safeCopy(inp.value).then(ok => toast(ok ? 'Copied to clipboard' : 'Copy failed', ok ? 'success' : 'error'));
                    } else toast('Key is empty', 'error');
                    return;
                }
                const rmBtn = e.target.closest('.remove-key-btn');
                if (rmBtn) {
                    const layer = rmBtn.closest('.key-layer-item');
                    if ($$('#keyLayers .key-layer-item').length <= 1) return;
                    layer.style.opacity = '0';
                    layer.style.transform = 'scale(0.9)';
                    setTimeout(() => { layer.remove(); updateNums(); }, 140);
                    return;
                }
            });
        }

        // Text Tab Handlers
        if ($('inputText')) $('inputText').addEventListener('input', e => checkSmartDetection(e.target.value));
        if ($('clearTextBtn')) {
            $('clearTextBtn').addEventListener('click', () => {
                $('inputText').value = '';
                checkSmartDetection('');
            });
        }
        if ($('pasteTextBtn')) {
            $('pasteTextBtn').addEventListener('click', async () => {
                const r = await safePaste();
                if (!r) return;
                if (r.type === 'text') {
                    $('inputText').value = r.data;
                    checkSmartDetection(r.data);
                    toast('Pasted from clipboard', 'success');
                    return;
                }
                if (r.type === 'image') {
                    const reader = new FileReader();
                    reader.onload = async ev => {
                        const qr = await scanQR(ev.target.result);
                        if (qr) {
                            $('inputText').value = qr.replace(/^(SENCv4|SENC|SALISTv4|SALIST):/, '');
                            checkSmartDetection(qr);
                            toast('QR code scanned', 'success');
                        } else toast('Invalid QR code', 'error');
                    };
                    reader.readAsDataURL(r.data);
                }
            });
        }

        if ($('scanQrBtn')) $('scanQrBtn').addEventListener('click', () => $('qrFileInput').click());
        if ($('qrFileInput')) {
            $('qrFileInput').addEventListener('change', async e => {
                const f = e.target.files[0];
                if (!f) return;
                const r = new FileReader();
                r.onload = async ev => {
                    const qr = await scanQR(ev.target.result);
                    if (qr) {
                        $('inputText').value = qr;
                        checkSmartDetection(qr);
                        toast('QR code scanned', 'success');
                    } else toast('Invalid QR code', 'error');
                };
                r.readAsDataURL(f);
                e.target.value = '';
            });
        }

        // Files Tab Handlers (Clicking dropzone anywhere opens picker; hide card on select)
        const fileDrop = $('fileDropZone');
        if (fileDrop) {
            fileDrop.addEventListener('click', (e) => {
                if ($('universalFileInput')) $('universalFileInput').click();
            });
            ['dragenter', 'dragover'].forEach(ev => fileDrop.addEventListener(ev, e => { e.preventDefault(); fileDrop.classList.add('dragover'); }));
            ['dragleave', 'drop'].forEach(ev => fileDrop.addEventListener(ev, e => { e.preventDefault(); fileDrop.classList.remove('dragover'); }));
            fileDrop.addEventListener('drop', e => {
                e.preventDefault();
                if (e.dataTransfer.files.length) {
                    selectedFiles = Array.from(e.dataTransfer.files);
                    renderSelectedFiles();
                }
            });
        }
        if ($('uploadFileBtn')) {
            $('uploadFileBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                $('universalFileInput').click();
            });
        }
        if ($('createZipBtn')) {
            $('createZipBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                $('universalFileInput').click();
            });
        }
        if ($('universalFileInput')) {
            $('universalFileInput').addEventListener('change', e => {
                selectedFiles = Array.from(e.target.files);
                renderSelectedFiles();
            });
        }
        if ($('clearFilesBtn')) {
            $('clearFilesBtn').addEventListener('click', () => {
                selectedFiles = [];
                renderSelectedFiles();
                if ($('universalFileInput')) $('universalFileInput').value = '';
            });
        }

        // Image Tab Handlers (Click dropzone anywhere opens picker; buttons centered; hide card on select)
        const imgDrop = $('imageDropZone');
        if (imgDrop) {
            imgDrop.addEventListener('click', () => {
                if ($('imageFileInput')) $('imageFileInput').click();
            });
            ['dragenter', 'dragover'].forEach(e => imgDrop.addEventListener(e, ev => { ev.preventDefault(); imgDrop.classList.add('dragover'); }));
            ['dragleave', 'drop'].forEach(e => imgDrop.addEventListener(e, ev => { ev.preventDefault(); imgDrop.classList.remove('dragover'); }));
            imgDrop.addEventListener('drop', e => {
                e.preventDefault();
                const f = e.dataTransfer.files[0];
                if (f && f.type.startsWith('image/')) handleFile(f, 'imagePreviewImg', 'imagePreview', img => { imgData = { img, w: img.width, h: img.height }; }, 'imageDropZone');
            });
        }
        if ($('uploadImageBtn')) {
            $('uploadImageBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                $('imageFileInput').click();
            });
        }
        if ($('pasteImageBtn')) {
            $('pasteImageBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                safePasteImg('imagePreviewImg', 'imagePreview', img => { imgData = { img, w: img.width, h: img.height }; if (imgDrop) imgDrop.style.display = 'none'; }, 'imageFileInput');
            });
        }
        if ($('imageFileInput')) {
            $('imageFileInput').addEventListener('change', e => {
                handleFile(e.target.files[0], 'imagePreviewImg', 'imagePreview', img => { imgData = { img, w: img.width, h: img.height }; }, 'imageDropZone');
                e.target.value = '';
            });
        }
        if ($('removeImagePreview')) {
            $('removeImagePreview').addEventListener('click', () => {
                $('imagePreview').classList.remove('show');
                if (imgDrop) imgDrop.style.display = '';
                imgData = null;
            });
        }

        // Stego Tab Handlers (Click dropzone anywhere opens picker; buttons centered; hide card on select)
        const stegoDrop = $('stegoDropZone');
        if (stegoDrop) {
            stegoDrop.addEventListener('click', () => {
                if ($('stegoFileInput')) $('stegoFileInput').click();
            });
            ['dragenter', 'dragover'].forEach(e => stegoDrop.addEventListener(e, ev => { ev.preventDefault(); stegoDrop.classList.add('dragover'); }));
            ['dragleave', 'drop'].forEach(e => stegoDrop.addEventListener(e, ev => { ev.preventDefault(); stegoDrop.classList.remove('dragover'); }));
            stegoDrop.addEventListener('drop', e => {
                e.preventDefault();
                const f = e.dataTransfer.files[0];
                if (f && f.type.startsWith('image/')) handleFile(f, 'stegoPreviewImg', 'stegoPreview', img => { stegoImgData = { img, w: img.width, h: img.height }; updateCap(); }, 'stegoDropZone');
            });
        }
        if ($('uploadStegoBtn')) {
            $('uploadStegoBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                $('stegoFileInput').click();
            });
        }
        if ($('pasteStegoBtn')) {
            $('pasteStegoBtn').addEventListener('click', (e) => {
                e.stopPropagation();
                safePasteImg('stegoPreviewImg', 'stegoPreview', img => { stegoImgData = { img, w: img.width, h: img.height }; updateCap(); if (stegoDrop) stegoDrop.style.display = 'none'; }, 'stegoFileInput');
            });
        }
        if ($('stegoFileInput')) {
            $('stegoFileInput').addEventListener('change', e => {
                handleFile(e.target.files[0], 'stegoPreviewImg', 'stegoPreview', img => { stegoImgData = { img, w: img.width, h: img.height }; updateCap(); }, 'stegoDropZone');
                e.target.value = '';
            });
        }
        if ($('removeStegoPreview')) {
            $('removeStegoPreview').addEventListener('click', () => {
                $('stegoPreview').classList.remove('show');
                if (stegoDrop) stegoDrop.style.display = '';
                stegoImgData = null;
                if ($('stegoInfo')) $('stegoInfo').classList.remove('show');
            });
        }
        if ($('secretText')) $('secretText').addEventListener('input', updateCap);

        // Tools Tab Event Handlers
        if ($('reGenPassBtn')) $('reGenPassBtn').addEventListener('click', generatePassword);
        if ($('copyGenPassBtn')) {
            $('copyGenPassBtn').addEventListener('click', () => {
                const pass = $('genPassOutput').value;
                if (pass) safeCopy(pass).then(ok => toast(ok ? 'Password copied' : 'Failed', ok ? 'success' : 'error'));
            });
        }
        if ($('hashInput')) {
            $('hashInput').addEventListener('input', e => updateHashes(e.target.value));
        }
        $$('.copy-hash-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const targetId = btn.dataset.target;
                const text = $(targetId) ? $(targetId).textContent : '';
                if (text && text !== '-') safeCopy(text).then(ok => toast(ok ? 'Hash copied' : 'Failed', ok ? 'success' : 'error'));
            });
        });

        // PRIMARY ENCRYPT ACTION (With inline button spinner, no screen flash)
        if ($('encryptBtn')) {
            $('encryptBtn').addEventListener('click', async () => {
                const btn = $('encryptBtn');
                const keys = getKeys();
                if (!keys.length) { toast('Enter at least one key', 'error'); return; }
                resetResult();
                setButtonBusy(btn, true);

                setTimeout(async () => {
                    try {
                        if (mode === 'text') {
                            const txt = $('inputText').value;
                            if (!txt) { setButtonBusy(btn, false); return; }
                            const payload = await C.encryptText(txt, keys, { format: 'compact' });
                            $('outputText').value = payload;
                            $('verifiedBadge').classList.add('show');
                            $('qrBtn').style.display = '';
                            $('qrBtn').onclick = () => genQRInto(payload, 'qrContainer', 'qrCode');
                            $('resultSection').classList.add('show');
                            toast('Encrypted successfully', 'success');
                        } else if (mode === 'files') {
                            if (!selectedFiles.length) { toast('No files selected', 'error'); setButtonBusy(btn, false); return; }
                            const fileEntries = [];
                            for (const f of selectedFiles) {
                                const buf = await readFileAsArrayBuffer(f);
                                fileEntries.push({
                                    name: f.name,
                                    type: f.type,
                                    size: f.size,
                                    data: buf instanceof Uint8Array ? buf : new Uint8Array(buf)
                                });
                            }
                            const res = await C.encryptFiles(fileEntries, keys);
                            const encBytes = res.container;
                            const outName = res.outName;
                            encryptedFileBlob = new Blob([encBytes], { type: "application/octet-stream" });
                            decryptedFileName = outName;
                            $('outputText').value = `[ENCRYPTED CONTAINER: ${outName} (${(encBytes.length / 1024).toFixed(1)} KB)]\nAuthenticated Container Ready.`;
                            $('downloadBtn').style.display = '';
                            $('verifiedBadge').classList.add('show');
                            $('resultSection').classList.add('show');
                            toast('Files encrypted into secure container', 'success');
                        } else if (mode === 'image') {
                            if (!imgData) { toast('Select an image first', 'error'); setButtonBusy(btn, false); return; }
                            const cv = $('workCanvas');
                            const cx = cv.getContext('2d', { willReadFrequently: true });
                            cv.width = imgData.w;
                            cv.height = imgData.h;
                            cx.drawImage(imgData.img, 0, 0);
                            procImg(cv, cx, keys, true);
                            const url = cv.toDataURL('image/png');
                            $('resultImage').src = url;
                            $('resultImage').classList.add('show');
                            $('outputText').style.display = 'none';
                            $('downloadBtn').style.display = '';
                            $('resultSection').classList.add('show');
                            toast('Image scrambled with security watermark', 'success');
                        } else if (mode === 'stego') {
                            if (!stegoImgData) { toast('Select carrier image first', 'error'); setButtonBusy(btn, false); return; }
                            const txt = $('secretText').value;
                            if (!txt) { toast('Enter secret text to hide', 'error'); setButtonBusy(btn, false); return; }
                            const cv = $('workCanvas');
                            const cx = cv.getContext('2d', { willReadFrequently: true });
                            cv.width = stegoImgData.w;
                            cv.height = stegoImgData.h;
                            cx.drawImage(stegoImgData.img, 0, 0);
                            try {
                                embedTxt(cv, cx, txt, keys);
                                const url = cv.toDataURL('image/png');
                                $('resultImage').src = url;
                                $('resultImage').classList.add('show');
                                $('outputText').style.display = 'none';
                                $('downloadBtn').style.display = '';
                                $('resultSection').classList.add('show');
                                toast('Text hidden inside carrier image', 'success');
                            } catch (er) {
                                toast('Carrier image is too small for this message', 'error');
                            }
                        }
                    } catch (er) {
                        console.error('Encryption error:', er);
                        const msg = er && er.message ? er.message : String(er);
                        toast('Encryption error: ' + msg, 'error');
                    }
                    setButtonBusy(btn, false);
                }, 40);
            });
        }

        // PRIMARY DECRYPT ACTION (With inline button spinner, no screen flash)
        if ($('decryptBtn')) {
            $('decryptBtn').addEventListener('click', async () => {
                const btn = $('decryptBtn');
                const keys = getKeys();
                if (!keys.length) { toast('Enter at least one key', 'error'); return; }
                resetResult();
                setButtonBusy(btn, true);

                setTimeout(async () => {
                    try {
                        if (mode === 'text') {
                            const enc = $('inputText').value.trim();
                            if (!enc) { setButtonBusy(btn, false); return; }
                            const res = await C.decryptText(enc, keys);
                            $('outputText').value = res.text;
                            if (res.verified) $('verifiedBadge').classList.add('show');
                            $('resultSection').classList.add('show');
                            if (res.warning) showWarning('textWarning');
                            else toast('Decrypted successfully', 'success');
                        } else if (mode === 'files') {
                            if (!selectedFiles.length) { toast('No files selected', 'error'); setButtonBusy(btn, false); return; }
                            const file = selectedFiles[0];
                            const fileBuf = await readFileAsArrayBuffer(file);
                            const cipherBytes = fileBuf instanceof Uint8Array ? fileBuf : new Uint8Array(fileBuf);
                            const dec = await C.decryptFiles(cipherBytes, keys);

                            decryptedFileName = dec.name || "decrypted_file";
                            decryptedFileBlob = new Blob([dec.data], { type: dec.type || "application/octet-stream" });

                            $('outputText').value = `[DECRYPTED FILE: ${decryptedFileName} (${(dec.data.length / 1024).toFixed(1)} KB)]\nAuthentication Passed — 100% Intact Integrity.`;
                            $('downloadBtn').style.display = '';
                            $('verifiedBadge').classList.add('show');
                            $('resultSection').classList.add('show');
                            toast('File decrypted successfully', 'success');
                        } else if (mode === 'image') {
                            if (!imgData) { toast('Select an image first', 'error'); setButtonBusy(btn, false); return; }
                            const cv = $('workCanvas');
                            const cx = cv.getContext('2d', { willReadFrequently: true });
                            cv.width = imgData.w;
                            cv.height = imgData.h;
                            cx.drawImage(imgData.img, 0, 0);
                            const id = cx.getImageData(0, 0, cv.width, cv.height);
                            const wm = C.hasWatermarkRGBA(id.data);
                            if (!wm) showWarning('imageWarning'); else $('verifiedBadge').classList.add('show');
                            procImg(cv, cx, keys, false);
                            const url = cv.toDataURL('image/png');
                            $('resultImage').src = url;
                            $('resultImage').classList.add('show');
                            $('outputText').style.display = 'none';
                            $('downloadBtn').style.display = '';
                            $('resultSection').classList.add('show');
                            toast('Image decrypted', 'success');
                        } else if (mode === 'stego') {
                            if (!stegoImgData) { toast('Select carrier image first', 'error'); setButtonBusy(btn, false); return; }
                            const cv = $('workCanvas');
                            const cx = cv.getContext('2d', { willReadFrequently: true });
                            cv.width = stegoImgData.w;
                            cv.height = stegoImgData.h;
                            cx.drawImage(stegoImgData.img, 0, 0);
                            const result = extractTxt(cv, cx, keys);
                            if (result) {
                                $('outputText').value = result;
                                $('verifiedBadge').classList.add('show');
                                $('resultSection').classList.add('show');
                                toast('Hidden text extracted successfully', 'success');
                            } else {
                                showWarning('stegoWarning');
                                toast('No hidden text found', 'error');
                                $('resultSection').classList.add('show');
                            }
                        }
                    } catch (er) {
                        console.error('Decryption error:', er);
                        const msg = er && er.message ? er.message : String(er);
                        toast('Decryption error: ' + msg, 'error');
                        if (mode === 'files') showWarning('fileWarning');
                    }
                    setButtonBusy(btn, false);
                }, 40);
            });
        }

        // Copy & Download Result Handlers
        if ($('copyResultBtn')) {
            $('copyResultBtn').addEventListener('click', async () => {
                const out = $('outputText');
                const img = $('resultImage');
                if (out && out.style.display !== 'none' && out.value) {
                    const ok = await safeCopy(out.value);
                    toast(ok ? 'Copied to clipboard' : 'Copy failed', ok ? 'success' : 'error');
                } else if (img && img.classList.contains('show') && img.src) {
                    const ok = await safeCopyImg(img.src);
                    if (ok === 'saved') toast('Saved: Download/senc', 'success');
                    else toast(ok ? 'Image copied' : 'Long press to save', ok ? 'success' : 'info');
                } else toast('No content', 'error');
            });
        }

        if ($('downloadBtn')) {
            $('downloadBtn').addEventListener('click', () => {
                const img = $('resultImage');
                if (img && img.src && img.classList.contains('show')) {
                    safeDl(img.src, mode === 'stego' ? 'senc_hidden.png' : 'senc_encrypted.png');
                } else if (encryptedFileBlob) {
                    safeDl(encryptedFileBlob, decryptedFileName);
                } else if (decryptedFileBlob) {
                    safeDl(decryptedFileBlob, decryptedFileName);
                }
            });
        }

        // Copy QR image / Download QR as PNG (below the QR code)
        if ($('copyQrBtn')) {
            $('copyQrBtn').addEventListener('click', async () => {
                const qrBox = $('qrCode');
                if (!qrBox || !qrBox.querySelector('svg')) { toast('No QR code generated yet', 'error'); return; }
                try {
                    const pngUrl = await qrSvgToPng(qrBox.querySelector('svg'));
                    const ok = await safeCopyImg(pngUrl);
                    if (ok === 'saved') toast('Saved: Download/senc', 'success');
                    else toast(ok ? 'QR image copied' : 'Long press to save', ok ? 'success' : 'info');
                } catch (e) {
                    toast('Could not copy QR image', 'error');
                }
            });
        }

        if ($('downloadQrBtn')) {
            $('downloadQrBtn').addEventListener('click', async () => {
                const qrBox = $('qrCode');
                if (!qrBox || !qrBox.querySelector('svg')) { toast('No QR code generated yet', 'error'); return; }
                try {
                    const pngUrl = await qrSvgToPng(qrBox.querySelector('svg'));
                    safeDl(pngUrl, 'senc_qr.png');
                    toast('QR code downloaded', 'success');
                } catch (e) {
                    toast('Could not download QR', 'error');
                }
            });
        }

        // Global Keybindings
        document.addEventListener('keydown', e => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                e.preventDefault();
                if ($('encryptBtn') && $('mainActionsSection').style.display !== 'none') $('encryptBtn').click();
            }
            if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key === 'Enter') {
                e.preventDefault();
                if ($('decryptBtn') && $('mainActionsSection').style.display !== 'none') $('decryptBtn').click();
            }
        });

        if (isTg) {
            try {
                window.Telegram.WebApp.ready();
                window.Telegram.WebApp.expand();
            } catch (e) { }
        }
    });
})();
