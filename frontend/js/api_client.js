// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - API client (one place for requests, errors, 401 and 403)
// Architecture: Modular Javascript Architecture (<= 500 lines per module)
//
// Loaded first by app.js (login.html is frozen and does not load it: the login_* modules keep
// plain fetch). Usage:
//
//   const data = await Omnia.api.get('/api/it-assets/devices');            // parsed JSON
//   await Omnia.api.post('/api/calendar/schedule', payload);               // JSON body
//   await Omnia.api.put(path, body); await Omnia.api.delete(path, body);
//   await Omnia.api.post('/api/system/backup/upload', formData);           // FormData as is
//   const res = await Omnia.api.raw('/api/security/report/pdf');           // Response (blobs, streams)
//
// Paths stay relative (starting with /api/). A 2xx answer resolves with the parsed JSON body (null when the
// body is empty). Anything else rejects with an `Omnia.api.ApiError`:
//   status  HTTP status, 0 when the server could not be reached (message: the browser's text)
//   code    machine code: body.code, else body.detail when it is a code (`area_not_allowed`),
//           else 'network_error' / 'invalid_json' / 'http_<status>'
//   detail  body.detail as the server sent it (undefined when absent): show it or your own text
//   message detail, body.message or `HTTP <status>`
//   body    the parsed error body ({} when none)
// A screen that shows the server's error fields reads them with `.catch(Omnia.api.errorBody)`:
// an HTTP error resolves with its body, an unreachable server still rejects.
// `.catch(Omnia.api.failWith(text))` turns an HTTP error into `new Error(detail || text)`.
//
// opts (all optional): headers, signal, cache, keepalive;
//   orNull      true resolves null instead of rejecting on a non-2xx answer (the old
//               `if (res.ok) { ... }`); an unreachable server still rejects;
//   withStatus  true resolves `{ ok, status, data }` for every HTTP answer, error or not (data is
//               the parsed body, {} when an error has none), for screens that branch on the
//               status (409, 404...); an unreachable server still rejects;
//   background  true always sends `X-Omnia-Background: 1` (the request does not keep the idle
//               session alive), false never sends it; left out, it is sent when the user did
//               nothing in the last 10 s (polling, auto-refresh).
//
// Every request, also a plain `fetch()` still left in a module (window.fetch is routed here), gets:
//   401 + `X-Omnia-Session: expired`  -> session expired: back to login.html?expired=1
//   401 from the access check without that mark (session deleted: role or password changed,
//       or its expiry already reported to a parallel request) -> the same
//   403 role refusal / `area_not_allowed` -> the existing toast
//   403 `two_factor_required`        -> logout and the login page walks through the enrolment
//   409 `scan_terms_not_accepted`    -> the lawful-use dialog (scan_terms.js); once confirmed the
//                                      request is sent again, once (session 20a)

window.Omnia = window.Omnia || {};

(function() {
    const nativeFetch = window.fetch.bind(window);
    // A request sent within this time after a click, key press, scroll or touch is caused by the user
    const USER_ACTION_WINDOW_MS = 10000;
    const EXPIRED_URL = 'login.html?expired=1';
    // the server's answer when a session's role is below the route's level
    const ROLE_REFUSAL = 'Permessi insufficienti per questa operazione.';
    // the server's answer when the request carries no live session (firewall.rs, no expired mark):
    // a session ended by a role or password change, or already reported expired to another request
    const NO_SESSION = 'Sessione non autenticata o scaduta. Effettuare il login.';
    const ERROR_TOAST_MS = 5000;

    // Opening the page (login, reload, a link) is itself a user action
    let lastInteraction = Date.now();
    let redirecting = false;
    let twoFactorRedirect = false;
    let scopeToastAt = 0;
    const userResponseListeners = [];

    ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach(type => {
        window.addEventListener(type, e => {
            if (e.isTrusted) lastInteraction = Date.now();
        }, { capture: true, passive: true });
    });

    class ApiError extends Error {
        constructor(status, body, fallbackCode) {
            const data = body && typeof body === 'object' ? body : {};
            const detail = data.detail;
            const detailIsCode = typeof detail === 'string' && /^[a-z0-9_]+$/.test(detail);
            super((typeof detail === 'string' && detail) || data.message || fallbackCode || `HTTP ${status}`);
            this.name = 'ApiError';
            this.status = status;
            this.code = data.code || (detailIsCode ? detail : null) || fallbackCode || `http_${status}`;
            this.detail = detail;
            this.body = data;
        }
    }

    function requestUrl(input) {
        try {
            return new URL(input instanceof Request ? input.url : String(input), window.location.href);
        } catch (e) {
            return null;
        }
    }

    function withBackgroundHeader(input, init) {
        const headers = new Headers((init && init.headers) || (input instanceof Request ? input.headers : undefined));
        headers.set('X-Omnia-Background', '1');
        return { ...(init || {}), headers };
    }

    // The session ended on the server: forget the user and show the login page once
    function expireSession() {
        if (redirecting) return;
        redirecting = true;
        // the other windows of this browser go to the login page too (multi_window.js)
        if (window.Omnia.multiWindow) window.Omnia.multiWindow.announce('expired');
        localStorage.removeItem('omnia_user');
        localStorage.removeItem('omnia_login_timestamp');
        window.location.href = EXPIRED_URL;
    }

    // A session the server no longer knows: the login page, not a "data not available" screen.
    // Only the access check's own answer: a wrong password typed to confirm an action is a 401 too.
    function sessionGone(response) {
        response.clone().json().then(body => {
            if (body && body.detail === NO_SESSION && !twoFactorRedirect) expireSession();
        }).catch(() => {});
    }

    // Any view's refused action says why, without each view handling HTTP 403 itself
    function explainRefusal(response, background) {
        response.clone().json().then(body => {
            const toast = typeof window.showToast === 'function' ? window.showToast : null;
            // network-wide data refused to a Local user: said once per page, not as a fault
            if (body && body.detail === 'scope_not_allowed' && toast && !background && Date.now() - scopeToastAt > ERROR_TOAST_MS) {
                scopeToastAt = Date.now();
                toast(t('login_i18n.scope_denied_toast'), 'warning', ERROR_TOAST_MS);
            }
            if (body && body.detail === ROLE_REFUSAL && toast) toast(t('permission_denied_action'), 'error', ERROR_TOAST_MS);
            if (body && body.detail === 'area_not_allowed' && toast) toast(t('login_i18n.area_denied_toast'), 'error', ERROR_TOAST_MS);
            // plain HTTP from another PC while Omnia's own HTTPS is on (session 4n B)
            if (body && body.code === 'https_required' && toast) toast(t('login_i18n.https_required'), 'error', ERROR_TOAST_MS);
            // an Admin account that must enrol in 2FA first: the login page walks through it
            if (body && body.detail === 'two_factor_required' && !twoFactorRedirect) {
                twoFactorRedirect = true;
                localStorage.setItem('omnia_logout_reason', t('two_factor.enrol_required_notice'));
                nativeFetch('/api/logout', { method: 'POST' }).finally(() => { window.location.href = 'login.html'; });
            }
        }).catch(() => {});
    }

    // A scan refused until an Admin confirms the lawful use of scans: the dialog, then the same
    // request again. A Request object's body can be read once, so only (url, init) requests retry.
    async function scanTermsRefusal(response, input) {
        if (response.status !== 409 || input instanceof Request || !(window.Omnia.scanTerms && window.Omnia.scanTerms.confirm)) return false;
        const body = await response.clone().json().catch(() => null);
        return !!body && body.detail === window.Omnia.scanTerms.REFUSAL;
    }

    // Sends one request with the shared session rules. `init.background`: see the header comment.
    // Only our own API gets the header: on another origin it would force a CORS preflight.
    async function raw(input, init) {
        const response = await send(input, init);
        if (await scanTermsRefusal(response, input) && await window.Omnia.scanTerms.confirm()) return send(input, init);
        return response;
    }

    async function send(input, init) {
        const { background: forced, ...fetchInit } = init || {};
        const url = requestUrl(input);
        const isApi = !!url && url.origin === window.location.origin && url.pathname.startsWith('/api/');
        const auto = forced === undefined;
        const background = isApi && (auto ? Date.now() - lastInteraction > USER_ACTION_WINDOW_MS : forced === true);
        const response = await nativeFetch(input, background ? withBackgroundHeader(input, fetchInit) : (init ? fetchInit : undefined));
        if (response.status === 403) explainRefusal(response, background);
        if (response.status === 401 && response.headers.get('X-Omnia-Session') === 'expired') {
            expireSession();
        } else if (response.status === 401 && isApi) {
            sessionGone(response);
        } else if (isApi && auto && !background && response.ok) {
            userResponseListeners.forEach(fn => { try { fn(response); } catch (e) { console.error(e); } });
        }
        return response;
    }

    function isBodyAsIs(body) {
        return typeof body === 'string' || body instanceof FormData || body instanceof Blob
            || body instanceof URLSearchParams || body instanceof ArrayBuffer;
    }

    async function readJson(response) {
        const text = await response.text();
        if (!text) return null;
        try {
            return JSON.parse(text);
        } catch (e) {
            if (response.ok) throw new ApiError(response.status, null, 'invalid_json');
            return null;
        }
    }

    async function request(method, path, body, opts) {
        const { headers: extraHeaders, orNull, withStatus, ...rest } = opts || {};
        const headers = new Headers(extraHeaders || undefined);
        const init = { ...rest, method, headers };
        if (body !== undefined && body !== null) {
            if (isBodyAsIs(body)) {
                init.body = body;
            } else {
                if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
                init.body = JSON.stringify(body);
            }
        }
        let response;
        try {
            response = await raw(path, init);
        } catch (e) {
            if (e && e.name === 'AbortError') throw e;
            const err = new ApiError(0, null, 'network_error');
            // keep the browser's own text ("Failed to fetch"): screens show it as before
            if (e && e.message) err.message = e.message;
            err.cause = e;
            throw err;
        }
        if (!response.ok && orNull) return null;
        const data = await readJson(response);
        if (withStatus) return { ok: response.ok, status: response.status, data: data || (response.ok ? null : {}) };
        if (!response.ok) throw new ApiError(response.status, data);
        return data;
    }

    window.Omnia.api = {
        ApiError,
        raw,
        errorBody: err => {
            if (err instanceof ApiError && err.status > 0) return err.body;
            throw err;
        },
        // `.catch(Omnia.api.failWith(t('x.failed')))`: an HTTP error rejects with an Error whose
        // message is the server's detail or the given text; an unreachable server rejects as is
        failWith: fallback => err => {
            if (err instanceof ApiError && err.status > 0) throw new Error(err.detail || fallback);
            throw err;
        },
        get: (path, opts) => request('GET', path, undefined, opts),
        post: (path, body, opts) => request('POST', path, body, opts),
        put: (path, body, opts) => request('PUT', path, body, opts),
        patch: (path, body, opts) => request('PATCH', path, body, opts),
        delete: (path, body, opts) => request('DELETE', path, body, opts),
        // For the idle session timer (session_timer.js)
        lastInteraction: () => lastInteraction,
        isRedirecting: () => redirecting,
        expireSession,
        // fn(response) after each successful request the user caused (it moved the server's deadline)
        onUserResponse: fn => { userResponseListeners.push(fn); }
    };

    // Modules not migrated yet (and vendor code) get the same 401/403/background handling
    window.fetch = raw;
})();
