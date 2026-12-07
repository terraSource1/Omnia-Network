// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia updates (session 19): after "Install" the server answers 202 and exits about 2 s later so its
// service manager restarts it on the new version (or, if that fails, on the previous one). This module
// polls the public /api/status until the server answers again after having been down (or after a minimum
// wait, in case the restart was too quick to see), then reloads the page. After a few minutes without an
// answer it tells the Admin what to check, and keeps polling.
// Architecture: Modular Javascript Architecture (<= 500 lines per module)

(function(window) {
    'use strict';

    const POLL_MS = 3000;
    // the old process may still answer for ~2 s after the 202: an answer before this counts only after a failure
    const MIN_WAIT_MS = 15000;
    const SLOW_MS = 5 * 60 * 1000;

    const run = { active: false, timer: null, startedAt: 0, seenDown: false, slowShown: false, onSlow: null };

    async function serverUp() {
        try {
            const res = await Omnia.api.raw('/api/status', { background: true, cache: 'no-store' });
            return !!(res && res.ok);
        } catch (e) {
            return false;
        }
    }

    function schedule() {
        run.timer = setTimeout(tick, POLL_MS);
    }

    function stop() {
        if (run.timer) clearTimeout(run.timer);
        run.timer = null;
        run.active = false;
    }

    function reloadNow() {
        stop();
        // the version the badge knew about is now installed (or rolled back): the page answers again
        if (Omnia.updates.badge) Omnia.updates.badge.forget();
        window.location.reload();
    }

    async function tick() {
        run.timer = null;
        if (!run.active) return;
        const up = await serverUp();
        const elapsed = Date.now() - run.startedAt;
        if (!up) run.seenDown = true;
        if (up && (run.seenDown || elapsed >= MIN_WAIT_MS)) {
            reloadNow();
            return;
        }
        if (elapsed >= SLOW_MS && !run.slowShown) {
            run.slowShown = true;
            if (typeof run.onSlow === 'function') run.onSlow(Math.round(elapsed / 60000));
        }
        schedule();
    }

    // a view mounted again during the restart keeps waiting and gets the slow notice
    function setOnSlow(onSlow) {
        run.onSlow = onSlow;
    }

    // onSlow(minutes): called once when the server has not come back after SLOW_MS
    function start(onSlow) {
        stop();
        run.startedAt = Date.now();
        run.seenDown = false;
        run.slowShown = false;
        run.onSlow = onSlow;
        run.active = true;
        schedule();
    }

    Omnia.updates = Omnia.updates || {};
    Omnia.updates.restart = { start, stop, tick, reloadNow, setOnSlow, isRunning: () => run.active };
})(window);
