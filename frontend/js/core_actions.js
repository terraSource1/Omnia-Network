// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - Declarative event actions (replaces inline on*= handlers)
// The Content-Security-Policy forbids inline handlers, so markup names the handler instead:
//   <button data-on-click="openModal" data-args='["id", "$event"]'>
// The name is resolved on window when the event fires (dotted names allowed: "OmniaFleet.open").
// Special args: "$event" the event, "$el" the element, "$value" el.value, "$checked" el.checked.
// data-prevent="1" calls preventDefault() (the old `return false`), data-stop="1" stops propagation.
// An element with several handlers needing different arguments uses data-args-<event>
// (e.g. data-args-mouseover / data-args-mouseout); it wins over data-args for that event.
// Values written into data-args from JS-built HTML must be JSON.stringify'd and then HTML-escaped.
//
// Supported events:
//   bubbling (every matching ancestor runs, innermost first): click, dblclick, contextmenu, change,
//     input, submit, keydown, keyup, mouseover, mouseout, dragstart, dragover, dragleave, drop
//   non-bubbling (capture phase, only when event.target itself has the attribute): focus, blur,
//     load, error, mouseenter, mouseleave, invalid
// Shared actions: hideModalOverlay() (only hides #modal-overlay, unlike closeModal()),
//   setElementStyle(el, styles) for hover effects, cancelEvent(event) for preventDefault-only forms.

(function() {
    if (window.OmniaActions) return;

    // Bubbling events: one listener on document handles every element
    const BUBBLING = [
        'click', 'dblclick', 'contextmenu', 'change', 'input', 'submit', 'keydown', 'keyup',
        'mouseover', 'mouseout', 'dragstart', 'dragover', 'dragleave', 'drop'
    ];
    // Events that don't bubble: caught in the capture phase, only the target's own handler runs
    const TARGET_ONLY = ['focus', 'blur', 'load', 'error', 'mouseenter', 'mouseleave', 'invalid'];

    function resolve(name) {
        let owner = null;
        let fn = window;
        for (const part of name.split('.')) {
            if (fn == null) return null;
            owner = fn;
            fn = fn[part];
        }
        return typeof fn === 'function' ? { fn, owner: owner === window ? null : owner } : null;
    }

    function buildArgs(el, event) {
        const raw = el.getAttribute('data-args-' + event.type) ?? el.getAttribute('data-args');
        if (!raw) return [];
        let list;
        try {
            list = JSON.parse(raw);
        } catch (e) {
            console.error('data-args is not valid JSON:', raw, el);
            return null;
        }
        if (!Array.isArray(list)) list = [list];
        return list.map(arg => {
            if (arg === '$event') return event;
            if (arg === '$el') return el;
            if (arg === '$value') return el.value;
            if (arg === '$checked') return el.checked;
            return arg;
        });
    }

    function run(el, event) {
        const attr = 'data-on-' + event.type;
        const name = el.getAttribute(attr);
        const target = name && resolve(name);
        if (!target) {
            console.error(`${attr}: no function "${name}" on window`, el);
            return;
        }
        const args = buildArgs(el, event);
        if (args === null) return;
        if (el.getAttribute('data-prevent') === '1') event.preventDefault();
        if (el.getAttribute('data-stop') === '1') event.stopPropagation();
        // A dotted name keeps its object as receiver (OmniaFleet.open()), a plain one gets the element
        const result = target.fn.apply(target.owner || el, args);
        if (result === false) event.preventDefault();
    }

    function onBubbling(event) {
        const attr = 'data-on-' + event.type;
        // Every matching ancestor runs, innermost first, as inline handlers did while bubbling
        for (let el = event.target; el && el.nodeType === 1; el = el.parentElement) {
            if (el.hasAttribute(attr)) run(el, event);
            if (event.cancelBubble) {
                // The handler stopped propagation: later document/window listeners must not see it either
                event.stopImmediatePropagation();
                return;
            }
        }
    }

    function onTargetOnly(event) {
        const el = event.target;
        if (el && el.nodeType === 1 && el.hasAttribute('data-on-' + event.type)) run(el, event);
    }

    BUBBLING.forEach(type => document.addEventListener(type, onBubbling));
    TARGET_ONLY.forEach(type => document.addEventListener(type, onTargetOnly, true));

    // The most common inline handler (76 copies): hide the shared modal overlay, nothing else.
    // closeModal() in core.js also resets the modal layout, so it is not a drop-in replacement.
    window.hideModalOverlay = function() {
        const overlay = document.getElementById('modal-overlay');
        if (overlay) overlay.style.display = 'none';
    };

    // Inline hover effects (this.style.x = ...): data-on-mouseover="setElementStyle"
    // data-args-mouseover='["$el", {"background": "#f1f5f9"}]', same for mouseout
    window.setElementStyle = function(el, styles) {
        Object.assign(el.style, styles);
    };

    // Forms whose inline submit handler only returned false (their button handler does the work)
    window.cancelEvent = function(event) {
        event.preventDefault();
    };

    window.OmniaActions = { events: BUBBLING.concat(TARGET_ONLY) };
})();
