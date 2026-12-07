// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia Web Enterprise - computed styles without style attributes (session 4n)
// The CSP has no 'unsafe-inline' for styles, so markup cannot carry style attributes. A value
// computed at render time (a bar width, a chart colour) goes in data-dyn-style="width: 42%" instead:
// this module copies it into element.style (CSSOM, allowed by the CSP) as soon as the element is in
// the page, before it is painted. Only layout and colour properties with plain values are accepted:
// no url(), no other functions than the ones listed, so injected markup cannot load or leak anything.
(function () {
    const ATTR = 'data-dyn-style';
    const PROPS = new Set([
        'width', 'height', 'min-width', 'max-width', 'min-height', 'max-height',
        'left', 'top', 'right', 'bottom', 'transform', 'opacity', 'z-index',
        'color', 'background', 'background-color', 'border-color', 'border-left-color',
        'border-top-color', 'border-right-color', 'border-bottom-color', 'fill', 'stroke',
        'grid-column', 'grid-row', 'grid-template-columns', 'flex-basis', 'flex-grow',
        'margin-left', 'padding-left', 'stroke-dasharray', 'stroke-dashoffset'
    ]);
    const FUNCTIONS = new Set(['var', 'calc', 'rgb', 'rgba', 'hsl', 'hsla', 'translate', 'translatex', 'translatey', 'rotate', 'scale', 'repeat', 'minmax']);
    const VALUE = /^[-#%.,()\w\s/+*]+$/;

    function safeValue(value) {
        if (!value || value.length > 200 || !VALUE.test(value)) return false;
        const calls = value.toLowerCase().match(/[a-z-]+(?=\()/g) || [];
        return calls.every(name => FUNCTIONS.has(name));
    }

    function applyOne(el) {
        const text = el.getAttribute(ATTR) || '';
        for (const decl of text.split(';')) {
            const at = decl.indexOf(':');
            if (at < 0) continue;
            const prop = decl.slice(0, at).trim().toLowerCase();
            const value = decl.slice(at + 1).trim();
            const allowed = PROPS.has(prop) || /^--[a-z0-9-]+$/.test(prop);
            if (allowed && safeValue(value)) el.style.setProperty(prop, value);
        }
    }

    function apply(root) {
        if (!root || root.nodeType !== 1) return;
        if (root.hasAttribute(ATTR)) applyOne(root);
        root.querySelectorAll('[' + ATTR + ']').forEach(applyOne);
    }

    const observer = new MutationObserver(records => {
        for (const record of records) {
            if (record.type === 'attributes') applyOne(record.target);
            else record.addedNodes.forEach(apply);
        }
    });
    observer.observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: [ATTR] });
    apply(document.documentElement);

    // For code that measures an element right after setting innerHTML (the observer runs a moment later)
    Omnia.dynStyle = { apply }; // window.Omnia comes from js/status_helpers.js, loaded first
})();
