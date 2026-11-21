function (op, a, b) {
  // The crawl driver's page script (bn-2x2x, plan 9.1).
  //
  // `driver.rs` sends this text unchanged with `Runtime.callFunctionOn`, in
  // an isolated world of the page's main frame: it shares the DOM with the
  // page but not its globals or prototypes, so the page cannot change what
  // this code calls or read what it keeps. Every argument arrives as a JSON
  // value (`op` names the operation, `a` and `b` are its operands); nothing
  // the page supplied is ever evaluated as code.
  //
  // Every operation returns one JSON string. `elements` and `routes` stop
  // adding entries before the string passes BUDGET bytes (UTF-8) and say
  // `truncated`; driver.rs refuses any result larger than its
  // MAX_RESULT_BYTES (256 KiB) before parsing it, and bounds every field
  // again. A test in `lab-tests/crawl_driver.rs` keeps these numbers equal
  // to the Rust constants.
  'use strict';
  const BUDGET = 200000;
  const MAX_ELEMENTS = 500;
  const MAX_LINKS = 500;
  const MAX_LABEL = 200;
  const MAX_SELECTOR = 512;
  const MAX_HREF = 2048;
  const MAX_FILL = 4096;
  const QUERY = 'a[href], button, [role=button], [role=tab], [role=menuitem], ' +
    'input:not([type=hidden]), select, textarea, form';

  const enc = new TextEncoder();
  const size = (v) => enc.encode(JSON.stringify(v)).length;
  const clip = (s, n) => (typeof s === 'string' ? s : '').replace(/\s+/g, ' ').trim().slice(0, n);
  const out = (v) => JSON.stringify(v);

  const unique = (s) => {
    try {
      return document.querySelectorAll(s).length === 1;
    } catch (e) {
      return false;
    }
  };

  // A selector that names exactly this element now, preferring what
  // survives a re-render: an id, a test id, a name, then the tag path.
  const selectorOf = (el) => {
    if (el.id) {
      const s = '#' + CSS.escape(el.id);
      if (unique(s)) return s;
    }
    const tag = el.localName;
    for (const attr of ['data-testid', 'data-test', 'name', 'aria-label']) {
      const v = el.getAttribute(attr);
      if (v && v.length <= 100) {
        const s = tag + '[' + attr + '="' + CSS.escape(v) + '"]';
        if (unique(s)) return s;
      }
    }
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1) {
      if (node !== el && node.id) {
        const s = '#' + CSS.escape(node.id);
        if (unique(s)) {
          parts.unshift(s);
          break;
        }
      }
      if (node === document.documentElement) {
        parts.unshift('html');
        break;
      }
      let n = 1;
      for (let sib = node.previousElementSibling; sib; sib = sib.previousElementSibling) {
        if (sib.localName === node.localName) n += 1;
      }
      parts.unshift(node.localName + ':nth-of-type(' + n + ')');
      node = node.parentElement;
    }
    return parts.join(' > ');
  };

  const visible = (el) => {
    if (typeof el.checkVisibility === 'function' &&
      !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const kindOf = (el) => {
    const role = (el.getAttribute('role') || '').toLowerCase();
    if (role === 'tab') return 'tab';
    if (role === 'menuitem') return 'menuitem';
    switch (el.localName) {
      case 'a': return 'link';
      case 'button': return 'button';
      case 'input': return 'input';
      case 'select': return 'select';
      case 'textarea': return 'textarea';
      case 'form': return 'form';
      default: return role === 'button' ? 'button' : null;
    }
  };

  const labelOf = (el) => {
    const aria = el.getAttribute('aria-label');
    if (aria) return clip(aria, MAX_LABEL);
    if (el.labels && el.labels.length > 0) {
      const t = clip((el.labels[0].textContent || '').slice(0, MAX_LABEL * 4), MAX_LABEL);
      if (t) return t;
    }
    if (el.localName === 'input') {
      const t = el.type === 'submit' || el.type === 'button' || el.type === 'reset' ? el.value : el.placeholder;
      if (t) return clip(t, MAX_LABEL);
    }
    const text = clip((el.textContent || '').slice(0, MAX_LABEL * 4), MAX_LABEL);
    if (text) return text;
    for (const attr of ['title', 'placeholder', 'name', 'alt']) {
      const v = el.getAttribute(attr);
      if (v) return clip(v, MAX_LABEL);
    }
    const img = el.querySelector ? el.querySelector('img[alt]') : null;
    return img ? clip(img.getAttribute('alt'), MAX_LABEL) : '';
  };

  const find = (s) => {
    if (typeof s !== 'string' || s.length === 0 || s.length > MAX_SELECTOR) return { error: 'bad-selector' };
    try {
      const el = document.querySelector(s);
      return el ? { el } : { error: 'not-found' };
    } catch (e) {
      return { error: 'bad-selector' };
    }
  };

  switch (op) {
    case 'install': {
      if (!globalThis.__teapotCrawl) {
        const state = { mutations: 0 };
        new MutationObserver((records) => {
          state.mutations += records.length;
        }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
        globalThis.__teapotCrawl = state;
      }
      return out({ installed: true });
    }
    case 'mutations': {
      const state = globalThis.__teapotCrawl;
      const n = state ? state.mutations : 0;
      if (state) state.mutations = 0;
      return out({ mutations: n, installed: !!state });
    }
    case 'elements': {
      const elements = [];
      let used = 64;
      let truncated = false;
      for (const el of document.querySelectorAll(QUERY)) {
        if (elements.length >= MAX_ELEMENTS) {
          truncated = true;
          break;
        }
        const kind = kindOf(el);
        if (!kind) continue;
        const selector = selectorOf(el);
        if (!selector || selector.length > MAX_SELECTOR) {
          truncated = true;
          continue;
        }
        const item = {
          selector,
          kind,
          tag: el.localName,
          label: labelOf(el),
          visible: visible(el),
          disabled: !!el.disabled,
        };
        if (kind === 'link') item.href = String(el.href || '').slice(0, MAX_HREF);
        if (el.localName === 'input') item.input_type = clip(el.type, 32);
        if (kind === 'form') {
          item.action = String(el.action || '').slice(0, MAX_HREF);
          item.method = clip(el.method, 16);
        } else if (el.form) {
          const f = selectorOf(el.form);
          if (f && f.length <= MAX_SELECTOR) item.form = f;
        }
        const n = size(item) + 1;
        if (used + n > BUDGET) {
          truncated = true;
          break;
        }
        used += n;
        elements.push(item);
      }
      return out({ elements, truncated });
    }
    case 'routes': {
      const location = String(window.location.href).slice(0, MAX_HREF);
      const links = [];
      const seen = new Set();
      let used = 64 + size(location);
      let truncated = false;
      for (const el of document.querySelectorAll('a[href]')) {
        if (links.length >= MAX_LINKS) {
          truncated = true;
          break;
        }
        const raw = el.getAttribute('href') || '';
        let url;
        try {
          url = new URL(el.href);
        } catch (e) {
          continue;
        }
        if (url.origin !== window.location.origin) continue;
        const href = url.href.slice(0, MAX_HREF);
        if (seen.has(href)) continue;
        seen.add(href);
        const item = {
          href,
          label: labelOf(el),
          hash_route: raw.startsWith('#/') || raw.startsWith('#!'),
        };
        const n = size(item) + 1;
        if (used + n > BUDGET) {
          truncated = true;
          break;
        }
        used += n;
        links.push(item);
      }
      return out({ location, links, truncated });
    }
    case 'point': {
      const got = find(a);
      if (got.error) return out(got);
      const el = got.el;
      el.scrollIntoView({ block: 'center', inline: 'center' });
      if (!visible(el)) return out({ error: 'not-visible' });
      const r = el.getBoundingClientRect();
      return out({ x: r.left + r.width / 2, y: r.top + r.height / 2 });
    }
    case 'fill': {
      const got = find(a);
      if (got.error) return out(got);
      const el = got.el;
      const value = typeof b === 'string' ? b.slice(0, MAX_FILL) : '';
      if (el.localName === 'select') {
        const option = Array.from(el.options).find((o) => o.value === value || clip(o.textContent, MAX_LABEL) === value);
        if (!option) return out({ error: 'no-such-option' });
        el.value = option.value;
        el.dispatchEvent(new Event('input', { bubbles: true }));
        el.dispatchEvent(new Event('change', { bubbles: true }));
        return out({ mode: 'done' });
      }
      if (el.localName === 'input' && (el.type === 'checkbox' || el.type === 'radio')) {
        return out({ mode: 'click' });
      }
      const text = el.localName === 'textarea' || el.isContentEditable ||
        (el.localName === 'input' && !['button', 'submit', 'reset', 'image', 'file', 'hidden'].includes(el.type));
      if (!text) return out({ error: 'not-fillable' });
      if (el.disabled || el.readOnly) return out({ error: 'not-fillable' });
      el.scrollIntoView({ block: 'center', inline: 'center' });
      el.focus();
      if (typeof el.select === 'function') {
        el.select();
      } else {
        const range = document.createRange();
        range.selectNodeContents(el);
        const sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      return out({ mode: 'type' });
    }
    case 'submit': {
      const got = find(a);
      if (got.error) return out(got);
      const form = got.el.localName === 'form' ? got.el : got.el.form;
      if (!form) return out({ error: 'not-a-form' });
      if (typeof form.requestSubmit === 'function') {
        form.requestSubmit();
      } else {
        form.submit();
      }
      return out({ mode: 'done' });
    }
    default:
      return out({ error: 'unknown-op' });
  }
}
