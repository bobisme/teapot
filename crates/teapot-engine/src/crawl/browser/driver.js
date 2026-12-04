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
  const MAX_MATCH = 16384;
  const MAX_REFS = 64;
  const MAX_IMAGES = 1024;
  const MAX_SELECTOR = 512;
  const MAX_HREF = 2048;
  const MAX_CONTROLS = 64;
  const MAX_REQUEST_ACTION = 8192;
  const MAX_CONTROL_TEXT = 256;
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

  // Whether activating it can submit its form.
  const submits = (el) => {
    if (el.localName === 'button') return el.type !== 'button' && el.type !== 'reset';
    return el.localName === 'input' && (el.type === 'submit' || el.type === 'image');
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

  // The text the avoid matcher reads for `el`: ONE set of sources, the same
  // as the HTTP crawl's (docs/crawl.md, "What the avoid list reads"), all of
  // them, joined with ` | ` so words of two sources never fuse:
  //   aria-label; every id of aria-labelledby, each resolved to that
  //   element's text; every associated <label> (el.labels); the element's
  //   own text; EVERY descendant img[alt]; title; alt; name; id; value and
  //   placeholder where they apply.
  // One budget: MAX_MATCH characters of joined text. Reaching it, or more
  // references, labels or images than the caps, sets `cut`; an
  // aria-labelledby id that resolves to nothing sets `unresolved`. Both fail
  // closed in explore.rs before the element is clicked or submitted.
  const readAll = (s, cap) => {
    const raw = typeof s === 'string' ? s : '';
    const head = raw.slice(0, cap * 4);
    const text = head.replace(/\s+/g, ' ').trim();
    const more = raw.length > head.length && /\S/.test(raw.slice(head.length));
    return { text: text.slice(0, cap), cut: more || text.length > cap };
  };
  const matchOf = (el) => {
    const parts = [];
    let cut = false;
    let unresolved = false;
    const add = (s) => {
      const r = readAll(s, MAX_MATCH);
      if (r.text) parts.push(r.text);
      if (r.cut) cut = true;
    };
    add(el.getAttribute('aria-label'));
    const by = el.getAttribute('aria-labelledby');
    if (by) {
      const ids = by.split(/\s+/).filter(Boolean);
      if (ids.length > MAX_REFS) cut = true;
      for (const id of ids.slice(0, MAX_REFS)) {
        const target = document.getElementById(id);
        if (target) add(target.textContent);
        else unresolved = true;
      }
    }
    if (el.labels) {
      if (el.labels.length > MAX_REFS) cut = true;
      for (const l of Array.from(el.labels).slice(0, MAX_REFS)) add(l.textContent);
    }
    if (el.localName === 'input') {
      add(el.type === 'submit' || el.type === 'button' || el.type === 'reset' ? el.value : el.placeholder);
    } else if (el.localName === 'textarea') {
      add(el.placeholder);
    } else if (el.localName === 'button') {
      add(el.getAttribute('value'));
    }
    add(el.textContent);
    for (const attr of ['title', 'alt', 'name', 'id']) add(el.getAttribute(attr));
    if (el.querySelectorAll) {
      const imgs = el.querySelectorAll('img[alt]');
      if (imgs.length > MAX_IMAGES) cut = true;
      for (const img of Array.from(imgs).slice(0, MAX_IMAGES)) add(img.getAttribute('alt'));
    }
    const text = parts.join(' | ');
    return { text: text.slice(0, MAX_MATCH), cut: cut || text.length > MAX_MATCH, unresolved };
  };
  // Fields of an item for the label of `el`: the display label, the whole
  // text when it is longer, and whether even that was cut.
  const labelFields = (item, el) => {
    item.label = labelOf(el);
    const m = matchOf(el);
    if (m.text !== item.label) item.label_full = m.text;
    if (m.cut) item.label_cut = true;
    if (m.unresolved) item.label_unresolved = true;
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
          visible: visible(el),
          disabled: !!el.disabled,
        };
        labelFields(item, el);
        if (kind === 'link') {
          const href = String(el.href || '');
          item.href = href.slice(0, MAX_HREF);
          if (href.length > MAX_HREF) item.href_cut = true;
        }
        if (el.localName === 'input') item.input_type = clip(el.type, 32);
        if (kind !== 'form' && submits(el)) {
          // Its own destination and method, when it names them.
          if (el.hasAttribute('formaction')) {
            const fa = String(el.formAction || '');
            let ok = fa.length > 0 && fa.length <= MAX_HREF;
            try {
              new URL(fa);
            } catch (e) {
              ok = false;
            }
            if (ok) item.form_action = fa;
            else item.form_unresolved = true;
          }
          if (el.hasAttribute('formmethod')) item.form_method = clip(el.formMethod, 16);
        }
        if (kind === 'form') {
          // A control named `action`, `method` or `elements` shadows the
          // form's own property: read them through the prototype.
          const own = (name) => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get.call(el);
          const action = String(own('action') || '');
          item.action = action.slice(0, MAX_HREF);
          if (action.length > MAX_HREF) item.action_cut = true;
          item.method = clip(own('method'), 16);
          // Every named control, hidden ones too: requestSubmit sends them.
          const controls = [];
          let cut = false;
          const add = (name, value, type, sent) => {
            if (controls.length >= MAX_CONTROLS || name.length > MAX_CONTROL_TEXT ||
                value.length > MAX_CONTROL_TEXT) {
              cut = true;
              return;
            }
            controls.push({ name, value, type, sent });
          };
          for (const c of own('elements')) {
            if (!c.name || !['input', 'select', 'textarea'].includes(c.localName)) continue;
            const t = c.localName === 'input' ? String(c.type || '').toLowerCase() : '';
            if (['submit', 'button', 'reset', 'image', 'file'].includes(t)) continue;
            const live = !c.disabled;
            if (c.localName === 'select') {
              // Every selected option is sent, each as its own pair.
              const picked = Array.from(c.selectedOptions || []).filter((o) => !o.disabled);
              if (!picked.length) add(c.name, '', 'select', false);
              for (const o of picked) add(c.name, String(o.value), 'select', live);
            } else if (t === 'checkbox' || t === 'radio') {
              add(c.name, String(c.value), t, live && !!c.checked);
            } else {
              add(c.name, typeof c.value === 'string' ? c.value : '', t, live);
            }
          }
          item.controls = controls;
          if (cut) item.controls_truncated = true;
        } else if (el.form) {
          const f = selectorOf(el.form);
          if (f && f.length <= MAX_SELECTOR) item.form = f;
          else if (submits(el)) item.form_unresolved = true;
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
      // One route per destination, but EVERY occurrence of it is read: the
      // labels of the repeats are merged into the first (`label_full`,
      // `label_cut`, `label_unresolved`), so a destination is refused if any
      // occurrence is. A hash route is its own destination; any other
      // address is keyed without its fragment, as the frontier keys it.
      const seen = new Map();
      let used = 64 + size(location);
      // A batch: `a` is the index of the first link to read. The batch ends
      // at MAX_LINKS routes or BUDGET bytes with `next` set; the caller asks
      // again from there, so no occurrence is ever left unread, only
      // delayed (driver.rs keeps asking, within its own bounds).
      const all = document.querySelectorAll('a[href], area[href]');
      let i = Math.max(0, Number(a) || 0);
      let next = null;
      for (; i < all.length; i++) {
        const el = all[i];
        const raw = el.getAttribute('href') || '';
        let url;
        try {
          url = new URL(el.href);
        } catch (e) {
          continue;
        }
        if (url.origin !== window.location.origin) continue;
        const href = url.href.slice(0, MAX_HREF);
        const hashRoute = raw.startsWith('#/') || raw.startsWith('#!');
        const key = hashRoute ? href : href.split('#')[0];
        const prev = seen.get(key);
        if (prev) {
          const m = matchOf(el);
          const base = prev.label_full === undefined ? prev.label : prev.label_full;
          const joined = base + ' | ' + m.text;
          const grown = joined.length - base.length;
          if (used + grown > BUDGET) {
            // No room to keep what this occurrence says: refuse the route.
            prev.label_cut = true;
          } else {
            used += grown;
            prev.label_full = joined.slice(0, MAX_MATCH);
            if (m.cut || joined.length > MAX_MATCH) prev.label_cut = true;
          }
          if (m.unresolved) prev.label_unresolved = true;
          if (url.href.length > MAX_HREF) prev.href_cut = true;
          continue;
        }
        const item = { href, hash_route: hashRoute };
        if (url.href.length > MAX_HREF) item.href_cut = true;
        labelFields(item, el);
        const n = size(item) + 1;
        if (links.length > 0 && (links.length >= MAX_LINKS || used + n > BUDGET)) {
          next = i;
          break;
        }
        used += n;
        links.push(item);
        seen.set(key, item);
      }
      return out({ location, links, truncated: false, next });
    }
    case 'forms': {
      // Every form of the page as a destination to judge, in batches like
      // `routes`: the form's address and ALL it says, the form's own text
      // and that of every control it owns that a person presses (a cap
      // limits what is kept, never what is judged). Only destinations on
      // the page's origin.
      const location = String(window.location.href).slice(0, MAX_HREF);
      const links = [];
      const all = document.querySelectorAll('form');
      let used = 64 + size(location);
      let next = null;
      let i = Math.max(0, Number(a) || 0);
      // The pressable controls of the whole page, each under its owner form.
      // Scanned once and capped: a cut makes the batch incomplete.
      const MAX_SCAN = 20000;
      const scan = document.querySelectorAll('button, input');
      const owners = new Map();
      for (const c of Array.from(scan).slice(0, MAX_SCAN)) {
        const form = c.form;
        if (!form) continue;
        if (c.localName === 'input' && !['submit', 'image', 'button'].includes(String(c.type).toLowerCase())) continue;
        if (!owners.has(form)) owners.set(form, []);
        owners.get(form).push(c);
      }
      const scanCut = scan.length > MAX_SCAN;
      const sameOrigin = (text) => {
        try {
          const u = new URL(text);
          return u.origin === window.location.origin ? u : null;
        } catch (e) {
          return null;
        }
      };
      // One destination: its address and the label of every thing that
      // submits to it.
      const itemOf = (url, ms, many) => {
        const item = { href: url.href.slice(0, MAX_HREF), hash_route: false };
        if (url.href.length > MAX_HREF) item.href_cut = true;
        if (many) item.label_cut = true;
        const text = ms.map((m) => m.text).filter(Boolean).join(' | ');
        item.label = clip(text, MAX_LABEL);
        if (text.slice(0, MAX_MATCH) !== item.label) item.label_full = text.slice(0, MAX_MATCH);
        if (text.length > MAX_MATCH || ms.some((m) => m.cut)) item.label_cut = true;
        if (ms.some((m) => m.unresolved)) item.label_unresolved = true;
        return item;
      };
      for (; i < all.length; i++) {
        const f = all[i];
        // Every control the form owns, by the document's own owner of each
        // (`form=id` ones outside it too, `input type=image` included,
        // which `form.elements` leaves out), and the `[role=button]` it holds.
        const pressed = Array.from(new Set([
          ...(owners.get(f) || []),
          ...f.querySelectorAll('button, input[type=submit], input[type=image], input[type=button], [role=button]'),
        ]));
        const many = pressed.length > MAX_CONTROLS * 4;
        const controls = pressed.slice(0, MAX_CONTROLS * 4);
        const own = [];
        const by = new Map();
        for (const c of controls) {
          // A control that submits with its own `formaction` sends there.
          if (submits(c) && c.hasAttribute('formaction')) {
            const u = sameOrigin(c.formAction);
            if (u) {
              const list = by.get(u.href) || { url: u, ms: [matchOf(f)] };
              list.ms.push(matchOf(c));
              by.set(u.href, list);
            }
          } else {
            own.push(c);
          }
        }
        const items = [];
        // A form with no action submits to the page itself: no new
        // destination.
        const url = (f.getAttribute('action') || '').trim() ? sameOrigin(f.action) : null;
        if (url) items.push(itemOf(url, [matchOf(f), ...own.map((c) => matchOf(c))], many));
        for (const { url: u, ms } of by.values()) items.push(itemOf(u, ms, many));
        const n = items.reduce((t, it) => t + size(it) + 1, 0);
        if (links.length > 0 && (links.length + items.length > MAX_LINKS || used + n > BUDGET)) {
          next = i;
          break;
        }
        used += n;
        links.push(...items);
      }
      return out({ location, links, truncated: scanCut, next });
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
    case 'form-request': {
      // What requestSubmit() would send now, after every fill and its
      // handlers: the live action and method (through the prototype, so a
      // control named `action` cannot shadow them) and the form data, at
      // full length. A cap makes it `too_large` instead of cutting it.
      const got = find(a);
      if (got.error) return out(got);
      const form = got.el.localName === 'form' ? got.el : got.el.form;
      if (!form) return out({ error: 'not-a-form' });
      const own = (name) => Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, name).get.call(form);
      const action = String(own('action') || '');
      let too_large = action.length > MAX_REQUEST_ACTION;
      const pairs = [];
      let has_file = false;
      for (const [name, value] of new FormData(form)) {
        if (typeof value !== 'string') has_file = true;
        if (pairs.length >= MAX_CONTROLS || name.length > MAX_CONTROL_TEXT) {
          too_large = true;
          break;
        }
        const v = typeof value === 'string' ? value : '';
        if (v.length > MAX_CONTROL_TEXT) too_large = true;
        pairs.push([name, v.slice(0, MAX_CONTROL_TEXT)]);
      }
      // A password control by what it is now (type), not by its name.
      const typeOf = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
      let has_password = false;
      for (const el of own('elements')) {
        if (el instanceof HTMLInputElement && typeOf.call(el) === 'password') has_password = true;
      }
      return out({
        action: too_large ? action.slice(0, MAX_HREF) : action,
        method: String(own('method') || ''),
        enctype: String(own('enctype') || ''),
        pairs,
        too_large,
        has_password,
        has_file,
      });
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
