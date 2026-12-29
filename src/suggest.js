// Command suggestions from shell history, for SSH and local terminals.
// Nothing here is saved to disk, and a suggestion is only ever typed in:
// the user always presses Enter themselves.
(function (root) {
'use strict';

const SECRET = [
  /(pass(word|wd|phrase)?|secret|token|api[-_]?key|access[-_]?key|credential)\w*["']?\s*[=:]\s*\S/i,
  /--?(pass(word|wd|phrase)?|token|secret|api[-_]?key)[=\s]+\S/i,
  /\bsshpass\b|authorization:|\bbearer\s/i,
  /:\/\/[^\s/:@]+:[^\s@]+@/,           // https://user:pass@host
  /\s(-u|--user)[=\s]*[^\s:]+:\S+/,    // curl -u user:pass
  /\b(mysql|mariadb|mysqldump|mysqladmin)\b.*\s-p\S/i,
];
// a prompt that asks for a secret but still echoes it
const SECRET_PROMPT = /(pass(word|phrase|code)?|sandi|\bpin|otp|token|secret|kode|code)[^$#>%]*[:?]\s*$/i;

function recordable(cmd) {
  return cmd.length >= 2 && cmd.length <= 500 && !/^\s/.test(cmd)
    && !/[\x00-\x1f\x7f-\x9f\ufffd]/.test(cmd) && !SECRET.some(r => r.test(cmd));
}

/** Known commands of one host or shell, ranked by recency plus frequency. */
class History {
  constructor() { this.items = new Map(); this.clock = 0; this.loaded = false; }
  add(cmd, at) {
    cmd = cmd.replace(/\s+$/, '');
    if (!recordable(cmd)) return;
    const it = this.items.get(cmd) || { n: 0, at: -Infinity };
    it.n++; it.at = Math.max(it.at, at === undefined ? ++this.clock : at);
    this.items.set(cmd, it);
  }
  /** list is oldest first and older than anything typed in this session */
  load(list) {
    if (this.loaded) return;
    this.loaded = true;
    list.forEach((c, i) => this.add(c, i - list.length));
  }
  match(prefix, max) {
    if (prefix.trim().length < 2) return [];
    const hits = [];
    for (const [cmd, it] of this.items)
      if (cmd.length > prefix.length && cmd.startsWith(prefix)) hits.push([it.at + Math.min(it.n, 20) * 25, cmd]);
    return hits.sort((a, b) => b[0] - a[0]).slice(0, max).map(h => h[1]);
  }
}

/** Follows what the user types to know the current command line. */
class LineTracker {
  constructor() { this.line = ''; this.sure = true; }
  /** onEnter(line) runs for each Enter while the line is known for certain */
  feed(data, onEnter) {
    // terminal replies (cursor position, focus, device attributes, mouse), not keys
    if (/^\x1b\[(\d+;\d+R|[IO]|[?>][\d;]*c|<[\d;]+[Mm]|M[\s\S]{3})$/.test(data)) return;
    const paste = /^\x1b\[200~([\s\S]*)\x1b\[201~$/.exec(data);
    if (paste) {
      // a bracketed paste may hold newlines that do not run anything
      if (/[\x00-\x1f\x7f]/.test(paste[1])) this.sure = false; else this.line += paste[1];
      return;
    }
    if (data[0] === '\x1b') { this.sure = false; return; } // arrows, Home, Alt+...
    for (const ch of data) {
      if (ch === '\r' || ch === '\n') { if (this.sure) onEnter(this.line); this.reset(); }
      else if (ch === '\x03' || ch === '\x15') this.reset();        // Ctrl+C, Ctrl+U
      else if (ch === '\x7f' || ch === '\b') this.line = Array.from(this.line).slice(0, -1).join('');
      else if (ch < ' ') this.sure = false;                          // Tab, Ctrl+R...
      else this.line += ch;
    }
  }
  reset() { this.line = ''; this.sure = true; }
}

/** Text of the (possibly wrapped) line up to and after the cursor. */
function aroundCursor(term) {
  const b = term.buffer.active;
  let y = b.baseY + b.cursorY;
  const cur = b.getLine(y);
  if (!cur) return { before: '', after: '' };
  let before = cur.translateToString(false, 0, b.cursorX);
  const after = cur.translateToString(true, b.cursorX);
  while (y > 0 && b.getLine(y).isWrapped) before = b.getLine(--y).translateToString(false) + before;
  return { before, after };
}

/** The typed line counts only if the terminal shows it: passwords are not echoed. */
function echoed(term, line) {
  const { before, after } = aroundCursor(term);
  if (after.trim() || !before.endsWith(line)) return false;
  return !SECRET_PROMPT.test(before.slice(0, before.length - line.length));
}

/**
 * opts: history, send(text), chips (true = tappable list, false = ghost text).
 * Every byte sent to the session must also go through feed().
 */
class Suggest {
  constructor(term, host, opts) {
    this.term = term; this.opts = opts; this.host = host;
    this.tracker = new LineTracker(); this.hits = []; this.frame = 0;
    this.el = document.createElement('div');
    this.el.className = opts.chips ? 'sug-chips' : 'sug-ghost';
    this.el.style.display = 'none';
    if (opts.chips) {
      host.appendChild(this.el);
      this.el.addEventListener('click', e => {
        const b = e.target.closest('button');
        if (b && this.hits.includes(b.textContent)) this.accept(b.textContent);
      });
    } else term.element.querySelector('.xterm-screen').appendChild(this.el);
    const later = () => this.schedule();
    term.onWriteParsed(later); term.onResize(later); term.onScroll(later);
  }
  feed(data) {
    this.tracker.feed(data, line => {
      if (this.usable() && line && echoed(this.term, line)) this.opts.history.add(line);
    });
    this.hide(); // until the terminal has echoed the new text
    this.schedule();
  }
  usable() { return this.term.buffer.active.type === 'normal'; } // not vim, less, top
  schedule() {
    if (!this.frame) this.frame = requestAnimationFrame(() => { this.frame = 0; this.render(); });
  }
  hide() { this.hits = []; this.el.style.display = 'none'; }
  render() {
    const { line, sure } = this.tracker, b = this.term.buffer.active;
    const ok = sure && line && !/^\s/.test(line) && this.usable() && b.viewportY === b.baseY && echoed(this.term, line);
    const hits = ok ? this.opts.history.match(line, this.opts.chips ? 3 : 1) : [];
    if (!hits.length) { this.hide(); return; }
    this.hits = hits;
    const screen = this.term.element.querySelector('.xterm-screen');
    const cw = screen.clientWidth / this.term.cols, ch = screen.clientHeight / this.term.rows;
    const s = this.el.style;
    if (this.opts.chips) {
      this.el.replaceChildren(...hits.map(h => {
        const btn = document.createElement('button'); btn.type = 'button'; btn.textContent = h; return btn;
      }));
      s.display = '';
      // docked at the bottom, or just above the cursor line if it would cover it
      const host = this.host.getBoundingClientRect(), scr = screen.getBoundingClientRect();
      const top = scr.top - host.top + b.cursorY * ch;
      s.bottom = top + ch > host.height - this.el.offsetHeight ? (host.height - top) + 'px' : '0px';
    } else {
      this.el.textContent = hits[0].slice(line.length);
      Object.assign(s, {
        display: '', left: b.cursorX * cw + 'px', top: b.cursorY * ch + 'px',
        maxWidth: (this.term.cols - b.cursorX) * cw + 'px', height: ch + 'px', lineHeight: ch + 'px',
        fontFamily: this.term.options.fontFamily, fontSize: this.term.options.fontSize + 'px',
      });
    }
  }
  accept(cmd) {
    const { line, sure } = this.tracker;
    // checked again: the line may have changed since it was drawn
    if (!sure || !cmd || !cmd.startsWith(line) || !echoed(this.term, line)) return false;
    this.opts.send(cmd.slice(line.length));
    return true;
  }
  /** Right arrow accepts the ghost text; returns true if the key was used */
  key(e) {
    if (this.opts.chips || e.type !== 'keydown' || e.key !== 'ArrowRight') return false;
    if (e.ctrlKey || e.shiftKey || e.altKey || e.metaKey || !this.hits.length) return false;
    if (!this.accept(this.hits[0])) return false;
    e.preventDefault();
    return true;
  }
}

root.TermSuggest = { History, LineTracker, Suggest, recordable, echoed };
})(typeof window === 'undefined' ? globalThis : window);
