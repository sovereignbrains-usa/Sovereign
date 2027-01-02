"use strict";
const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, html) => { const e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; };
const still = matchMedia("(prefers-reduced-motion: reduce)");
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const S = x => { x = clamp(x); return x * x * (3 - 2 * x); };
const logo = n => `services/${n}.svg`;
addEventListener("scroll", () => $("#top").classList.toggle("stuck", scrollY > 8), { passive: true });

/* ============ Витрина: src/tray/vitrine.cpp на canvas, те же числа ============ */
const Vitrine = (() => {
  const cv = $("#vitrine"), g = cv.getContext("2d"), stage = $("#stage");
  const X0 = -190, Y0 = -110, W = 900, H = 900;       // что видно вокруг сцены 520 на 520: туда летят осколки
  const CX = 261.1, OY = 361;
  const T = [261.1, 19.8], UR = [473.5, 133.6], LR = [473.5, 361], B = [261.1, 474.7], LL = [48.7, 361], UL = [48.7, 133.6], C = [261.1, 247.3];
  const HOOD = [T, UR, LR, B, LL, UL];
  const PL = [31.7, 361], PR = [490.4, 361], PF = [261.1, 483.9], PK = [261.1, 238.2], THICK = 24;
  const LT = [261, 60], LRt = [449, 148], LF = [265, 248], LLt = [75, 148];
  const U = [188, 88], Wv = [-186, 88];
  const G = 650, TAU = Math.PI * 2;
  const box = new Image(), boxOpen = new Image();
  box.src = "img/box.webp"; addEventListener("load", () => { boxOpen.src = "img/box-open.webp"; });   // открытая нужна не раньше щелчка

  let seed = 7;
  const rnd = () => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const rgba = (r, gg, b, a) => `rgba(${r},${gg},${b},${a < 0 ? 0 : a > 1 ? 1 : a})`;
  const poly = (c, pts) => { c.beginPath(); pts.forEach((p, i) => i ? c.lineTo(p[0], p[1]) : c.moveTo(p[0], p[1])); c.closePath(); };
  const line = (c, a, b, style, w) => { c.strokeStyle = style; c.lineWidth = w; c.beginPath(); c.moveTo(a[0], a[1]); c.lineTo(b[0], b[1]); c.stroke(); };
  const lin = (c, a, b, stops) => { const r = c.createLinearGradient(a[0], a[1], b[0], b[1]); stops.forEach(s => r.addColorStop(s[0], s[1])); return r; };
  function radial(c, x, y, rx, ry, stops) {
    if (rx <= 0) return;
    c.save(); c.translate(x, y); c.scale(1, ry / rx);
    const r = c.createRadialGradient(0, 0, 0, 0, 0, rx); stops.forEach(s => r.addColorStop(s[0], s[1]));
    c.fillStyle = r; c.beginPath(); c.arc(0, 0, rx, 0, TAU); c.fill(); c.restore();
  }
  const add = (a, b) => [a[0] + b[0], a[1] + b[1]], mul = (a, k) => [a[0] * k, a[1] * k], mid = (a, b) => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2];

  // Луч рисуется один раз: мягкий конус из двух профилей, широкого и узкого.
  const beam = document.createElement("canvas"); beam.width = 320; beam.height = 236;
  {
    const c = beam.getContext("2d"), im = c.createImageData(320, 236);
    for (let y = 0; y < 236; y++) for (let x = 0; x < 320; x++) {
      const f = y / 236, half = 125 + 165 * f, d = Math.abs(x * 2 - 320);
      const p1 = Math.max(0, 1 - d / half), p2 = Math.max(0, 1 - d / (half * .62));
      const a = (.17 * p1 * p1 + .21 * p2 * p2) * S(f / .2) * Math.pow(1 - f, .8), i = (y * 320 + x) * 4;
      im.data[i] = 255; im.data[i + 1] = 238; im.data[i + 2] = 208; im.data[i + 3] = a * 255 + rnd() - .5;
    }
    c.putImageData(im, 0, 0);
  }
  const motes = [];
  [[2.6, .9], [3.8, 1.3], [5.2, 1.9]].forEach(([v, size], depth) => { for (let i = 0; i < 22; i++) motes.push({ depth, v, size, x: rnd() * 2 - 1, y: rnd(), ph: rnd() * TAU, r: .2 + rnd() * .5 }); });

  // --- стекло бьётся ---
  let cracks = [], shards = [], dust = [], blow = [291, 290];
  function clipCell(cell, a, b, tag) {                  // половина, что ближе к a, чем к b; рёбра помнят соседа
    const nx = b[0] - a[0], ny = b[1] - a[1], k = (b[0] * b[0] + b[1] * b[1] - a[0] * a[0] - a[1] * a[1]) / 2, out = [];
    for (let i = 0; i < cell.length; i++) {
      const p = cell[i], q = cell[(i + 1) % cell.length], dp = p.x * nx + p.y * ny - k, dq = q.x * nx + q.y * ny - k;
      if (dp <= 0) out.push(p);
      if ((dp <= 0) !== (dq <= 0)) { const f = dp / (dp - dq); out.push({ x: p.x + (q.x - p.x) * f, y: p.y + (q.y - p.y) * f, n: dp <= 0 ? tag : p.n }); }
    }
    return out;
  }
  function breakGlass(at) {
    blow = at; cracks = []; shards = []; dust = []; seed = (at[0] * 131 + at[1] * 977) | 0;
    const sites = [at];
    while (sites.length < 78) { const a = rnd() * TAU, d = 350 * Math.pow(rnd(), 1.9) + 8; sites.push([at[0] + Math.cos(a) * d, at[1] + Math.sin(a) * d * .9]); }
    sites.forEach((s, i) => {
      let cell = HOOD.map(p => ({ x: p[0], y: p[1], n: -1 }));
      for (let j = 0; j < sites.length && cell.length > 2; j++) if (j !== i) cell = clipCell(cell, s, sites[j], j);
      if (cell.length < 3) return;
      let area = 0, mx = 0, my = 0;
      cell.forEach((p, n) => { const q = cell[(n + 1) % cell.length], z = p.x * q.y - q.x * p.y; area += z; mx += (p.x + q.x) * z; my += (p.y + q.y) * z; });
      if (Math.abs(area) < 8) return;
      const c = [mx / (3 * area), my / (3 * area)]; area = Math.abs(area) / 2;
      cell.forEach((p, n) => {
        if (p.n <= i) return;
        const q = cell[(n + 1) % cell.length], dp = Math.hypot(p.x - at[0], p.y - at[1]), dq = Math.hypot(q.x - at[0], q.y - at[1]);
        cracks.push(dp < dq ? { a: [p.x, p.y], b: [q.x, q.y], d0: dp, d1: dq } : { a: [q.x, q.y], b: [p.x, p.y], d0: dq, d1: dp });
      });
      const d = Math.hypot(c[0] - at[0], c[1] - at[1]), reach = Math.min(1, d / 350), ang = Math.atan2(c[1] - at[1], c[0] - at[0]) + (rnd() - .5) * .6, sp = (540 - 400 * reach) * (.7 + .6 * rnd());
      const sh = { c, pts: cell.map(p => [p.x - c[0], p.y - c[1]]), v: [Math.cos(ang) * sp, Math.sin(ang) * sp - 70], spin: (rnd() - .5) * 7, grow: -.2 + 1.1 * rnd(), flip: 4 + 9 * rnd(), spark: rnd() < .22, vanish: .10 + .6 * reach + .18 * rnd(), size: Math.sqrt(area) };
      shards.push(sh);
      for (let n = Math.min(60, Math.round(area / 70)); n > 0; n--) {
        const start = sh.vanish + .35 * rnd(), k = rnd(), e = sh.pts[(rnd() * sh.pts.length) | 0];
        dust.push({ start, life: .8 + 1.3 * rnd(), x: c[0] + sh.v[0] * start + e[0] * k, y: c[1] + sh.v[1] * start + G * start * start / 2 + e[1] * k, vx: sh.v[0] * .4 + (rnd() - .5) * 110, vy: sh.v[1] * .4 + (rnd() - .5) * 110 + 40, wr: 4 + 9 * rnd(), wob: 5 + 20 * rnd(), size: .9 + 1.9 * rnd(), glint: rnd() < .07 });
      }
    });
  }
  const crackReach = t => t < .14 ? Math.pow(t / .14, .55) * 140 : 140 + 220 * (1 - Math.exp(-(t - .14) / 2.5));
  function drawCracks(reach, a) {
    g.lineCap = "round";
    for (const c of cracks) {
      if (reach <= c.d0) continue;
      const f = Math.min(1, (reach - c.d0) / Math.max(1, c.d1 - c.d0)), fall = Math.exp(-c.d0 / 120);
      line(g, c.a, [c.a[0] + (c.b[0] - c.a[0]) * f, c.a[1] + (c.b[1] - c.a[1]) * f], rgba(255, 255, 255, .95 * a * (.22 + .78 * fall)), .65 + .75 * fall);
    }
  }
  function drawShards(tau) {
    for (const s of shards) {
      const af = clamp(1 - (tau - s.vanish) / .28); if (af <= 0) continue;
      const zs = 1 + s.grow * tau, turn = Math.cos(s.flip * tau), e = 1 - af, hot = Math.pow(Math.abs(turn), 14) * Math.min(1, tau * 8), L = s.size * .8;
      const x = s.c[0] + s.v[0] * tau, y = s.c[1] + s.v[1] * tau + G * tau * tau / 2;
      g.save(); g.translate(x, y); g.rotate(s.spin * tau); g.scale(zs * (.35 + .65 * Math.abs(turn)), zs); g.globalAlpha = af;
      poly(g, s.pts);
      g.fillStyle = lin(g, [-L, -L], [L, L], [[0, rgba(235, 246, 255, .08 + .34 * e + .4 * hot)], [.5, rgba(140, 185, 240, .07 + .1 * af + .3 * hot)], [1, rgba(245, 250, 255, .06 + .26 * e + .4 * hot)]]);
      g.fill();
      if (tau > .01) {
        g.globalCompositeOperation = "lighter"; g.lineWidth = .8;
        g.translate(1, 0); poly(g, s.pts); g.strokeStyle = "rgba(70,190,255,.4)"; g.stroke();
        g.translate(-2, 0); poly(g, s.pts); g.strokeStyle = "rgba(255,90,120,.26)"; g.stroke();
        g.translate(1, 0); g.globalCompositeOperation = "source-over";
      }
      poly(g, s.pts); g.strokeStyle = rgba(250, 253, 255, .5 + .45 * e); g.lineWidth = .9; g.stroke();
      g.restore();
      if (s.spark && af < .2 && af > 0) { const r = 9 * af / .2; line(g, [x - r, y], [x + r, y], "rgba(255,255,255,.9)", 1); line(g, [x, y - r], [x, y + r], "rgba(255,255,255,.9)", 1); }
    }
  }
  function drawDust(tau) {
    for (const d of dust) {
      const t = tau - d.start; if (t <= 0 || t >= d.life) continue;
      const k = (1 - Math.exp(-2.4 * t)) / 2.4, f = 1 - t / d.life;
      const x = d.x + d.vx * k + 55 * t * t + Math.sin(t * d.wr) * d.wob * t, y = d.y + d.vy * k - 40 * t * t, r = d.size * (.5 + .5 * f);
      g.fillStyle = d.glint ? rgba(255, 246, 224, f) : rgba(226, 236, 250, .62 * f);
      g.fillRect(x - r / 2, y - r / 2, r, r);
    }
  }
  function drawImpact(u) {
    g.globalCompositeOperation = "lighter";
    if (u < .34) { const k = 1 - u / .34, r = 90 + 700 * u; radial(g, blow[0], blow[1], r, r, [[0, rgba(255, 250, 240, .9 * k)], [.35, rgba(255, 238, 210, .38 * k)], [1, "rgba(255,238,210,0)"]]); }
    if (u < .7) { const k = 1 - u / .7, r = 20 + 1000 * Math.pow(u, .8) * .6; for (const q of [1, .82]) { g.strokeStyle = rgba(235, 244, 255, .75 * k * k * (q < 1 ? .4 : 1)); g.lineWidth = 1 + 4 * k * q; g.beginPath(); g.arc(blow[0], blow[1], r * q, 0, TAU); g.stroke(); } }
    g.globalCompositeOperation = "source-over";
  }

  // --- что открылось: u секунд после удара, k сколько от этого осталось ---
  function after(u, k) {
    const e = (1 - Math.exp(-3.2 * u)) * k, w = 4.2 * u, rise = 1 - (1 + w) * Math.exp(-w), bob = u > .9 ? Math.sin((u - .9) * 2.3) * Math.min(1, u - .9) : 0;
    const burst = Math.exp(-4 * u) * Math.min(1, 14 * u) * k, z = .55, om = 8.5, dm = om * Math.sqrt(1 - z * z), ou = Math.max(0, u - .06);
    const swing = 1 - Math.exp(-z * om * ou) * (Math.cos(dm * ou) + z * om / dm * Math.sin(dm * ou)), sx = clamp((k - .45) / .55);
    return { e, lift: (12 * rise + 2.2 * bob) * S(k / .6), pool: (.28 + .22 * (1 - Math.exp(-3.2 * u))) * k, cone: (e + .9 * burst) * .8, rim: .25 * e, plinth: 1 - e, open: S((k - .2) / .6) * swing, stream: sx * sx * (2 - sx) * S((u - .3) / .8) };
  }

  // --- коробка ---
  const KB = 108 * Math.PI / 180, KF = 118 * Math.PI / 180;
  const flapOff = (v, th) => [v[0] * Math.cos(th) * .5, v[1] * Math.cos(th) * .5 - 106 * Math.sin(th)];
  const quad = (a, b, o) => [a, b, add(b, o), add(a, o)];
  function plain(q, a, b, c0, c1, heat) {
    poly(g, q); g.fillStyle = lin(g, a, b, [[0, c0], [1, c1]]); g.fill();
    if (heat > 0) { g.globalCompositeOperation = "lighter"; poly(g, q); g.fillStyle = lin(g, a, b, [[0, rgba(255, 190, 110, .5 * heat)], [1, rgba(255, 170, 90, .04 * heat)]]); g.fill(); g.globalCompositeOperation = "source-over"; }
  }
  function textured(q, u, w, at) {                       // крышка с картинки, уложенная на створку
    const det = U[0] * Wv[1] - U[1] * Wv[0], m00 = Wv[1] / det, m01 = -Wv[0] / det, m10 = -U[1] / det, m11 = U[0] / det;
    const a = u[0] * m00 + w[0] * m10, c = u[0] * m01 + w[0] * m11, b = u[1] * m00 + w[1] * m10, d = u[1] * m01 + w[1] * m11;
    g.save(); poly(g, q); g.clip(); g.transform(a, b, c, d, at[0] - a * LT[0] - c * LT[1], at[1] - b * LT[0] - d * LT[1]); g.drawImage(box, 0, 0, 520, 520); g.restore();
  }
  function edges(q, lit) { poly(g, q); g.strokeStyle = "rgba(12,16,22,.7)"; g.lineWidth = 1; g.stroke(); line(g, q[3], q[2], rgba(236, 222, 196, .28 + .4 * lit), 1.2); }
  const LID = [LT, LRt, LF, LLt];
  function inner(c, gl) {
    c.save(); poly(c, LID); c.clip(); c.globalCompositeOperation = "lighter";
    radial(c, 263, 176, 190, 100, [[0, rgba(255, 214, 150, .8 * gl)], [.5, rgba(255, 176, 96, .34 * gl)], [1, "rgba(255,150,70,0)"]]);
    radial(c, 263, 196, 74, 40, [[0, rgba(255, 246, 222, .95 * gl)], [1, "rgba(255,214,150,0)"]]); c.restore();
  }
  function openBox(op, gl) {
    const pic = S((op - .5) / .45), ready = boxOpen.complete && boxOpen.naturalWidth;
    if (pic < 1 || !ready) {
      g.save(); g.globalAlpha = ready ? Math.min(1, 2 * (1 - pic)) : 1;
      const b = op * KB, f = op * KF, oBL = flapOff(U, b), oBR = flapOff(Wv, b), oFR = flapOff(mul(U, -1), f), oFL = flapOff(mul(Wv, -1), f), under = b > .69;
      const bs = quad(LT, LRt, oBR), bb = quad(LT, LLt, oBL), fl = quad(LLt, LF, oFL), fr = quad(LRt, LF, oFR);
      under ? plain(bs, mid(LT, LRt), mid(add(LT, oBR), add(LRt, oBR)), "#242c38", "#5a687e", gl) : plain(bs, LT, add(LT, oBR), "#58677d", "#46546a", 0); edges(bs, gl);
      under ? plain(bb, mid(LT, LLt), mid(add(LT, oBL), add(LLt, oBL)), "#232b37", "#5d6b81", gl) : textured(bb, mul(oBL, 2), Wv, LT); edges(bb, gl);
      poly(g, LID); g.fillStyle = lin(g, LT, LF, [[0, "#1b2028"], [1, "#0a0c10"]]); g.fill(); inner(g, gl);
      g.save(); g.beginPath(); g.rect(-5, -5, 530, 530); LID.forEach((p, i) => i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])); g.closePath(); g.clip("evenodd"); g.drawImage(box, 0, 0, 520, 520); g.restore();
      plain(fl, mid(LLt, LF), mid(add(LLt, oFL), add(LF, oFL)), "#3a4659", "#54627a", 0); edges(fl, .5);
      textured(fr, mul(oFR, -2), Wv, add(LRt, mul(oFR, 2)));
      poly(g, fr); g.fillStyle = lin(g, mid(LRt, LF), mid(add(LRt, oFR), add(LF, oFR)), [[0, "rgba(0,0,0,.34)"], [1, "rgba(0,0,0,0)"]]); g.fill(); edges(fr, .6);
      g.restore();
    }
    if (pic > 0 && ready) { g.globalAlpha = pic; g.drawImage(boxOpen, -32.5, -32.5, 585, 585); g.globalAlpha = 1; inner(g, .28 * gl * pic); }
  }

  // --- спираль трафика ---
  const STRANDS = [[0, 1, 1, 1, 1, 1], [2.0944, .8, .7, .75, .8, 1.3], [4.18879, .6, .5, .55, .64, 1.7]];
  const ORDER = [0, 4, 2, 6, 1, 5, 3, 7];
  function at(h, j, ck) {
    const s = STRANDS[j], ph = h * TAU / (120 * s[4]) + s[0] - ck * 1.15 * s[5];
    const r = Math.min(100, 22 + 50 * (1 - Math.exp(-h / 60)) + .16 * h) * s[1] * (1 + .06 * Math.sin(.05 * h - .9 * ck + 1.7 * j));
    const sway = h > 0 ? 7 * Math.pow(h / 232, 1.5) * Math.sin(.5 * ck + .012 * h) : 0;
    return [263 + Math.max(4, r) * Math.cos(ph) + sway, 158 - h + Math.max(4, r) / 2 * Math.sin(ph), Math.sin(ph), ph];
  }
  function stream(c, grow, ck, traffic) {
    if (grow <= .01) return;
    const top = 232 * (.5 + .5 * traffic) * grow;
    c.save(); c.globalCompositeOperation = "lighter"; c.lineCap = "butt";
    const fade = h => S((h + 25) / 55) * S((top - h) / (95 * top / 232));
    for (let j = 0; j < 3; j++) {
      const s = STRANDS[j]; let p = null, pe = null;
      for (let h = -25; h <= top; h += 4) {
        const q = at(h, j, ck), e = fade(h) * s[3], f = .5 + .5 * q[2], turn = Math.abs(Math.cos(.37 * q[3] + 1.3 * j));
        const w = 9 * s[2] * (.3 + .7 * f) * (.15 + .85 * turn) * (.45 + .55 * S((h + 25) / 90));
        if (p) {
          const dx = q[0] - p[0], dy = q[1] - p[1], n = Math.hypot(dx, dy) || 1, ex = -dy / n * w / 2, ey = dx / n * w / 2, edge = [[q[0] + ex, q[1] + ey], [q[0] - ex, q[1] - ey]];
          if (e > .01) {
            line(c, p, q, rgba(255, 204, 136, e * (.06 + .14 * f)), w);
            if (pe) { const ink = rgba(255, 234, 200, e * (.15 + .33 * f)); line(c, pe[0], edge[0], ink, .9); line(c, pe[1], edge[1], ink, .9); }
          }
          pe = edge;
        }
        p = q;
      }
      const n = 1.5 + 4.5 * traffic, train = ck * .17 * (1 + .12 * j);
      for (let i = 0; i < Math.ceil(n); i++) {
        const show = Math.min(1, n - i), pos = (train + ORDER[i] / 8 + j * .037) % 1, up = i % 3 === 0, h = -15 + (up ? pos : 1 - pos) * (top + 15);
        const a = fade(h) * show * (.5 + .5 * s[3]), q = at(h, j, ck), f = .55 + .45 * (.5 + .5 * q[2]), col = up ? [255, 250, 236] : [255, 200, 116], len = 16 + 20 * traffic;
        if (a < .02) continue;
        c.lineCap = "round"; let from = q;
        for (let m = 1; m <= 6; m++) { const to = at(h + (up ? -1 : 1) * len * m / 6, j, ck); line(c, from, to, rgba(col[0], col[1], col[2], a * f * .8 * (1 - m / 7)), 2.4 * (1 - m / 8)); from = to; }
        c.lineCap = "butt"; radial(c, q[0], q[1], 6.6 * f, 6.6 * f, [[0, rgba(col[0], col[1], col[2], a * f)], [.3, rgba(col[0], col[1], col[2], .5 * a * f)], [1, rgba(col[0], col[1], col[2], 0)]]);
      }
    }
    c.restore();
  }

  // Закрытая реклама: красный пакет едет по ветви, его сбрасывает, и он сгорает.
  const sparks = [];
  function drawSparks(c, ck) {
    c.save(); c.globalCompositeOperation = "lighter";
    for (const s of sparks) {
      if (s.t < .45) { const q = at(-15 + (s.h + 15) * Math.pow(s.t / .45, 1.6), s.j, ck); s.x = q[0]; s.y = q[1]; s.dir = q[0] < 263 ? -1 : 1; radial(c, q[0], q[1], 9, 9, [[0, "rgba(255,70,54,1)"], [.35, "rgba(214,38,30,.8)"], [1, "rgba(214,38,30,0)"]]); continue; }
      const f = s.t - .45, k = (1 - Math.exp(-2.4 * Math.min(f, .6))) / 2.4, x = s.x + s.dir * 190 * k, y = s.y - 20 * k + 35 * f * f;
      if (f < .22) { const h = f / .22; radial(c, x, y, 9 + 3 * h, 9 + 3 * h, [[0, rgba(255, 70 + 120 * h, 54 + 90 * h, 1)], [.35, rgba(224, 50, 36, .85)], [1, "rgba(214,38,30,0)"]]); continue; }
      const b = (f - .22) / .5; if (b >= 1) continue;
      const q = 1 - b, r = 12 + 14 * Math.sqrt(b);
      radial(c, x, y, r, r, [[0, rgba(255, 168, 132, .85 * q * q)], [.4, rgba(236, 84, 60, .36 * q)], [1, "rgba(236,84,60,0)"]]);
      for (let i = 0; i < 5; i++) { const a = s.h + i * 1.256, d = 34 * (1 - Math.exp(-3 * b)); radial(c, x + Math.cos(a) * d, y + Math.sin(a) * d * .8 + 26 * b * b, 2.6, 2.6, [[0, rgba(255, 150, 96, q)], [1, "rgba(236,84,60,0)"]]); }
    }
    c.restore();
  }

  // --- постамент и стекло ---
  function plinth(dim) {
    const dn = p => [p[0], p[1] + THICK];
    poly(g, [PL, PF, dn(PF), dn(PL)]); g.fillStyle = "#12161c"; g.fill();
    poly(g, [PF, PR, dn(PR), dn(PF)]); g.fillStyle = "#1a2029"; g.fill();
    poly(g, [PK, PR, PF, PL]); g.fillStyle = lin(g, PK, PF, [[0, "#2a313c"], [1, "#1c222b"]]); g.fill();
    g.lineJoin = "round"; g.beginPath(); g.moveTo(...PL); g.lineTo(...PF); g.lineTo(...PR); g.strokeStyle = rgba(255, 255, 255, .22 - .06 * dim); g.lineWidth = 1; g.stroke();
    const on = (u, v) => [PL[0] + (PF[0] - PL[0]) * u, PL[1] + (PF[1] - PL[1]) * u + THICK * v];
    poly(g, [on(.17, .2), on(.47, .2), on(.47, .8), on(.17, .8)]); g.fillStyle = lin(g, on(.17, .5), on(.47, .5), [[0, "#9a7838"], [.5, "#e3c47f"], [1, "#a07f3f"]]); g.fill();
    line(g, on(.2, .4), on(.44, .4), "rgba(60,42,14,.55)", 1); line(g, on(.24, .6), on(.4, .6), "rgba(60,42,14,.4)", 1);
  }
  function frontRim() {
    g.lineJoin = "round"; const p = () => { g.beginPath(); g.moveTo(...LL); g.lineTo(...B); g.lineTo(...LR); };
    p(); g.strokeStyle = lin(g, LL, LR, [[0, "#7d5e2c"], [.5, "#ecc983"], [1, "#8d6c34"]]); g.lineWidth = 3.6; g.stroke();
    g.save(); g.translate(0, -1); p(); g.strokeStyle = "rgba(255,243,205,.65)"; g.lineWidth = .8; g.stroke(); g.restore();
    for (const q of [LL, B, LR]) { g.beginPath(); g.arc(q[0], q[1], 3.2, 0, TAU); g.fillStyle = "#d9b873"; g.fill(); }
  }
  function glass(a, clock, hover, press) {
    if (a <= 0) return;
    g.save(); g.globalAlpha = a;
    poly(g, [T, UR, C, UL]); g.fillStyle = "rgba(215,232,255,.10)"; g.fill();
    poly(g, [UL, C, B, LL]); g.fillStyle = "rgba(170,200,240,.045)"; g.fill();
    poly(g, [C, UR, LR, B]); g.fillStyle = "rgba(170,200,240,.075)"; g.fill();
    g.save(); poly(g, HOOD); g.clip(); g.translate(261, 247); g.rotate(-.35); const x = -420 + 840 * ((clock / 4.2) % 1);
    g.fillStyle = lin(g, [x - 46, 0], [x + 46, 0], [[0, "rgba(255,255,255,0)"], [.5, "rgba(255,255,255,.17)"], [1, "rgba(255,255,255,0)"]]); g.fillRect(x - 46, -400, 92, 800); g.restore();
    g.lineJoin = "round"; g.lineWidth = 1.6; g.strokeStyle = rgba(235, 245, 255, .6 + .2 * hover - .25 * press); poly(g, HOOD); g.stroke();
    g.strokeStyle = rgba(235, 245, 255, .5 + .2 * hover - .25 * press); g.beginPath(); g.moveTo(...UL); g.lineTo(...C); g.lineTo(...UR); g.moveTo(...C); g.lineTo(...B); g.stroke();
    g.restore();
  }

  // --- ход времени ---
  let phase = "closed", t = 0, u = 0, tau = 9, k = 0, mendK = 0, mendTau = 0, heal = 1, clock = 0, idle = 0, hover = 0, press = 0, over = false, down = false, traffic = .35, want = .35, listeners = [];
  const WAIT = .72;                                     // столько на сайте «подключается»; в клиенте — сколько нужно серверу
  const tell = s => listeners.forEach(f => f(s));
  function hit(p) {
    if (phase === "closed" || (phase === "mend" && tau <= 0)) { breakGlass(p || [291, 290]); phase = "crack"; t = 0; heal = 1; k = 0; tell("wait"); if (still.matches) { phase = "open"; u = 4; tau = 9; k = 1; t = 1; tell("on"); } }
    else if (phase === "mend") { phase = "open"; t = 1; tell("on"); }
    else { mendTau = phase === "open" ? Math.min(1.16, tau) : 0; mendK = k; phase = "mend"; t = 0; heal = 0; tell("off"); if (still.matches) { phase = "closed"; heal = 1; k = 0; } }
    if (still.matches) frame(0);
  }
  function step(dt) {
    idle += dt; t += dt; hover += ((over ? 1 : 0) - hover) * Math.min(1, dt / .07); press += ((down ? 1 : 0) - press) * Math.min(1, dt / (down ? .03 : .09));
    want = .34 + .2 * Math.sin(idle * .41) + .16 * Math.sin(idle * .97 + 2); traffic += (want - traffic) * Math.min(1, dt * 1.5); clock += dt * (1 + 1.2 * traffic);
    if (phase === "crack" && t >= WAIT) { phase = "open"; t = 0; u = 0; tau = 0; k = 1; tell("on"); }
    else if (phase === "open") { u += dt; tau += dt; k = Math.min(1, k + dt / .5); }
    else if (phase === "mend") {
      const x = Math.min(1, t / .8), back = mendTau / 1.6, left = back > 0 ? 1 - clamp((t - .2) / back) : 0;
      u += dt * .3; k = mendK * (1 - (1.5 * x - .5 * x * x * x)); tau = mendTau * left * left;
      if (left <= 0) { heal = clamp((t - .2 - back) / .3); if (heal >= 1 && x >= 1 && t > .7 + back) { phase = "closed"; k = 0; } }
    }
    for (const s of sparks) s.t += dt; while (sparks.length && sparks[0].t > 1.3) sparks.shift();
  }
  const glow = document.createElement("canvas"), gc = glow.getContext("2d"), soft = document.createElement("canvas"), sc = soft.getContext("2d");
  const GX = 60, GY = -120, GW = 410, GH = 380, GK = .5;
  for (const c of [glow, soft]) { c.width = GW * GK; c.height = GH * GK; }
  const canBlur = typeof gc.filter === "string";
  let scale = 1, warmWas = -1;
  function size() {
    const css = stage.clientWidth / 520, dpr = Math.min(2, devicePixelRatio || 1); scale = css * dpr;
    cv.width = Math.round(W * scale); cv.height = Math.round(H * scale);
    Object.assign(cv.style, { left: X0 * css + "px", top: Y0 * css + "px", width: W * css + "px", height: H * css + "px" });
  }
  function draw() {
    const on = phase === "open" || phase === "mend", o = on ? after(u, k) : after(0, 0);
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, cv.width, cv.height);
    let sx = 0, sy = 0;
    if (!still.matches && phase === "crack") { const a = 2.5 * Math.exp(-9 * t); sx = a * Math.sin(85 * t); sy = a * Math.cos(70 * t) * .6; }
    if (!still.matches && phase === "open" && u < .8) { const a = 5 * Math.exp(-7 * u); sx = a * Math.sin(85 * u); sy = a * Math.cos(70 * u) * .6; }
    const ps = 1 - .016 * press; g.setTransform(scale * ps, 0, 0, scale * ps, scale * (-X0 + CX * (1 - ps) + sx), scale * (-Y0 + 508 * (1 - ps) + sy));
    g.globalAlpha = 1; g.globalCompositeOperation = "source-over";

    plinth(o.e);
    if (o.pool > 0) { g.save(); poly(g, [PK, PR, PF, PL]); g.clip(); radial(g, CX, OY, 250, 140, [[0, rgba(255, 240, 218, .8 * o.pool)], [.5, rgba(210, 170, 110, .34 * o.pool)], [1, "rgba(210,170,110,0)"]]); g.restore(); }
    radial(g, CX, OY, 170 - o.lift, 85 - o.lift / 2, [[0, rgba(0, 0, 0, .55)], [.6, rgba(0, 0, 0, .4)], [1, "rgba(0,0,0,0)"]]);
    line(g, C, LL, "rgba(150,115,60,.5)", 2.2); line(g, C, LR, "rgba(150,115,60,.5)", 2.2);
    const glassA = phase === "closed" || phase === "crack" ? 1 : phase === "mend" && tau <= 0 ? heal : 0;
    if (glassA) line(g, C, T, rgba(200, 220, 255, .22 * glassA), 1.2);
    if (o.cone > .002) {
      g.save(); g.globalCompositeOperation = "lighter"; radial(g, CX, 260, 330, 280, [[0, rgba(255, 238, 205, .34 * o.cone)], [.45, rgba(255, 222, 170, .15 * o.cone)], [1, "rgba(255,222,170,0)"]]);
      g.globalAlpha = Math.min(1, o.cone); g.drawImage(beam, CX - 320, -70, 640, 471); g.restore();
    }
    const specks = front => { if (o.e < .01) return; g.save(); g.globalCompositeOperation = "lighter"; for (const m of motes) { if ((m.depth === 2) !== front) continue; const y = (m.y + idle * m.v / 430) % 1, x = m.x + Math.sin(idle * m.r + m.ph) * .05, a = o.e * (1 - Math.abs(x)) * S(y / .15) * S((1 - y) / .2) * (.35 + .35 * Math.sin(idle * m.r * 2.4 + m.ph)); if (a <= .01) continue; g.fillStyle = rgba(255, 240, 210, a); g.beginPath(); g.arc(CX + x * (70 + 150 * y), -50 + 430 * y, m.size * .7, 0, TAU); g.fill(); } g.restore(); };
    specks(false);

    const gl = Math.min(1, .3 * Math.min(1, o.open) + .7 * o.stream) * (.94 + .06 * Math.sin(idle * 1.3));
    g.save(); g.translate(0, -o.lift);
    if (box.complete && box.naturalWidth) { if (o.open > .004) openBox(o.open, gl); else g.drawImage(box, 0, 0, 520, 520); }
    if (o.stream > .01) stream(g, o.stream, clock, traffic);
    if (gl > .003 && o.open > .004) {
      g.globalCompositeOperation = "lighter";
      radial(g, 263, 140, 230, 287, [[0, rgba(255, 226, 170, .15 * gl)], [1, "rgba(255,226,170,0)"]]);
      for (const [i, deg] of [-24, -11, 1, 12, 23].entries()) { const a = deg * Math.PI / 180 + .02 * Math.sin(idle * .5 + i), L = 300, hw = .055, p = q => [263 + Math.sin(q) * L, 214 - Math.cos(q) * L]; g.save(); g.beginPath(); g.moveTo(263, 214); g.lineTo(...p(a - hw)); g.lineTo(...p(a + hw)); g.closePath(); g.fillStyle = lin(g, [263, 190], p(a), [[0, rgba(255, 226, 170, .10 * o.stream * (.7 + .3 * Math.sin(idle * .8 + 2 * i)))], [1, "rgba(255,226,170,0)"]]); g.fill(); g.restore(); }
      if (canBlur) {                                     // рассеяние: тот же свет, маленький и размытый, сверху
        gc.setTransform(1, 0, 0, 1, 0, 0); gc.clearRect(0, 0, glow.width, glow.height); gc.setTransform(GK, 0, 0, GK, -GX * GK, -GY * GK); inner(gc, .5 * gl); stream(gc, o.stream, clock, traffic); drawSparks(gc, clock);
        for (const [blur, a] of [[2, .75], [8, .9]]) { sc.clearRect(0, 0, soft.width, soft.height); sc.filter = `blur(${blur}px)`; sc.drawImage(glow, 0, 0); sc.filter = "none"; g.globalAlpha = a; g.drawImage(soft, GX, GY, GW, GH); }
        g.globalAlpha = 1;
      }
      g.globalCompositeOperation = "source-over"; drawSparks(g, clock);
    }
    g.restore();
    frontRim(); specks(true);
    glass(glassA, idle, hover, press);
    if (phase === "crack") drawCracks(crackReach(t), .84 + .16 * Math.sin(4.5 * t));
    else if (phase === "mend" && tau <= 0) {
      if (heal < 1) drawCracks(999, .9 * (1 - heal));
      const q = 1 - clamp((t - .2 - mendTau / 1.6) / .5); if (q > 0) { g.globalCompositeOperation = "lighter"; const r = 120 + 260 * (1 - q); radial(g, blow[0], blow[1], r, r, [[0, rgba(235, 244, 255, .5 * q * q)], [1, "rgba(235,244,255,0)"]]); g.globalCompositeOperation = "source-over"; }
    } else if (on && tau < 3.6) { drawShards(tau); drawDust(tau); if (phase === "open") drawImpact(tau); }
    const warm = Math.round(o.e * 100) / 100; if (warm !== warmWas) stage.style.setProperty("--warm", warmWas = warm);
  }
  let seen = true, last = 0, running = false;
  function frame(now) {
    const dt = last ? Math.min(.05, (now - last) / 1000) : .016; last = now; running = false;
    if (!still.matches) step(dt); draw(); run();
  }
  const run = () => { if (!running && seen && !document.hidden && !still.matches) { running = true; requestAnimationFrame(frame); } else if (!running) last = 0; };
  const where = e => { const r = stage.getBoundingClientRect(); return [(e.clientX - r.left) / r.width * 520, (e.clientY - r.top) / r.height * 520]; };
  const inside = p => { g.save(); g.setTransform(1, 0, 0, 1, 0, 0); poly(g, HOOD); const y = g.isPointInPath(p[0], p[1]); g.restore(); return y; };
  stage.addEventListener("click", e => { const p = e.detail ? where(e) : null; hit(p && inside(p) ? p : null); });
  stage.addEventListener("pointerenter", () => over = true); stage.addEventListener("pointerleave", () => { over = down = false; });
  stage.addEventListener("pointerdown", () => down = true); addEventListener("pointerup", () => down = false);
  new IntersectionObserver(es => { seen = es[0].isIntersecting; run(); }).observe(stage);
  document.addEventListener("visibilitychange", run);
  new ResizeObserver(() => { size(); draw(); }).observe(stage);
  box.onload = boxOpen.onload = () => draw();
  if (location.hash === "#on") { breakGlass(blow); phase = "open"; u = 4; tau = 9; k = 1; t = 1; setTimeout(() => tell("on")); }
  size(); run();
  return { spark() { if (phase === "open" && u > 1) sparks.push({ t: 0, j: (Math.random() * 2) | 0, h: 35 + Math.random() * 45 }); }, on: f => listeners.push(f) };
})();

/* ============ Список соединений рядом с витриной ============ */
(() => {
  const ul = $("#feed"), WORD = { vpn: "VPN", warp: "WARP", direct: "напрямую", block: "блок" };
  const all = [["youtube", "youtube.com", "vpn"], ["yandex", "ya.ru", "direct"], ["ads", "doubleclick.net", "block"], ["chatgpt", "chatgpt.com", "warp"], ["steam", "steam.exe", "direct"], ["telegram", "telegram.org", "vpn"], ["trackers", "mc.yandex.ru", "block"], ["github", "github.com", "vpn"], ["russia", "sberbank.ru", "direct"], ["discord", "Discord.exe", "vpn"]];
  let on = false, next = 5, timer = 0;
  const paint = (li, way) => { const w = $(".way", li); w.dataset.way = way; w.textContent = WORD[way]; };
  const row = ([icon, name, way]) => { const li = el("li", "", `<img src="${logo(icon)}" alt=""><span>${name}</span><span class="way"></span>`); li.way = way; paint(li, on ? way : "direct"); return li; };
  all.slice(0, 5).forEach(r => ul.append(row(r)));
  const tick = () => {
    const li = row(all[next++ % all.length]); li.classList.add("in"); ul.prepend(li); while (ul.children.length > 6) ul.lastChild.remove();
    if (on && li.way === "block") Vitrine.spark();
  };
  const say = (a, b) => { $("#sayState").textContent = a; $("#sayHint").textContent = b; };
  Vitrine.on(s => {
    const b = $("#stage");
    if (s === "wait") { b.setAttribute("aria-pressed", "true"); say("Подключается", "Стекло трескается от места удара"); return; }
    on = s === "on"; b.setAttribute("aria-pressed", on); b.setAttribute("aria-label", on ? "Выключить VPN на витрине" : "Включить VPN на витрине");
    on ? say("Подключён", "Ещё щелчок, и стекло соберётся") : say("Отключён", "Щёлкни по стеклу");
    [...ul.children].forEach((li, i) => setTimeout(() => paint(li, on ? li.way : "direct"), still.matches ? 0 : 70 * i));
    clearInterval(timer); if (on && !still.matches) timer = setInterval(() => { if (!document.hidden) tick(); }, 2100);
  });
})();

/* ============ Дорога ============ */
(() => {
  const STOPS = [
    ["Компьютер", "этот", "Версия и обновления, автозапуск, папка данных.", `<rect x="-8.5" y="-7.5" width="17" height="12" rx="2"/><path d="M-4.5 8.5h9"/><path class="m-l1" d="M-4.5 -3.5h9"/><path class="m-l2" d="M-4.5 .5h5"/>`],
    ["Сеть", "закрыта", "Кто рядом может подключиться к этому компьютеру.", `<rect x="-8.5" y="2.5" width="17" height="6" rx="2"/><path d="M1.5 5.5h.5M4.5 5.5h.5"/><path class="m-w1" d="M-2.3 -2.4A3 3 0 0 1 2.3 -2.4"/><path class="m-w2" d="M-5 -4.6A6.5 6.5 0 0 1 5 -4.6"/>`],
    ["Фильтры", "включены", "Реклама, трекеры, окна cookie и опасные сайты: что отсеивается по пути.", `<path d="M-8.5 -7.5h17l-6 7v6l-5 3v-9z"/><path class="m-sieve" d="M-8.5 -7.5h17"/>`],
    ["DNS", "авто", "У кого спрашиваются адреса сайтов. Здесь же QUIC и IPv6.", `<path d="M.5 -9.5v2M.5 -2.5v3M.5 5.5v3.5"/><path class="m-right" d="M-4.5 -7.5h9l3 2.5-3 2.5h-9z"/><path class="m-left" d="M5.5 .5h-9l-3 2.5 3 2.5h9z"/>`],
    ["Обрыв", "закроет", "Kill switch: что будет с интернетом, если VPN оборвётся. Включён с самого начала.", `<clipPath id="sh"><path d="M0 -8.8 7.5 -6v5.5C7.5 4.2 4 7.2 0 8.8-4 7.2-7.5 4.2-7.5 -.5V-6z"/></clipPath><g clip-path="url(#sh)"><rect class="m-fill" x="-9" y="-9" width="18" height="18" fill="currentColor" fill-opacity=".22" stroke="none"/></g><path d="M0 -8.8 7.5 -6v5.5C7.5 4.2 4 7.2 0 8.8-4 7.2-7.5 4.2-7.5 -.5V-6z"/><path d="M-3.2 -.4-.9 2 3.4 -2.6"/>`],
    ["Интернет", "по-разному", "Маршруты: какие сайты и программы идут через VPN, а какие напрямую.", `<circle r="8.5"/><path d="M-8.1 -2.5H8.1M-8.1 2.5H8.1"/><path class="m-mid" d="M0 -8.5A3.46 8.5 0 0 0 0 8.5"/><path class="m-out" d="M0 -8.5A3.46 8.5 0 0 1 0 8.5"/><path class="m-in" d="M0 -8.5A3.46 8.5 0 0 0 0 8.5"/>`]];
  const WAYS = [["vpn", "Через VPN"], ["direct", "Напрямую"], ["warp", "Через WARP"], ["block", "Блок"]];
  const ASK = [
    { icon: "youtube", name: "youtube.com", way: 0, said: "youtube.com пойдёт через VPN", why: "По твоему правилу «youtube.com». Сервер — Hysteria 2 · Франкфурт." },
    { icon: "russia", name: "ya.ru", way: 1, said: "ya.ru пойдёт напрямую", why: "Зона .ru — это «Российские сайты»." },
    { icon: "chatgpt", name: "chatgpt.com", way: 2, said: "chatgpt.com пойдёт через WARP", why: "По твоему правилу «chatgpt.com»." },
    { icon: "ads", name: "doubleclick.net", stop: 2, state: "не пустили", said: "doubleclick.net закрыт фильтром «Реклама»", why: "Он в списке фильтра. Нужен — выбери ему путь, фильтр его пропустит." },
    { icon: "malware", name: "casino.com", way: 3, said: "casino.com закрыт «Блоком»", why: "По твоему правилу «casino.com»." },
    { icon: "youtube", name: "youtube.com, а VPN упал", stop: 4, state: "закрыл", said: "youtube.com не откроется", why: "VPN не отвечает, а Kill switch ничего не пускает мимо него." }];
  const board = $("#board"), rails = $("#rails"), trail = $("#trail"), ride = $("#ride"), answer = $("#answer");
  const stops = STOPS.map(([name, state, tip, icon], i) => {
    const b = el("button", "stop", `<span class="tile"><svg viewBox="-10 -10 20 20" aria-hidden="true">${icon}</svg></span><span class="name">${name}</span><span class="state">${state}</span>`);
    b.type = "button"; b.setAttribute("aria-pressed", "false"); b.onclick = () => look(i); board.append(b); return b;
  });
  const ul = el("ul", "ways"); board.append(ul);
  const ways = WAYS.map(([way, name]) => { const li = el("li", "", name); li.dataset.way = way; ul.append(li); return li; });
  const chips = ASK.map((a, i) => { const b = el("button", "chip", `<span class="logo"><img src="${logo(a.icon)}" alt=""></span>${a.name}`); b.type = "button"; b.setAttribute("aria-pressed", "false"); b.onclick = () => go(i); $("#chips").append(b); return b; });

  let now = -1, raf = 0, arrived = false;
  const say = (a, b) => { answer.children[0].textContent = a; answer.children[1].textContent = b; };
  const geo = () => {
    const o = board.getBoundingClientRect(), pt = stops.map(s => { const r = $(".tile", s).getBoundingClientRect(); return { x: r.left - o.left + r.width / 2, y: r.top - o.top + r.height / 2, half: r.width / 2 }; });
    const end = ways.map(w => { const r = w.getBoundingClientRect(); return { x: r.left - o.left, y: r.top - o.top + r.height / 2 }; });
    return { pt, end, down: pt[1].y - pt[0].y > 20 };
  };
  function pathTo(a, q) {
    const first = q.pt[0], lastP = q.pt[5], ridePad = ride.offsetWidth / 2 + 5;
    if (a.stop != null) { const s = q.pt[a.stop]; return q.down ? `M${first.x} ${first.y}V${s.y - s.half - ridePad}` : `M${first.x} ${first.y}H${s.x - s.half - ridePad}`; }
    return `M${first.x} ${first.y}` + branch(q, lastP, q.end[a.way], ridePad);
  }
  function branch(q, from, e, pad) {
    if (q.down) return `V${e.y - 12}q0 12 12 12H${e.x - pad}`;
    const x0 = from.x + from.half + 6, x1 = e.x - pad, m = (x0 + x1) / 2; return `H${x0}C${m} ${from.y} ${m} ${e.y} ${x1} ${e.y}`;
  }
  function lay() {
    const q = geo(); rails.innerHTML = "";
    const put = d => { const p = document.createElementNS("http://www.w3.org/2000/svg", "path"); p.setAttribute("d", d); p.setAttribute("class", "rail"); rails.append(p); };
    const f = q.pt[0], l = q.pt[5]; put(q.down ? `M${f.x} ${f.y}V${l.y}` : `M${f.x} ${f.y}H${l.x}`);
    q.end.forEach(e => put(`M${l.x} ${l.y}` + branch(q, l, e, 0)));
    return q;
  }
  function clear() { stops.forEach((s, i) => { s.classList.remove("hit", "at"); s.setAttribute("aria-pressed", "false"); $(".state", s).textContent = STOPS[i][1]; }); ways.forEach(w => w.classList.remove("hit")); board.style.removeProperty("--tone"); }
  function look(i) {                                     // станция сама говорит, за что отвечает
    cancelAnimationFrame(raf); now = -1; clear(); chips.forEach(c => c.setAttribute("aria-pressed", "false"));
    stops[i].setAttribute("aria-pressed", "true"); trail.setAttribute("d", ""); ride.style.opacity = 0; say(STOPS[i][0], STOPS[i][2]);
  }
  function land(a) {
    arrived = true; stops.forEach(s => s.classList.remove("at"));
    if (a.stop != null) { stops[a.stop].classList.add("hit"); $(".state", stops[a.stop]).textContent = a.state; board.style.setProperty("--tone", "var(--block)"); }
    else { ways[a.way].classList.add("hit"); board.style.setProperty("--tone", `var(--${WAYS[a.way][0]})`); }
    say(a.said, a.why);
  }
  function go(i, instant) {
    cancelAnimationFrame(raf); clear(); now = i; arrived = false; const a = ASK[i], q = lay();
    chips.forEach((c, n) => c.setAttribute("aria-pressed", n === i)); ride.firstElementChild.src = logo(a.icon); ride.style.opacity = 1;
    trail.setAttribute("d", pathTo(a, q)); const len = trail.getTotalLength(); trail.style.strokeDasharray = len;
    const put = f => { const p = trail.getPointAtLength(len * f); ride.style.transform = `translate(${p.x}px, ${p.y}px)`; trail.style.strokeDashoffset = len * (1 - f); if (!arrived) q.pt.forEach((s, n) => stops[n].classList.toggle("at", Math.hypot(s.x - p.x, s.y - p.y) < s.half + 8)); };
    if (instant || still.matches) { put(1); land(a); return; }
    say(a.name.split(",")[0], "В пути…"); const t0 = performance.now(), ms = 700 + len * (q.down ? 2 : 1.35);
    const tick = t => { const x = clamp((t - t0) / ms), f = x < .5 ? 2 * x * x : 1 - 2 * (1 - x) * (1 - x); put(f); x < 1 ? raf = requestAnimationFrame(tick) : land(a); };
    raf = requestAnimationFrame(tick);
  }
  go(0, true);
  new ResizeObserver(() => now >= 0 && arrived ? go(now, true) : lay()).observe(board);
  document.fonts.ready.then(() => now >= 0 && arrived && go(now, true));
  const first = new IntersectionObserver(es => { if (es[0].isIntersecting) { first.disconnect(); if (now === 0) go(0); } }, { threshold: .6 }); first.observe(board);
})();

/* ============ Обрыв: слова и числа лежат в HTML, здесь только точки ============ */
(() => {
  const sets = [...document.querySelectorAll("#killRows .dots")].map(d => { for (let i = 0; i < +d.dataset.n; i++) d.append(el("i")); return [...d.children]; });
  let raf = 0;
  $("#again").onclick = () => {
    if (still.matches) return; cancelAnimationFrame(raf);
    sets.flat().forEach(d => { d.className = "wait"; }); const t0 = performance.now(), ms = 2400;
    const tick = t => { const x = clamp((t - t0) / ms); sets.forEach(s => { for (let i = 0, n = Math.round(x * s.length); i < n; i++) if (s[i].className === "wait") s[i].className = "pop"; }); if (x < 1) raf = requestAnimationFrame(tick); };
    raf = requestAnimationFrame(tick);
  };
})();

/* ============ Окно ============ */
(() => {
  const tabs = [...document.querySelectorAll("#tabs .tab")], pane = $("#pane");
  const shots = tabs.map(b => {                         // снимок грузится, когда до него дошло дело
    const name = b.dataset.shot; let im = $(`img[src$="/${name}.png"]`, pane);
    if (!im) { im = new Image(800, +b.dataset.h * 2); im.loading = "lazy"; im.hidden = true; im.alt = `Окно Sovereign: ${$("b", b).textContent}`; im.src = `img/${name}.png`; pane.append(im); }
    return im;
  });
  const pick = i => {
    tabs.forEach((b, n) => { b.setAttribute("aria-selected", n === i); b.tabIndex = n === i ? 0 : -1; shots[n].hidden = n !== i; });
    pane.setAttribute("aria-labelledby", tabs[i].id); pane.scrollTop = (+tabs[i].dataset.from || 0) * shots[i].clientWidth / 400;
  };
  tabs.forEach((b, i) => {
    b.onclick = () => pick(i);
    b.onkeydown = e => { const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: -1 }[e.key]; if (to == null) return; e.preventDefault(); const n = (to + tabs.length) % tabs.length; pick(n); tabs[n].focus(); };
  });
  pick(0);
})();

/* ссылка сразу на раздел: дорога выше него дописана скриптом, место уточняется один раз */
{ const s = location.hash.length > 1 && document.getElementById(location.hash.slice(1)); if (s) s.scrollIntoView({ behavior: "instant" }); }
